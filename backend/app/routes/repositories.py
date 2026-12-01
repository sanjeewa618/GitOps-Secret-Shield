"""
Phase 5 API Routes – Multi-User Repository Management, Security Scans,
GitHub App Integration & Tenant-Isolated Dashboard Analytics
"""

import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, Any, List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, func, desc
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.incident import Incident, IncidentStatus
from app.models.repository import GitHubInstallation, Repository, SecurityScan
from app.schemas.incident import IncidentCreate
from app.services.auth_service import get_current_user, UserInDB
from app.services.github_service import GitHubService
from app.services.incident_service import IncidentService
from app.services.scanner_service import ScannerService, DetectionRulesConfig

logger = logging.getLogger(__name__)
router = APIRouter(tags=["Phase 5 – Repositories, Scans & GitHub App"])

_VALID_REPO_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")
_GITHUB_URL_RE = re.compile(
    r"^https://(?:www\.)?github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git)?/?$"
)
_SKIP_SCAN_DIRS = {".git", "node_modules", "dist", "build", "venv", ".venv", "__pycache__", ".pytest_cache"}
_SKIP_LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock"}


def _normalize_github_repo(raw: str) -> str:
    """Accept strictly 'owner/repo' or 'https://github.com/owner/repo' (SSRF-safe)."""
    cleaned = (raw or "").strip()
    if not cleaned or ".." in cleaned:
        raise ValueError("Invalid repository name. Use 'owner/repository' or 'https://github.com/owner/repository'.")
    url_match = _GITHUB_URL_RE.match(cleaned)
    if url_match:
        return f"{url_match.group(1)}/{url_match.group(2)}"
    if _VALID_REPO_RE.match(cleaned):
        return cleaned
    raise ValueError("Invalid repository name. Use 'owner/repository' or 'https://github.com/owner/repository'.")


# ── Schemas ───────────────────────────────────────────────────────────────────

class RepositoryRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=3, max_length=255)
    default_branch: str = Field(default="main", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-/]+$")
    enable_entropy: bool = True
    enable_trufflehog: bool = True
    block_on_ci: bool = True
    auto_rotate_supported: bool = False


class RepositoryConfigUpdate(BaseModel):
    default_branch: Optional[str] = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-/]+$")
    enable_entropy: Optional[bool] = None
    enable_trufflehog: Optional[bool] = None
    block_on_ci: Optional[bool] = None
    auto_rotate_supported: Optional[bool] = None


class RunScanRequest(BaseModel):
    repository_id: int
    content: str = Field(..., min_length=1, max_length=500000)
    file_path: str = Field(default="scanned_payload.env", min_length=1, max_length=255)
    branch: str = Field(default="main", min_length=1, max_length=64)
    commit_sha: Optional[str] = Field(default=None, max_length=64)


class GitHubScanRequest(BaseModel):
    branch: Optional[str] = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_.\-/]+$")
    scan_history: bool = True
    github_token: Optional[str] = Field(default=None, max_length=256)


# ── Tenant Authorization Helper ───────────────────────────────────────────────

def _get_authorized_repo(db: Session, repo_id: int, current_user: UserInDB) -> Repository:
    repo = db.scalars(select(Repository).where(Repository.id == repo_id)).first()
    if not repo:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Repository #{repo_id} not found")
    if current_user.role != "admin" and repo.owner_user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: repository belongs to another user.",
        )
    return repo


def _serialize_repo(db: Session, r: Repository) -> Dict[str, Any]:
    open_incidents = db.scalar(
        select(func.count(Incident.id)).where(
            Incident.repository_id == r.id,
            Incident.status.notin_(["resolved", "rotated"]),
        )
    ) or 0
    total_scans = db.scalar(
        select(func.count(SecurityScan.id)).where(SecurityScan.repository_id == r.id)
    ) or 0
    return {
        "id": r.id,
        "full_name": r.full_name,
        "owner": r.owner,
        "name": r.name,
        "default_branch": r.default_branch,
        "provider": r.provider,
        "owner_user_id": r.owner_user_id,
        "installation_id": r.installation_id,
        "connection_status": r.connection_status,
        "protection_status": r.protection_status,
        "scan_config": json.loads(r.scan_config_json) if r.scan_config_json else {},
        "open_incidents": open_incidents,
        "total_scans": total_scans,
        "last_scan_at": r.last_scan_at.isoformat() if r.last_scan_at else None,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


# ── Repository Management APIs ────────────────────────────────────────────────

@router.get("/repositories")
def list_repositories(
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """List connected repositories scoped to the authenticated user (admins see all)."""
    query = select(Repository)
    if current_user.role != "admin":
        query = query.where(Repository.owner_user_id == current_user.id)
    repos = list(db.scalars(query.order_by(desc(Repository.created_at))).all())
    return {
        "total": len(repos),
        "repositories": [_serialize_repo(db, r) for r in repos],
    }


@router.post("/repositories", status_code=status.HTTP_201_CREATED)
def register_repository(
    payload: RepositoryRegisterRequest,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Register a GitHub repository for universal secret protection (accepts owner/repo or github.com URL)."""
    try:
        full_name = _normalize_github_repo(payload.full_name)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    existing = db.scalars(
        select(Repository).where(
            Repository.full_name == full_name,
            Repository.owner_user_id == current_user.id,
        )
    ).first()
    if existing and existing.connection_status == "connected":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Repository '{full_name}' is already connected.")

    owner_part, name_part = full_name.split("/", 1)
    # Generate per-repo webhook secret; store only SHA-256 hash in DB
    raw_secret = f"gss_wh_{secrets.token_hex(16)}"
    secret_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
    scan_cfg = json.dumps({
        "enable_entropy": payload.enable_entropy,
        "enable_trufflehog": payload.enable_trufflehog,
        "block_on_ci": payload.block_on_ci,
        "auto_rotate_supported": payload.auto_rotate_supported,
    })

    if existing:
        existing.connection_status = "connected"
        existing.protection_status = "protected"
        existing.default_branch = payload.default_branch
        existing.scan_config_json = scan_cfg
        existing.webhook_secret_hash = secret_hash
        db.commit()
        db.refresh(existing)
        repo = existing
    else:
        repo = Repository(
            full_name=full_name,
            owner=owner_part,
            name=name_part,
            default_branch=payload.default_branch,
            owner_user_id=current_user.id,
            connection_status="connected",
            protection_status="protected",
            scan_config_json=scan_cfg,
            webhook_secret_hash=secret_hash,
        )
        db.add(repo)
        db.commit()
        db.refresh(repo)

    return {
        "repository": _serialize_repo(db, repo),
        "webhook_secret_masked": f"{raw_secret[:10]}...{raw_secret[-4:]}",
        "integration_snippet": {
            "cli_install": "python cli/gss.py init",
            "reusable_workflow": "uses: sanjeewa618/GitOps-Secret-Shield/.github/workflows/reusable-secret-shield.yml@main",
        },
    }


@router.get("/repositories/{repo_id}")
def get_repository(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    repo = _get_authorized_repo(db, repo_id, current_user)
    return _serialize_repo(db, repo)


@router.patch("/repositories/{repo_id}")
def update_repository_config(
    repo_id: int,
    payload: RepositoryConfigUpdate,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    repo = _get_authorized_repo(db, repo_id, current_user)
    cfg = json.loads(repo.scan_config_json) if repo.scan_config_json else {}
    if payload.default_branch is not None:
        repo.default_branch = payload.default_branch
    for field in ("enable_entropy", "enable_trufflehog", "block_on_ci", "auto_rotate_supported"):
        val = getattr(payload, field)
        if val is not None:
            cfg[field] = val
    repo.scan_config_json = json.dumps(cfg)
    db.commit()
    db.refresh(repo)
    return _serialize_repo(db, repo)


@router.delete("/repositories/{repo_id}")
def disconnect_repository(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    repo = _get_authorized_repo(db, repo_id, current_user)
    repo.connection_status = "disconnected"
    repo.protection_status = "disconnected"
    db.commit()
    return {"success": True, "repository_id": repo.id, "connection_status": "disconnected"}


@router.get("/repositories/{repo_id}/status")
def get_repository_security_status(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    repo = _get_authorized_repo(db, repo_id, current_user)
    data = _serialize_repo(db, repo)
    return {
        "repository_id": repo.id,
        "full_name": repo.full_name,
        "connection_status": repo.connection_status,
        "protection_status": "at_risk" if data["open_incidents"] > 0 else repo.protection_status,
        "open_incidents": data["open_incidents"],
        "total_scans": data["total_scans"],
        "last_scan_at": data["last_scan_at"],
    }


@router.get("/repositories/{repo_id}/scans")
def list_repository_scans(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    repo = _get_authorized_repo(db, repo_id, current_user)
    scans = list(
        db.scalars(
            select(SecurityScan)
            .where(SecurityScan.repository_id == repo.id)
            .order_by(desc(SecurityScan.created_at))
            .limit(100)
        ).all()
    )
    return {
        "repository_id": repo.id,
        "total": len(scans),
        "scans": [
            {
                "scan_id": s.scan_id,
                "repository_id": s.repository_id,
                "repository_name": s.repository_name,
                "engine": s.engine,
                "status": s.status,
                "findings_count": s.findings_count,
                "duration_ms": s.duration_ms,
                "commit_sha": s.commit_sha,
                "branch": s.branch,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in scans
        ],
    }


# ── Security Scans APIs ───────────────────────────────────────────────────────

@router.get("/scans")
def list_scans(
    repository_id: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    query = select(SecurityScan)
    if current_user.role != "admin":
        query = query.where(SecurityScan.owner_user_id == current_user.id)
    if repository_id is not None:
        _get_authorized_repo(db, repository_id, current_user)
        query = query.where(SecurityScan.repository_id == repository_id)
    scans = list(db.scalars(query.order_by(desc(SecurityScan.created_at)).limit(limit)).all())
    return {
        "total": len(scans),
        "scans": [
            {
                "scan_id": s.scan_id,
                "repository_id": s.repository_id,
                "repository_name": s.repository_name,
                "engine": s.engine,
                "status": s.status,
                "findings_count": s.findings_count,
                "duration_ms": s.duration_ms,
                "commit_sha": s.commit_sha,
                "branch": s.branch,
                "summary": json.loads(s.summary_json) if s.summary_json else {},
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in scans
        ],
    }


@router.get("/scans/{scan_id}")
def get_scan_detail(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    scan = db.scalars(select(SecurityScan).where(SecurityScan.scan_id == scan_id)).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan '{scan_id}' not found")
    if current_user.role != "admin" and scan.owner_user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to scan result.")
    return {
        "scan_id": scan.scan_id,
        "repository_id": scan.repository_id,
        "repository_name": scan.repository_name,
        "engine": scan.engine,
        "status": scan.status,
        "findings_count": scan.findings_count,
        "duration_ms": scan.duration_ms,
        "commit_sha": scan.commit_sha,
        "branch": scan.branch,
        "summary": json.loads(scan.summary_json) if scan.summary_json else {},
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


def _build_rules_config(repo: Repository) -> DetectionRulesConfig:
    cfg_dict = json.loads(repo.scan_config_json) if repo.scan_config_json else {}
    return DetectionRulesConfig(
        enable_entropy_detection=cfg_dict.get("enable_entropy", True),
        enable_context_detection=cfg_dict.get("enable_entropy", True),
    )


def _persist_scan_results(
    db: Session,
    repo: Repository,
    current_user: UserInDB,
    findings: List[Dict[str, Any]],
    duration_ms: float,
    branch: str,
    commit_sha: str,
    engine: str,
    files_scanned: Optional[int] = None,
    commits_scanned: Optional[int] = None,
) -> Dict[str, Any]:
    """Persist deduplicated masked incidents & SecurityScan report (shared by snippet and GitHub scans)."""
    created_incidents: List[str] = []
    seen_inc_ids: set = set()
    for f in findings:
        inc, _ = IncidentService.create_or_get_incident(
            db,
            IncidentCreate(
                repository=repo.full_name,
                commit_sha=f.get("commit_sha") or commit_sha,
                author=f.get("author") or current_user.username,
                detector_name=f["detector_name"],
                secret_masked=f["raw_secret_masked"],
                file_path=f["file_path"],
                line_number=f["line_number"],
                severity=f["severity"],
                status=IncidentStatus.ROTATION_REQUIRED.value,
                remediation_status="rotation_required",
                remediation_notes=f"Detected during {engine} scan ({branch})",
                secret_fingerprint=f["secret_fingerprint"],
                secret_category=f["secret_category"],
                risk_score=f["risk_score"],
                risk_factors=f["risk_factors"],
                owner_user_id=repo.owner_user_id,
                repository_id=repo.id,
            ),
        )
        if inc.incident_id not in seen_inc_ids:
            seen_inc_ids.add(inc.incident_id)
            created_incidents.append(inc.incident_id)

    scan_status = "failed" if findings else "passed"
    repo.last_scan_at = datetime.now(timezone.utc)
    repo.protection_status = "at_risk" if findings else "protected"

    redacted_summary: Dict[str, Any] = {
        "findings": [
            {
                "detector_name": f["detector_name"],
                "severity": f["severity"],
                "risk_score": f["risk_score"],
                "secret_masked": f["raw_secret_masked"],
                "file_path": f["file_path"],
                "line_number": f["line_number"],
            }
            for f in findings[:100]
        ],
        "incident_ids": created_incidents,
    }
    if files_scanned is not None:
        redacted_summary["files_scanned"] = files_scanned
    if commits_scanned is not None:
        redacted_summary["commits_scanned"] = commits_scanned

    scan = SecurityScan(
        repository_id=repo.id,
        repository_name=repo.full_name,
        owner_user_id=repo.owner_user_id,
        engine=engine,
        status=scan_status,
        findings_count=len(findings),
        duration_ms=duration_ms,
        commit_sha=commit_sha,
        branch=branch,
        summary_json=json.dumps(redacted_summary),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    return {
        "scan_id": scan.scan_id,
        "repository": repo.full_name,
        "branch": branch,
        "commit_sha": commit_sha,
        "engine": engine,
        "status": scan.status,
        "findings_count": scan.findings_count,
        "files_scanned": files_scanned,
        "commits_scanned": commits_scanned,
        "duration_ms": scan.duration_ms,
        "incident_ids": created_incidents,
        "summary": redacted_summary,
    }


@router.post("/scans/run", status_code=status.HTTP_201_CREATED)
def run_repository_scan(
    payload: RunScanRequest,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Execute a tenant-scoped secret scan on submitted payload and record masked results + incidents."""
    repo = _get_authorized_repo(db, payload.repository_id, current_user)
    if repo.connection_status != "connected":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Repository is disconnected.")

    rules_cfg = _build_rules_config(repo)
    t0 = time.monotonic()
    findings = ScannerService.scan_text(payload.content, file_path=payload.file_path, rules_config=rules_cfg)
    duration_ms = round((time.monotonic() - t0) * 1000, 2)
    commit_sha = payload.commit_sha or f"scan_{secrets.token_hex(6)}"

    return _persist_scan_results(
        db=db,
        repo=repo,
        current_user=current_user,
        findings=findings,
        duration_ms=duration_ms,
        branch=payload.branch,
        commit_sha=commit_sha,
        engine="python_intelligence",
    )


def _scan_cloned_workspace(repo_dir: Path, rules_cfg: DetectionRulesConfig, scan_history: bool) -> Dict[str, Any]:
    """Walk non-binary files (and optional recent commits) inside an isolated shallow clone."""
    findings: List[Dict[str, Any]] = []
    seen_keys: set = set()
    files_scanned = 0

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_SCAN_DIRS]
        for fname in files:
            if fname in _SKIP_LOCKFILES:
                continue
            fpath = Path(root) / fname
            try:
                raw = fpath.read_bytes()
            except Exception:
                continue
            if not raw or b"\x00" in raw[:4096] or len(raw) > 1_048_576:
                continue
            files_scanned += 1
            rel = str(fpath.relative_to(repo_dir)).replace("\\", "/")
            text = raw.decode("utf-8", errors="replace")
            for f in ScannerService.scan_text(text, file_path=rel, rules_config=rules_cfg):
                k = (f["secret_fingerprint"], f["file_path"], f["line_number"])
                if k not in seen_keys:
                    seen_keys.add(k)
                    findings.append(f)

    commits_scanned = 0
    if scan_history:
        log_res = subprocess.run(
            ["git", "-C", str(repo_dir), "log", "-n", "15", "-p", "--no-color", "--format=COMMIT:%H:%an"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
        )
        if log_res.returncode == 0 and log_res.stdout:
            curr_sha = "HEAD"
            curr_author = "git-author"
            curr_file = "git_diff"
            for line in log_res.stdout.splitlines():
                if line.startswith("COMMIT:"):
                    parts = line.split(":", 2)
                    curr_sha = parts[1][:12] if len(parts) > 1 else "HEAD"
                    curr_author = parts[2] if len(parts) > 2 else "git-author"
                    commits_scanned += 1
                elif line.startswith("+++ b/"):
                    curr_file = line[6:].strip()
                elif line.startswith("+") and not line.startswith("+++"):
                    if curr_file.rsplit("/", 1)[-1] in _SKIP_LOCKFILES:
                        continue
                    for f in ScannerService.scan_text(line[1:], file_path=curr_file, rules_config=rules_cfg):
                        k = (f["secret_fingerprint"], f["file_path"], f["line_number"])
                        if k not in seen_keys:
                            seen_keys.add(k)
                            f["commit_sha"] = curr_sha
                            f["author"] = curr_author
                            findings.append(f)

    return {"findings": findings, "files_scanned": files_scanned, "commits_scanned": commits_scanned}


@router.post("/repositories/{repo_id}/scan-github", status_code=status.HTTP_201_CREATED)
def scan_live_github_repository(
    repo_id: int,
    payload: GitHubScanRequest = GitHubScanRequest(),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Clone a connected GitHub repository shallowly in isolation and scan all files + commits for exposed secrets."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    if repo.connection_status != "connected":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Repository is disconnected.")

    rules_cfg = _build_rules_config(repo)
    clone_url = f"https://github.com/{repo.owner}/{repo.name}.git"
    depth = "15" if payload.scan_history else "1"
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

    cmd = ["git"]
    if payload.github_token and payload.github_token.strip():
        basic = base64.b64encode(f"x-access-token:{payload.github_token.strip()}".encode("utf-8")).decode("ascii")
        cmd.extend(["-c", f"http.extraheader=AUTHORIZATION: basic {basic}"])
    cmd.extend(["clone", "--depth", depth])
    if payload.branch:
        cmd.extend(["--branch", payload.branch])

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="gss_gh_") as tmpdir:
        target_dir = Path(tmpdir) / "repo"
        try:
            res = subprocess.run(
                cmd + [clone_url, str(target_dir)],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=45,
            )
        except subprocess.TimeoutExpired:
            raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail="Timed out cloning GitHub repository.")

        if res.returncode != 0:
            err_msg = res.stderr.strip()
            if payload.github_token:
                err_msg = err_msg.replace(payload.github_token.strip(), "[REDACTED]")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to fetch '{repo.full_name}' from GitHub. Verify the repository/branch exists (or provide a GitHub Token if private). Details: {err_msg[:220]}",
            )

        sha_res = subprocess.run(
            ["git", "-C", str(target_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        branch_res = subprocess.run(
            ["git", "-C", str(target_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        commit_sha = sha_res.stdout.strip() or f"gh_{secrets.token_hex(4)}"
        actual_branch = payload.branch or branch_res.stdout.strip() or repo.default_branch

        scan_data = _scan_cloned_workspace(target_dir, rules_cfg, scan_history=payload.scan_history)

    duration_ms = round((time.monotonic() - t0) * 1000, 2)
    return _persist_scan_results(
        db=db,
        repo=repo,
        current_user=current_user,
        findings=scan_data["findings"],
        duration_ms=duration_ms,
        branch=actual_branch,
        commit_sha=commit_sha,
        engine="github_live_scanner",
        files_scanned=scan_data["files_scanned"],
        commits_scanned=scan_data["commits_scanned"],
    )


# ── Tenant-Isolated Analytics Overview ────────────────────────────────────────

@router.get("/analytics/overview")
def get_analytics_overview(
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Real database-backed analytics for the redesigned SaaS dashboard (strictly tenant-isolated)."""
    is_admin = current_user.role == "admin"

    repo_q = select(Repository)
    scan_q = select(SecurityScan)
    inc_q = select(Incident)
    if not is_admin:
        repo_q = repo_q.where(Repository.owner_user_id == current_user.id)
        scan_q = scan_q.where(SecurityScan.owner_user_id == current_user.id)
        inc_q = inc_q.where(Incident.owner_user_id == current_user.id)

    repos = list(db.scalars(repo_q).all())
    scans = list(db.scalars(scan_q.order_by(desc(SecurityScan.created_at)).limit(50)).all())
    incidents = list(db.scalars(inc_q.order_by(desc(Incident.created_at)).limit(200)).all())

    open_incidents = [i for i in incidents if i.status not in ("resolved", "rotated")]
    resolved_incidents = [i for i in incidents if i.status in ("resolved", "rotated")]
    rotated_incidents = [i for i in incidents if i.status == "rotated"]

    severity_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    daily_trend: Dict[str, Dict[str, int]] = {}
    for inc in incidents:
        sev = (inc.severity or "CRITICAL").upper()
        severity_dist[sev] = severity_dist.get(sev, 0) + 1
        day_key = inc.created_at.strftime("%Y-%m-%d") if inc.created_at else "unknown"
        if day_key not in daily_trend:
            daily_trend[day_key] = {"detected": 0, "rotated": 0}
        daily_trend[day_key]["detected"] += 1
        if inc.status == "rotated":
            daily_trend[day_key]["rotated"] += 1

    trend_series = [{"date": k, **daily_trend[k]} for k in sorted(daily_trend.keys())[-10:]]

    return {
        "cards": {
            "connected_repositories": len([r for r in repos if r.connection_status == "connected"]),
            "total_scans": len(scans),
            "secrets_detected": len(incidents),
            "open_incidents": len(open_incidents),
            "resolved_incidents": len(resolved_incidents),
            "successful_rotations": len(rotated_incidents),
        },
        "severity_distribution": severity_dist,
        "activity_trend": trend_series,
        "recent_scans": [
            {
                "scan_id": s.scan_id,
                "repository_name": s.repository_name,
                "status": s.status,
                "findings_count": s.findings_count,
                "engine": s.engine,
                "duration_ms": s.duration_ms,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in scans[:8]
        ],
    }


# ── GitHub App Integration (Stage 2) ──────────────────────────────────────────

@router.get("/github-app/status")
def github_app_status(
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Report GitHub App configuration readiness and active installations (no secrets exposed)."""
    app_id_configured = bool(os.getenv("GITHUB_APP_ID"))
    private_key_configured = bool(os.getenv("GITHUB_APP_PRIVATE_KEY_PATH") or os.getenv("GITHUB_APP_PRIVATE_KEY"))
    inst_q = select(GitHubInstallation)
    if current_user.role != "admin":
        inst_q = inst_q.where(GitHubInstallation.owner_user_id == current_user.id)
    installations = list(db.scalars(inst_q).all())

    return {
        "configured": app_id_configured and private_key_configured,
        "live_status": "configured" if (app_id_configured and private_key_configured) else "NOT_VERIFIED_EXTERNAL_APP_CREDS_REQUIRED",
        "least_privilege_permissions": {"contents": "read", "checks": "write", "pull_requests": "read"},
        "installations": [
            {
                "installation_id": i.installation_id,
                "account_login": i.account_login,
                "account_type": i.account_type,
                "status": i.status,
            }
            for i in installations
        ],
    }


@router.post("/github-app/webhook")
async def github_app_webhook(request: Request, db: Session = Depends(get_db)):
    """Handle GitHub App installation and installation_repositories events with HMAC-SHA256 verification."""
    secret = os.getenv("GITHUB_APP_WEBHOOK_SECRET") or os.getenv("GITHUB_WEBHOOK_SECRET")
    if not secret:
        raise HTTPException(status_code=500, detail="GitHub App webhook secret is not configured.")

    body = await request.body()
    sig = request.headers.get("X-Hub-Signature-256")
    if not sig or not GitHubService.verify_signature(body, secret, sig):
        raise HTTPException(status_code=401, detail="Invalid GitHub App webhook signature.")

    event = request.headers.get("X-GitHub-Event", "ping")
    payload = json.loads(body.decode("utf-8")) if body else {}

    if event == "installation":
        action = payload.get("action")
        inst_data = payload.get("installation", {})
        inst_id = inst_data.get("id")
        account = inst_data.get("account", {})
        if inst_id:
            existing = db.scalars(
                select(GitHubInstallation).where(GitHubInstallation.installation_id == inst_id)
            ).first()
            if action == "created" and not existing:
                db.add(
                    GitHubInstallation(
                        installation_id=inst_id,
                        account_login=account.get("login", "unknown"),
                        account_type=account.get("type", "User"),
                        permissions_json=json.dumps(inst_data.get("permissions", {"contents": "read"})),
                        status="active",
                    )
                )
            elif action == "deleted" and existing:
                existing.status = "uninstalled"
            db.commit()
        return {"status": "processed", "event": event, "action": action}

    if event == "installation_repositories":
        action = payload.get("action")
        inst_id = payload.get("installation", {}).get("id")
        if action == "removed":
            for r in payload.get("repositories_removed", []):
                full_name = r.get("full_name")
                repo = db.scalars(select(Repository).where(Repository.full_name == full_name)).first()
                if repo:
                    repo.connection_status = "disconnected"
                    repo.protection_status = "disconnected"
            db.commit()
        return {"status": "processed", "event": event, "action": action, "installation_id": inst_id}

    return {"status": "ignored", "event": event}
