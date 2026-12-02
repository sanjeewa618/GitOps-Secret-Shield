"""
Phase 5 API Routes – Multi-User Repository Management, Security Scans,
GitHub App Integration & Tenant-Isolated Dashboard Analytics
"""

import base64
import hashlib
import io
import json
import os
import re
import secrets
import subprocess
import tempfile
import threading
import time
import zipfile
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, Any, List

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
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


# ── GitHub Repository Explorer & Auto-Fix PR (Files, Commits, PRs) ────────────

_ORIG_HTTPX_GET = httpx.get
_GH_HTTP_CLIENT = httpx.Client(
    timeout=15.0,
    follow_redirects=True,
    limits=httpx.Limits(max_keepalive_connections=12, max_connections=24),
)
# Short-lived TTL cache (key -> (expires_monotonic, payload)) for instant folder/file navigation
_EXPLORER_CACHE: Dict[str, tuple[float, Any]] = {}
_EXPLORER_CACHE_TTL_S = 180.0
_ARCHIVE_INFLIGHT: set = set()
_ARCHIVE_LOCK = threading.Lock()
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _compute_repo_risk_map(db: Session, repo: Repository) -> Dict[str, Any]:
    """Build per-file and rolled-up per-folder exposure metadata from open repository incidents."""
    open_incs = list(
        db.scalars(
            select(Incident).where(
                Incident.repository_id == repo.id,
                Incident.status.notin_(["resolved", "rotated"]),
            )
        ).all()
    )
    files_map: Dict[str, Dict[str, Any]] = {}
    folders_map: Dict[str, Dict[str, Any]] = {}

    for inc in open_incs:
        fpath = (inc.file_path or "").strip().strip("/")
        if not fpath:
            continue
        sev = (inc.severity or "MEDIUM").upper()
        score = int(inc.risk_score or 0)
        det = inc.detector_name or inc.secret_category or "Exposed Secret"
        line_no = inc.line_number

        f_entry = files_map.setdefault(
            fpath,
            {"max_severity": sev, "max_risk_score": score, "count": 0, "risk_types": [], "lines": []},
        )
        f_entry["count"] += 1
        if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(f_entry["max_severity"], 0):
            f_entry["max_severity"] = sev
        f_entry["max_risk_score"] = max(f_entry["max_risk_score"], score)
        if det not in f_entry["risk_types"]:
            f_entry["risk_types"].append(det)
        if isinstance(line_no, int) and line_no not in f_entry["lines"]:
            f_entry["lines"].append(line_no)

        parts = fpath.split("/")
        for i in range(1, len(parts)):
            dpath = "/".join(parts[:i])
            d_entry = folders_map.setdefault(
                dpath,
                {
                    "max_severity": sev,
                    "max_risk_score": score,
                    "count": 0,
                    "affected_files": [],
                    "risk_types": [],
                },
            )
            d_entry["count"] += 1
            if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(d_entry["max_severity"], 0):
                d_entry["max_severity"] = sev
            d_entry["max_risk_score"] = max(d_entry["max_risk_score"], score)
            if fpath not in d_entry["affected_files"]:
                d_entry["affected_files"].append(fpath)
            if det not in d_entry["risk_types"]:
                d_entry["risk_types"].append(det)

    for f_entry in files_map.values():
        f_entry["lines"].sort()
    for d_entry in folders_map.values():
        d_entry["affected_file_count"] = len(d_entry["affected_files"])
        d_entry["affected_files"] = d_entry["affected_files"][:8]

    return {"files": files_map, "folders": folders_map}


def _preload_repo_archive_worker(
    cache_key: str,
    owner: str,
    name: str,
    ref: str,
    gh_headers: Dict[str, str],
) -> None:
    """Download repo zipball once in background so every subsequent file open is <5ms from RAM."""
    try:
        has_auth = bool(gh_headers.get("Authorization"))
        url = (
            f"https://api.github.com/repos/{owner}/{name}/zipball/{ref}"
            if has_auth
            else f"https://codeload.github.com/{owner}/{name}/zip/refs/heads/{ref}"
        )
        res = _GH_HTTP_CLIENT.get(url, headers=gh_headers if has_auth else {"User-Agent": "GitOps-Secret-Shield/5.0"}, timeout=20.0)
        if res.status_code != 200 and not has_auth:
            # Fallback for tag/commit ref when codeload branch path misses
            res = _GH_HTTP_CLIENT.get(
                f"https://api.github.com/repos/{owner}/{name}/zipball/{ref}",
                headers=gh_headers,
                timeout=20.0,
            )
        if res.status_code != 200 or len(res.content) > 25 * 1024 * 1024:
            return
        files_bytes: Dict[str, bytes] = {}
        with zipfile.ZipFile(io.BytesIO(res.content)) as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size > 1_048_576:
                    continue
                # Strip top-level GitHub zip root folder (e.g., owner-repo-sha/...)
                parts = info.filename.split("/", 1)
                if len(parts) < 2 or not parts[1]:
                    continue
                rel_path = parts[1].strip("/")
                if any(seg in _SKIP_SCAN_DIRS for seg in rel_path.split("/")):
                    continue
                try:
                    files_bytes[rel_path] = zf.read(info.filename)
                except Exception:
                    continue
        if files_bytes:
            _cache_set(cache_key, files_bytes)
    except Exception as exc:
        logger.debug("Background archive preload skipped for %s/%s: %s", owner, name, exc)
    finally:
        with _ARCHIVE_LOCK:
            _ARCHIVE_INFLIGHT.discard(cache_key)


def _schedule_archive_preload(owner: str, name: str, ref: str, archive_key: str, gh_headers: Dict[str, str]) -> None:
    if httpx.get is not _ORIG_HTTPX_GET or _cache_get(archive_key) is not None:
        return
    with _ARCHIVE_LOCK:
        if archive_key in _ARCHIVE_INFLIGHT:
            return
        _ARCHIVE_INFLIGHT.add(archive_key)
    threading.Thread(
        target=_preload_repo_archive_worker,
        args=(archive_key, owner, name, ref, dict(gh_headers)),
        daemon=True,
    ).start()


def _gh_get(url: str, **kwargs) -> httpx.Response:
    """Use persistent keep-alive client in production while honoring httpx.get mocks in tests."""
    if httpx.get is not _ORIG_HTTPX_GET:
        return httpx.get(url, **kwargs)
    return _GH_HTTP_CLIENT.get(url, **kwargs)


def _cache_get(key: str) -> Any:
    entry = _EXPLORER_CACHE.get(key)
    if not entry:
        return None
    exp, val = entry
    if time.monotonic() > exp:
        _EXPLORER_CACHE.pop(key, None)
        return None
    return val


def _cache_set(key: str, val: Any) -> None:
    if len(_EXPLORER_CACHE) > 256:
        _EXPLORER_CACHE.clear()
    _EXPLORER_CACHE[key] = (time.monotonic() + _EXPLORER_CACHE_TTL_S, val)


def _build_tree_map_from_recursive(tree_items: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Convert GitHub recursive git/trees payload into a dir_path -> sorted entries map."""
    tree_map: Dict[str, List[Dict[str, Any]]] = {"": []}
    for item in tree_items:
        full_path = (item.get("path") or "").strip("/")
        if not full_path:
            continue
        item_type = "dir" if item.get("type") == "tree" else "file"
        if "/" in full_path:
            parent, name = full_path.rsplit("/", 1)
        else:
            parent, name = "", full_path
        tree_map.setdefault(parent, []).append({
            "name": name,
            "path": full_path,
            "type": item_type,
            "size": item.get("size", 0) or 0,
            "sha": (item.get("sha") or "")[:10],
        })
        if item_type == "dir":
            tree_map.setdefault(full_path, [])
    for k in tree_map:
        tree_map[k].sort(key=lambda e: (0 if e["type"] == "dir" else 1, (e["name"] or "").lower()))
    return tree_map


def _github_api_headers(github_token: Optional[str]) -> Dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "GitOps-Secret-Shield/5.0",
    }
    tok = (github_token or "").strip() or os.getenv("GITHUB_TOKEN", "").strip()
    if tok and tok != "your_github_token_here":
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def _sanitize_subpath(subpath: str) -> str:
    cleaned = (subpath or "").strip().strip("/")
    if ".." in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid repository path.")
    return cleaned


def _raise_github_api_error(res: httpx.Response, repo_full_name: str) -> None:
    msg = ""
    try:
        msg = res.json().get("message", "")
    except Exception:
        msg = res.text[:160]
    if res.status_code in (401, 403):
        raise HTTPException(
            status_code=res.status_code,
            detail=f"GitHub API access denied or rate-limited for '{repo_full_name}'. Provide a GitHub PAT token if private or rate-limited. ({msg})",
        )
    if res.status_code == 404:
        raise HTTPException(
            status_code=404,
            detail=f"Repository/path not found on GitHub for '{repo_full_name}' (if private, enter your GitHub Token). ({msg})",
        )
    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"GitHub API error ({res.status_code}): {msg}")


@router.get("/repositories/{repo_id}/tree")
def explore_repository_tree(
    repo_id: int,
    path: str = Query(default="", max_length=512),
    ref: Optional[str] = Query(default=None, max_length=64),
    refresh: bool = Query(default=False),
    x_github_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Browse folders and files in a connected GitHub repository (recursive TTL cached)."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    safe_path = _sanitize_subpath(path)
    target_ref = ref or repo.default_branch
    tok_sig = hashlib.sha256((x_github_token or "").encode("utf-8")).hexdigest()[:8]
    tree_cache_key = f"treemap:{repo.id}:{target_ref}:{tok_sig}"
    archive_key = f"archive:{repo.id}:{target_ref}:{tok_sig}"
    gh_headers = _github_api_headers(x_github_token)
    risk_map = _compute_repo_risk_map(db, repo) if safe_path == "" else None

    if not refresh:
        cached_map = _cache_get(tree_cache_key)
        if isinstance(cached_map, dict) and safe_path in cached_map:
            _schedule_archive_preload(repo.owner, repo.name, target_ref, archive_key, gh_headers)
            return {
                "repository": repo.full_name,
                "path": safe_path,
                "entries": cached_map[safe_path],
                "tree_map": cached_map if safe_path == "" else None,
                "risk_map": risk_map,
            }

    # Fast path: single recursive Git Tree API call fetches entire repo folder hierarchy at once
    rec_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/git/trees/{target_ref}"
    rec_res = _gh_get(rec_url, headers=gh_headers, params={"recursive": "1"}, timeout=15)
    if rec_res is not None and rec_res.status_code == 200:
        rec_json = rec_res.json()
        if isinstance(rec_json, dict) and isinstance(rec_json.get("tree"), list) and not rec_json.get("truncated"):
            tree_map = _build_tree_map_from_recursive(rec_json["tree"])
            _cache_set(tree_cache_key, tree_map)
            _schedule_archive_preload(repo.owner, repo.name, target_ref, archive_key, gh_headers)
            return {
                "repository": repo.full_name,
                "path": safe_path,
                "entries": tree_map.get(safe_path, []),
                "tree_map": tree_map if safe_path == "" else None,
                "risk_map": risk_map,
            }

    # Fallback: GitHub Contents API for single directory
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/contents"
    if safe_path:
        api_url = f"{api_url}/{safe_path}"
    params = {"ref": ref} if ref else {"ref": repo.default_branch}

    res = _gh_get(api_url, headers=gh_headers, params=params, timeout=15)
    if res.status_code == 404 and not ref:
        res = _gh_get(api_url, headers=gh_headers, timeout=15)
    if res.status_code != 200:
        _raise_github_api_error(res, repo.full_name)

    data = res.json()
    if not isinstance(data, list):
        data = [data]

    entries = [
        {
            "name": item.get("name"),
            "path": item.get("path"),
            "type": item.get("type"),  # "dir" | "file"
            "size": item.get("size", 0),
            "sha": (item.get("sha") or "")[:10],
        }
        for item in data
    ]
    entries.sort(key=lambda e: (0 if e["type"] == "dir" else 1, (e["name"] or "").lower()))
    return {"repository": repo.full_name, "path": safe_path, "entries": entries, "risk_map": risk_map}


def _build_file_preview_payload(
    repo: Repository,
    safe_path: str,
    file_sha: Optional[str],
    raw_bytes: bytes,
) -> Dict[str, Any]:
    """Scan raw file bytes and build the masked line-by-line code preview payload."""
    if b"\x00" in raw_bytes[:4096]:
        return {
            "repository": repo.full_name,
            "path": safe_path,
            "sha": file_sha,
            "binary": True,
            "lines": [],
            "findings": [],
        }

    text = raw_bytes.decode("utf-8", errors="replace")
    findings = ScannerService.scan_text(text, file_path=safe_path, rules_config=_build_rules_config(repo))
    findings_by_line: Dict[int, List[Dict[str, Any]]] = {}
    for f in findings:
        findings_by_line.setdefault(f["line_number"], []).append({
            "detector_name": f["detector_name"],
            "severity": f["severity"],
            "risk_score": f["risk_score"],
            "secret_masked": f["raw_secret_masked"],
        })

    rendered_lines = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line_findings = findings_by_line.get(idx, [])
        display_text = raw_line
        if line_findings:
            for lf in line_findings:
                display_text = f"[EXPOSED {lf['severity']} · {lf['detector_name']} · {lf['secret_masked']}]"
        rendered_lines.append({
            "line_number": idx,
            "text": display_text,
            "flagged": len(line_findings) > 0,
            "findings": line_findings,
        })

    return {
        "repository": repo.full_name,
        "path": safe_path,
        "sha": file_sha,
        "binary": False,
        "total_lines": len(rendered_lines),
        "lines": rendered_lines[:800],
        "findings": [
            {
                "detector_name": f["detector_name"],
                "severity": f["severity"],
                "risk_score": f["risk_score"],
                "secret_masked": f["raw_secret_masked"],
                "line_number": f["line_number"],
            }
            for f in findings
        ],
    }


@router.get("/repositories/{repo_id}/file")
def explore_repository_file(
    repo_id: int,
    path: str = Query(..., min_length=1, max_length=512),
    ref: Optional[str] = Query(default=None, max_length=64),
    refresh: bool = Query(default=False),
    x_github_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Open a file in a connected GitHub repository and highlight secret-flagged lines safely."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    safe_path = _sanitize_subpath(path)
    if not safe_path:
        raise HTTPException(status_code=400, detail="File path is required.")

    target_ref = ref or repo.default_branch
    tok_sig = hashlib.sha256((x_github_token or "").encode("utf-8")).hexdigest()[:8]
    file_cache_key = f"file:{repo.id}:{target_ref}:{safe_path}:{tok_sig}"
    archive_key = f"archive:{repo.id}:{target_ref}:{tok_sig}"

    if not refresh:
        cached_file = _cache_get(file_cache_key)
        if cached_file is not None:
            return cached_file

        # 1st ultra-fast path: preloaded RAM archive (< 5ms, zero GitHub HTTP requests)
        archive_files = _cache_get(archive_key)
        if isinstance(archive_files, dict) and safe_path in archive_files:
            payload_out = _build_file_preview_payload(repo, safe_path, None, archive_files[safe_path])
            _cache_set(file_cache_key, payload_out)
            return payload_out

    gh_headers = _github_api_headers(x_github_token)

    # 2nd fast path (production public repos): raw.githubusercontent.com CDN skips JSON/base64 API overhead
    if httpx.get is _ORIG_HTTPX_GET and not gh_headers.get("Authorization"):
        raw_url = f"https://raw.githubusercontent.com/{repo.owner}/{repo.name}/{target_ref}/{safe_path}"
        try:
            raw_res = _GH_HTTP_CLIENT.get(raw_url, timeout=10.0)
            if raw_res.status_code == 200 and len(raw_res.content) <= 1_048_576:
                payload_out = _build_file_preview_payload(repo, safe_path, None, raw_res.content)
                _cache_set(file_cache_key, payload_out)
                return payload_out
        except Exception:
            pass

    # Fallback / authenticated path: GitHub Contents API
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/contents/{safe_path}"
    params = {"ref": ref} if ref else {"ref": repo.default_branch}
    res = _gh_get(api_url, headers=gh_headers, params=params, timeout=15)
    if res.status_code == 404 and not ref:
        res = _gh_get(api_url, headers=gh_headers, timeout=15)
    if res.status_code != 200:
        _raise_github_api_error(res, repo.full_name)

    meta = res.json()
    if meta.get("type") != "file":
        raise HTTPException(status_code=400, detail="Target path is not a file.")
    if meta.get("size", 0) > 1_048_576:
        raise HTTPException(status_code=400, detail="File exceeds 1 MB preview limit.")

    encoded = (meta.get("content") or "").replace("\n", "")
    try:
        raw_bytes = base64.b64decode(encoded) if encoded else b""
    except Exception:
        raise HTTPException(status_code=400, detail="Unable to decode file content.")

    payload_out = _build_file_preview_payload(repo, safe_path, meta.get("sha"), raw_bytes)
    _cache_set(file_cache_key, payload_out)
    return payload_out


def _invalidate_repo_explorer_cache(repo_id: int) -> None:
    """Drop cached tree/file/archive entries for a repository after a commit/push."""
    prefixes = (f"treemap:{repo_id}:", f"file:{repo_id}:", f"archive:{repo_id}:")
    for k in [key for key in list(_EXPLORER_CACHE.keys()) if key.startswith(prefixes)]:
        _EXPLORER_CACHE.pop(k, None)


def _auto_sanitize_code_lines(text: str, file_path: str, findings: List[Dict[str, Any]]) -> str:
    """Generate a ready-to-review sanitized version replacing flagged secret lines with env lookups."""
    lines = text.splitlines()
    flagged_lines = {f["line_number"] for f in findings if isinstance(f.get("line_number"), int)}
    is_python = file_path.lower().endswith(".py")
    for ln_no in sorted(flagged_lines):
        idx = ln_no - 1
        if 0 <= idx < len(lines):
            orig = lines[idx]
            indent = orig[: len(orig) - len(orig.lstrip())]
            if "=" in orig:
                lhs = orig.split("=", 1)[0].rstrip()
                env_key = re.sub(r"[^A-Za-z0-9_]", "_", lhs.strip()).upper() or "SECRET_VALUE"
                if is_python:
                    lines[idx] = f'{lhs} = os.getenv("{env_key}", "")  # Remediated by GitOps Secret Shield'
                else:
                    lines[idx] = f"{lhs}=${{{env_key}}}"
            elif ":" in orig:
                lhs = orig.split(":", 1)[0].rstrip()
                env_key = re.sub(r"[^A-Za-z0-9_]", "_", lhs.strip()).upper() or "SECRET_VALUE"
                lines[idx] = f"{lhs}: ${{{env_key}}}"
            else:
                lines[idx] = f"{indent}# [REMOVED BY GITOPS SECRET SHIELD - MOVE SECRET TO VAULT / ENV]"
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


@router.get("/repositories/{repo_id}/file/editable")
def get_editable_repository_file(
    repo_id: int,
    path: str = Query(..., min_length=1, max_length=512),
    ref: Optional[str] = Query(default=None, max_length=64),
    x_github_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Fetch latest file text, GitHub blob SHA, and suggested sanitized code for in-explorer editing."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    safe_path = _sanitize_subpath(path)
    if not safe_path:
        raise HTTPException(status_code=400, detail="File path is required.")

    target_ref = ref or repo.default_branch
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/contents/{safe_path}"
    params = {"ref": target_ref}
    gh_headers = _github_api_headers(x_github_token)
    res = _gh_get(api_url, headers=gh_headers, params=params, timeout=15)
    if res.status_code == 404 and not ref:
        res = _gh_get(api_url, headers=gh_headers, timeout=15)
    if res.status_code != 200:
        _raise_github_api_error(res, repo.full_name)

    meta = res.json()
    if meta.get("type") != "file":
        raise HTTPException(status_code=400, detail="Target path is not a file.")
    if meta.get("size", 0) > 1_048_576:
        raise HTTPException(status_code=400, detail="File exceeds 1 MB editor limit.")

    encoded = (meta.get("content") or "").replace("\n", "")
    raw_bytes = base64.b64decode(encoded) if encoded else b""
    if b"\x00" in raw_bytes[:4096]:
        raise HTTPException(status_code=400, detail="Binary files cannot be edited in text editor.")

    text = raw_bytes.decode("utf-8", errors="replace")
    findings = ScannerService.scan_text(text, file_path=safe_path, rules_config=_build_rules_config(repo))
    sanitized_suggestion = _auto_sanitize_code_lines(text, safe_path, findings)

    return {
        "repository": repo.full_name,
        "path": safe_path,
        "branch": target_ref,
        "sha": meta.get("sha"),
        "content": text,
        "sanitized_content": sanitized_suggestion,
        "findings": [
            {
                "detector_name": f["detector_name"],
                "severity": f["severity"],
                "risk_score": f["risk_score"],
                "secret_masked": f["raw_secret_masked"],
                "line_number": f["line_number"],
            }
            for f in findings
        ],
    }


class ScanPreviewRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=512)
    content: str = Field(..., max_length=1_048_576)


@router.post("/repositories/{repo_id}/file/scan-preview")
def scan_editor_preview(
    repo_id: int,
    payload: ScanPreviewRequest,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Run live secret scan on edited buffer before committing to GitHub."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    safe_path = _sanitize_subpath(payload.file_path)
    findings = ScannerService.scan_text(payload.content, file_path=safe_path, rules_config=_build_rules_config(repo))
    return {
        "clean": len(findings) == 0,
        "findings_count": len(findings),
        "findings": [
            {
                "detector_name": f["detector_name"],
                "severity": f["severity"],
                "risk_score": f["risk_score"],
                "secret_masked": f["raw_secret_masked"],
                "line_number": f["line_number"],
            }
            for f in findings
        ],
    }


class CommitFileRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=512)
    content: str = Field(..., max_length=1_048_576)
    commit_message: str = Field(..., min_length=3, max_length=240)
    branch: Optional[str] = Field(default=None, max_length=64)
    sha: Optional[str] = Field(default=None, max_length=128)
    create_pr: bool = False
    allow_with_secrets: bool = False
    github_token: Optional[str] = Field(default=None, max_length=256)


@router.post("/repositories/{repo_id}/file/commit")
def commit_and_push_repository_file(
    repo_id: int,
    payload: CommitFileRequest,
    x_github_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Commit edited file directly to GitHub branch (or open PR) and auto-resolve remediated file incidents."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    safe_path = _sanitize_subpath(payload.file_path)
    if not safe_path:
        raise HTTPException(status_code=400, detail="File path is required.")

    tok = (payload.github_token or x_github_token or os.getenv("GITHUB_TOKEN", "")).strip()
    if not tok or tok == "your_github_token_here":
        raise HTTPException(
            status_code=400,
            detail="GitHub PAT with Contents Read & Write ('repo' scope) is required to commit and push.",
        )

    findings = ScannerService.scan_text(payload.content, file_path=safe_path, rules_config=_build_rules_config(repo))
    if findings and not payload.allow_with_secrets:
        lines_str = ", ".join(str(f["line_number"]) for f in findings[:5])
        raise HTTPException(
            status_code=400,
            detail=f"Cannot push: {len(findings)} secret(s) still detected in edited content (line(s): {lines_str}). Remove the secrets first or enable override.",
        )

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "GitOps-Secret-Shield/5.0",
        "Authorization": f"Bearer {tok}",
    }
    base_branch = (payload.branch or repo.default_branch or "main").strip()
    target_branch = base_branch

    # Resolve latest file SHA if not provided
    file_sha = payload.sha
    if not file_sha:
        meta_res = _gh_get(
            f"https://api.github.com/repos/{repo.owner}/{repo.name}/contents/{safe_path}",
            headers=headers,
            params={"ref": base_branch},
            timeout=15,
        )
        if meta_res.status_code != 200:
            _raise_github_api_error(meta_res, repo.full_name)
        file_sha = meta_res.json().get("sha")

    if payload.create_pr:
        ref_res = _gh_get(
            f"https://api.github.com/repos/{repo.owner}/{repo.name}/git/ref/heads/{base_branch}",
            headers=headers,
            timeout=15,
        )
        if ref_res.status_code != 200:
            _raise_github_api_error(ref_res, repo.full_name)
        base_sha = ref_res.json()["object"]["sha"]
        target_branch = f"secret-shield-fix-{secrets.token_hex(3)}"
        br_res = httpx.post(
            f"https://api.github.com/repos/{repo.owner}/{repo.name}/git/refs",
            headers=headers,
            json={"ref": f"refs/heads/{target_branch}", "sha": base_sha},
            timeout=15,
        )
        if br_res.status_code not in (200, 201):
            _raise_github_api_error(br_res, repo.full_name)

    put_res = httpx.put(
        f"https://api.github.com/repos/{repo.owner}/{repo.name}/contents/{safe_path}",
        headers=headers,
        json={
            "message": payload.commit_message.strip(),
            "content": base64.b64encode(payload.content.encode("utf-8")).decode("ascii"),
            "sha": file_sha,
            "branch": target_branch,
        },
        timeout=20,
    )
    if put_res.status_code == 409:
        raise HTTPException(
            status_code=409,
            detail="GitHub conflict (409): this file was modified on GitHub. Reload Edit Mode to get the latest version.",
        )
    if put_res.status_code in (403, 422):
        err_msg = ""
        try:
            err_msg = put_res.json().get("message", "")
        except Exception:
            err_msg = put_res.text[:180]
        hint = "Try 'Commit to New Branch & Open PR' if branch protection is enabled on this branch."
        raise HTTPException(status_code=put_res.status_code, detail=f"GitHub rejected push ({put_res.status_code}): {err_msg}. {hint}")
    if put_res.status_code not in (200, 201):
        _raise_github_api_error(put_res, repo.full_name)

    put_data = put_res.json()
    commit_info = put_data.get("commit", {})
    commit_sha = commit_info.get("sha", "")
    commit_url = commit_info.get("html_url")
    new_file_sha = (put_data.get("content") or {}).get("sha")

    pr_number = None
    pr_url = None
    if payload.create_pr:
        pr_res = httpx.post(
            f"https://api.github.com/repos/{repo.owner}/{repo.name}/pulls",
            headers=headers,
            json={
                "title": payload.commit_message.strip(),
                "head": target_branch,
                "base": base_branch,
                "body": (
                    f"Committed via **GitOps Secret Shield Repository Explorer**.\n\n"
                    f"- File edited: `{safe_path}`\n"
                    f"- Secret findings remaining in buffer: `{len(findings)}`\n"
                ),
            },
            timeout=15,
        )
        if pr_res.status_code not in (200, 201):
            _raise_github_api_error(pr_res, repo.full_name)
        pr_json = pr_res.json()
        pr_number = pr_json.get("number")
        pr_url = pr_json.get("html_url")

    # Clear stale explorer cache and auto-resolve open incidents for this file on direct clean push
    _invalidate_repo_explorer_cache(repo.id)
    resolved_count = 0
    if not payload.create_pr and len(findings) == 0:
        open_file_incs = list(
            db.scalars(
                select(Incident).where(
                    Incident.repository_id == repo.id,
                    Incident.file_path == safe_path,
                    Incident.status.notin_(["resolved", "rotated"]),
                )
            ).all()
        )
        for inc in open_file_incs:
            inc.status = IncidentStatus.RESOLVED.value
            inc.remediation_status = "resolved"
            inc.remediation_notes = f"Remediated & pushed to {target_branch} ({commit_sha[:7]}) via Explorer"
            resolved_count += 1

        remaining_open = db.scalar(
            select(func.count(Incident.id)).where(
                Incident.repository_id == repo.id,
                Incident.status.notin_(["resolved", "rotated"]),
            )
        ) or 0
        repo.protection_status = "protected" if remaining_open == 0 else "at_risk"
        db.commit()

    return {
        "status": "pr_created" if payload.create_pr else "committed",
        "repository": repo.full_name,
        "path": safe_path,
        "branch": target_branch,
        "commit_sha": commit_sha,
        "short_sha": commit_sha[:7] if commit_sha else "",
        "commit_url": commit_url,
        "new_file_sha": new_file_sha,
        "pr_number": pr_number,
        "pr_url": pr_url,
        "resolved_incidents_count": resolved_count,
        "remaining_findings_count": len(findings),
        "risk_map": _compute_repo_risk_map(db, repo),
    }


@router.get("/repositories/{repo_id}/commits")
def explore_repository_commits(
    repo_id: int,
    branch: Optional[str] = Query(default=None, max_length=64),
    x_github_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Fetch recent commit history from GitHub for a connected repository."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/commits"
    params: Dict[str, Any] = {"per_page": 20}
    if branch:
        params["sha"] = branch

    res = _gh_get(api_url, headers=_github_api_headers(x_github_token), params=params, timeout=15)
    if res.status_code != 200:
        _raise_github_api_error(res, repo.full_name)

    commits = []
    for c in res.json():
        commit_info = c.get("commit", {})
        author_info = commit_info.get("author", {})
        msg = (commit_info.get("message") or "").splitlines()[0]
        if ScannerService.scan_text(msg, file_path="commit_msg"):
            msg = "[REDACTED – potential secret in commit message]"
        commits.append({
            "sha": c.get("sha", ""),
            "short_sha": (c.get("sha") or "")[:7],
            "message": msg[:180],
            "author": author_info.get("name") or (c.get("author") or {}).get("login") or "unknown",
            "date": author_info.get("date"),
            "html_url": c.get("html_url"),
        })
    return {"repository": repo.full_name, "commits": commits}


@router.get("/repositories/{repo_id}/pulls")
def explore_repository_pulls(
    repo_id: int,
    state: str = Query(default="all", pattern=r"^(open|closed|all)$"),
    x_github_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Fetch Pull Requests from GitHub for a connected repository."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/pulls"
    res = _gh_get(
        api_url,
        headers=_github_api_headers(x_github_token),
        params={"state": state, "per_page": 20},
        timeout=15,
    )
    if res.status_code != 200:
        _raise_github_api_error(res, repo.full_name)

    pulls = [
        {
            "number": p.get("number"),
            "title": p.get("title"),
            "state": "merged" if p.get("merged_at") else p.get("state"),
            "author": (p.get("user") or {}).get("login") or "unknown",
            "head_ref": (p.get("head") or {}).get("ref"),
            "base_ref": (p.get("base") or {}).get("ref"),
            "created_at": p.get("created_at"),
            "html_url": p.get("html_url"),
        }
        for p in res.json()
    ]
    return {"repository": repo.full_name, "pulls": pulls}


class RemediatePRRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=512)
    line_number: int = Field(..., ge=1)
    base_branch: Optional[str] = Field(default=None, max_length=64)
    github_token: str = Field(..., min_length=8, max_length=256)


@router.post("/repositories/{repo_id}/remediate-pr", status_code=status.HTTP_201_CREATED)
def create_github_remediation_pr(
    repo_id: int,
    payload: RemediatePRRequest,
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(get_current_user),
):
    """Create a remediation Pull Request on GitHub replacing the exposed secret line with an env lookup."""
    repo = _get_authorized_repo(db, repo_id, current_user)
    safe_path = _sanitize_subpath(payload.file_path)
    tok = payload.github_token.strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "GitOps-Secret-Shield/5.0",
        "Authorization": f"Bearer {tok}",
    }

    # 1. Get target base branch head SHA
    repo_meta = httpx.get(f"https://api.github.com/repos/{repo.owner}/{repo.name}", headers=headers, timeout=15)
    if repo_meta.status_code != 200:
        _raise_github_api_error(repo_meta, repo.full_name)
    base_branch = payload.base_branch or repo_meta.json().get("default_branch") or repo.default_branch

    ref_res = httpx.get(
        f"https://api.github.com/repos/{repo.owner}/{repo.name}/git/ref/heads/{base_branch}",
        headers=headers, timeout=15,
    )
    if ref_res.status_code != 200:
        _raise_github_api_error(ref_res, repo.full_name)
    base_sha = ref_res.json()["object"]["sha"]

    # 2. Fetch current file content & SHA
    file_res = httpx.get(
        f"https://api.github.com/repos/{repo.owner}/{repo.name}/contents/{safe_path}",
        headers=headers, params={"ref": base_branch}, timeout=15,
    )
    if file_res.status_code != 200:
        _raise_github_api_error(file_res, repo.full_name)
    file_json = file_res.json()
    file_sha = file_json["sha"]
    orig_text = base64.b64decode(file_json["content"].replace("\n", "")).decode("utf-8", errors="replace")
    lines = orig_text.splitlines()
    if payload.line_number > len(lines):
        raise HTTPException(status_code=400, detail="Line number exceeds file length.")

    target_line = lines[payload.line_number - 1]
    if "=" in target_line:
        lhs = target_line.split("=", 1)[0].rstrip()
        env_key = re.sub(r"[^A-Za-z0-9_]", "_", lhs.strip()).upper() or "SECRET_VALUE"
        if safe_path.endswith(".py"):
            lines[payload.line_number - 1] = f'{lhs} = os.getenv("{env_key}", "")  # Remediated by GitOps Secret Shield'
        else:
            lines[payload.line_number - 1] = f"{lhs}=${{{env_key}}}"
    else:
        lines[payload.line_number - 1] = "# [REMOVED BY GITOPS SECRET SHIELD – MOVE SECRET TO VAULT / ENV]"
    updated_text = "\n".join(lines) + ("\n" if orig_text.endswith("\n") else "")

    # 3. Create remediation branch
    new_branch = f"secret-shield-fix-{secrets.token_hex(3)}"
    br_res = httpx.post(
        f"https://api.github.com/repos/{repo.owner}/{repo.name}/git/refs",
        headers=headers,
        json={"ref": f"refs/heads/{new_branch}", "sha": base_sha},
        timeout=15,
    )
    if br_res.status_code not in (200, 201):
        _raise_github_api_error(br_res, repo.full_name)

    # 4. Commit updated file
    put_res = httpx.put(
        f"https://api.github.com/repos/{repo.owner}/{repo.name}/contents/{safe_path}",
        headers=headers,
        json={
            "message": f"chore(security): remediate exposed credential in {safe_path}:{payload.line_number}",
            "content": base64.b64encode(updated_text.encode("utf-8")).decode("ascii"),
            "sha": file_sha,
            "branch": new_branch,
        },
        timeout=15,
    )
    if put_res.status_code not in (200, 201):
        _raise_github_api_error(put_res, repo.full_name)

    # 5. Open Pull Request
    pr_res = httpx.post(
        f"https://api.github.com/repos/{repo.owner}/{repo.name}/pulls",
        headers=headers,
        json={
            "title": f"🛡️ Remediate exposed secret in {safe_path}:{payload.line_number}",
            "head": new_branch,
            "base": base_branch,
            "body": (
                f"Automated remediation generated by **GitOps Secret Shield**.\n\n"
                f"- File: `{safe_path}` (line {payload.line_number})\n"
                f"- Action: Replaced hardcoded credential with environment / Vault lookup.\n"
                f"- Next step: Rotate the previously exposed credential immediately."
            ),
        },
        timeout=15,
    )
    if pr_res.status_code not in (200, 201):
        _raise_github_api_error(pr_res, repo.full_name)

    pr_data = pr_res.json()
    return {
        "status": "pr_created",
        "repository": repo.full_name,
        "branch": new_branch,
        "pr_number": pr_data.get("number"),
        "pr_url": pr_data.get("html_url"),
    }
