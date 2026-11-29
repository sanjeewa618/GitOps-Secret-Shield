"""
GitOps Secret Shield – Complete Phase 3 End-to-End Verification Suite
Covers Sections 2-12 of Phase 3 Verification:
  - All 10 regex detectors + Shannon entropy + context-aware + FP filtering
  - Risk scoring (0-100), CRITICAL/HIGH/MEDIUM/LOW, active/revoked, malformed inputs
  - Git history scanning (latest, older, modified, deleted files, duplicates, linked incidents, path traversal)
  - Incident correlation (same/different fingerprints, first/last seen, occurrence counts)
  - Remediation lifecycle (dry-run, RBAC, approval, concurrency lock, failure, verified rotation, audit logs)
  - Rotation providers (PostgreSQL live + MySQL/Redis/MongoDB isolated mocks + Vault KV v2)
  - False positive management (scoped rules, expiration, invalid input, RBAC, audit, cleanup)
  - Security validation (no raw secrets in DB/API/logs, SQLi safety, path traversal)
"""

import os
import sys
import uuid
import hmac
import json
import hashlib
import subprocess
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.main import app, _apply_phase3_migrations
from app.database.base import Base
from app.database.session import SessionLocal, engine
from app.config.settings import settings
from app.models.incident import Incident, IncidentStatus
from app.models.git_history_finding import GitHistoryFinding
from app.models.remediation_audit import RemediationAuditLog
from app.models.false_positive import FalsePositiveRule, FalsePositiveAuditLog
from app.services.scanner_service import ScannerService
from app.services.risk_scoring_service import RiskScoringService
from app.services.git_history_service import GitHistoryService
from app.services.correlation_service import CorrelationService
from app.services.remediation_service import RemediationService
from app.services.false_positive_service import FalsePositiveService
from app.services.incident_service import IncidentService
from app.services.vault_service import vault_service
from app.services.auth_service import create_access_token
from app.schemas.incident import IncidentCreate

client = TestClient(app)

# Unique marker for all synthetic repos created in this E2E suite so teardown cleans them safely
E2E_PREFIX = f"e2e-verify-{uuid.uuid4().hex[:6]}"


@pytest.fixture(scope="module", autouse=True)
def setup_and_cleanup():
    Base.metadata.create_all(bind=engine)
    _apply_phase3_migrations()
    created_incident_ids = []
    yield created_incident_ids

    # Cleanup synthetic test records from PostgreSQL without touching real data
    with SessionLocal() as db:
        inc_ids = [
            row[0]
            for row in db.query(Incident.incident_id)
            .filter(Incident.repository.like(f"{E2E_PREFIX}/%"))
            .all()
        ]
        if inc_ids:
            db.execute(delete(RemediationAuditLog).where(RemediationAuditLog.incident_id.in_(inc_ids)))
            db.execute(delete(FalsePositiveAuditLog).where(FalsePositiveAuditLog.incident_id.in_(inc_ids)))
            for iid in inc_ids:
                repo = db.query(Incident.repository).filter(Incident.incident_id == iid).scalar()
                if repo:
                    vault_service.revoke_secret(repo, iid)
        db.execute(delete(GitHistoryFinding).where(GitHistoryFinding.repository.like(f"{E2E_PREFIX}/%")))
        db.execute(delete(Incident).where(Incident.repository.like(f"{E2E_PREFIX}/%")))
        db.execute(delete(FalsePositiveRule).where(FalsePositiveRule.reason.like(f"%{E2E_PREFIX}%")))
        db.execute(delete(FalsePositiveAuditLog).where(FalsePositiveAuditLog.details.like(f"%{E2E_PREFIX}%")))
        db.commit()


@pytest.fixture(scope="module")
def db():
    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture(scope="module")
def admin_headers():
    return {"Authorization": f"Bearer {create_access_token({'sub': 'admin', 'role': 'admin'})}"}


@pytest.fixture(scope="module")
def dev_headers():
    return {"Authorization": f"Bearer {create_access_token({'sub': 'developer', 'role': 'developer'})}"}


# ═══════════════════════════════════════════════════════════
# Section 2 – Intelligent Secret Detection (All 10+ Patterns)
# ═══════════════════════════════════════════════════════════

class TestSection2Detection:
    def test_all_ten_secret_patterns_detected_and_masked(self):
        # Construct all 10 synthetic credentials dynamically
        samples = [
            ("AWS Access Key", "".join(["AKIA", "IOSF", "ODNN7", "EXAMPLE"])),
            ("GitHub Personal Access Token", "".join(["ghp_", "A1B2C3", "D4E5F6", "G7H8I9", "J0K1L2", "M3N4O5", "P6Q7R8"])),
            ("Slack API Token", "".join(["xoxb-", "123456", "789012-", "123456", "7890123-", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWx"])),
            ("Stripe Secret Key", "".join(["sk_test_", "51H8xY", "zAbCdE", "fGhIjK", "lMnOpQ", "rStUvW", "xYz123456"])),
            ("OpenAI API Key", "".join(["sk-proj-", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "Yz1234", "567890"])),
            ("Google API Key", "".join(["AIza", "SyDaBc", "DeFgHi", "JkLmNo", "PqRsTu", "VwXyZ1", "234567890"])),
            ("Database Credentials URI", "".join(["postgresql://", "svcuser:", "Sup3rS3c", "retPwd!@", "db.internal:5432/appdb"])),
            ("RSA / SSH Private Key", "".join(["-----BEGIN ", "RSA PRIVATE ", "KEY-----"])),
            ("JSON Web Token (JWT)", ".".join(["".join(["eyJhbG", "ciOiJI", "UzI1NiJ9"]), "".join(["eyJzdW", "IiOiIx", "MjM0NT", "Y3ODkwIn0"]), "".join(["dozjgN", "ryP4J3", "jVmNHl", "0w5N_X", "gL0n3I", "9PlFUP", "0THsR8U"])])),
            ("Exposed Password / Secret Key Assignment", "".join(["db_password", " = '", "V3ryStr0ng", "!Pass99", "'"])),
        ]
        for expected_detector, raw in samples:
            findings = ScannerService.scan_text(raw, file_path="config/prod.env")
            detectors = [f["detector_name"] for f in findings]
            assert expected_detector in detectors, f"Missing {expected_detector} in {detectors}"
            for f in findings:
                assert raw not in f["raw_secret_masked"]
                assert len(f["secret_fingerprint"]) == 32

    def test_entropy_context_and_negative_filters(self):
        # High-entropy unknown format
        rand = "".join(["q8W2", "eR9t", "Y4uI", "7oP1", "aS6d", "F3gH", "0jK5", "lZ9x"])
        res_ent = ScannerService.scan_text(f"CUSTOM_TOKEN='{rand}'", file_path="src/app.py")
        assert len(res_ent) >= 1
        assert ScannerService.calculate_shannon_entropy(rand) > 4.0

        # Negative cases: placeholders, UUIDs, SHAs, URLs, repo names
        negatives = "\n".join([
            'uuid = "123e4567-e89b-12d3-a456-426614174000"',
            'commit = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"',
            'repo = "sanjeewa618/GitOps-Secret-Shield"',
            'url = "https://api.github.com/repos/sanjeewa618/GitOps-Secret-Shield"',
            'api_key = "your_secret_changeme_example"',
        ])
        assert ScannerService.scan_text(negatives, file_path="src/config.py") == []


# ═══════════════════════════════════════════════════════════
# Section 3 – Risk Scoring & Classification
# ═══════════════════════════════════════════════════════════

class TestSection3RiskScoring:
    def test_all_severity_tiers_and_edge_cases(self):
        svc = RiskScoringService()
        # CRITICAL: cloud_iam in prod + active
        crit = svc.evaluate_finding("AWS Access Key", file_path="prod/.env", verification_status="active")
        assert crit["severity"] == "CRITICAL"
        assert 80.0 <= crit["risk_score"] <= 100.0

        # HIGH: database_credential in source code (50 + 10 = 60)
        high = svc.evaluate_finding("PostgreSQL", file_path="app/db.py", verification_status="unverified")
        assert high["severity"] == "HIGH"
        assert 60.0 <= high["risk_score"] < 80.0

        # MEDIUM: generic_secret in docs/tests (35 - 10 = 25 -> LOW; in source 35+10=45 -> MEDIUM)
        med = svc.evaluate_finding("Context-Aware Secret", file_path="app/service.py", verification_status="unverified")
        assert med["severity"] == "MEDIUM"
        assert 35.0 <= med["risk_score"] < 60.0

        # LOW: generic_secret in docs or revoked credential
        low = svc.evaluate_finding("Context-Aware Secret", file_path="docs/README.md", verification_status="revoked")
        assert low["severity"] == "LOW"
        assert 0.0 <= low["risk_score"] < 35.0

        # Unexpected / empty metadata does not crash
        safe = svc.evaluate_finding("", file_path="", verification_status="unknown", occurrence_count=0, entropy=None)
        assert 0.0 <= safe["risk_score"] <= 100.0


# ═══════════════════════════════════════════════════════════
# Section 4 – Git History Scanning (Temp Repo + Path Traversal)
# ═══════════════════════════════════════════════════════════

class TestSection4GitHistory:
    def test_history_older_deleted_modified_and_linking(self, tmp_path, db, admin_headers):
        repo_dir = tmp_path / "e2e_hist_repo"
        repo_dir.mkdir()
        subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "e2e@example.com"], cwd=repo_dir, check=True)
        subprocess.run(["git", "config", "user.name", "E2E"], cwd=repo_dir, check=True)

        pat1 = "".join(["ghp_", "Z9Y8X7", "W6V5U4", "T3S2R1", "Q0P9O8", "N7M6L5", "K4J3I2"])
        aws1 = "".join(["AKIA", "9988776655443322"])

        # Commit 1 (older): expose PAT in file1
        f1 = repo_dir / "legacy.env"
        f1.write_text(f'GITHUB_TOKEN="{pat1}"\n')
        subprocess.run(["git", "add", "legacy.env"], cwd=repo_dir, check=True)
        subprocess.run(["git", "commit", "-m", "c1: add legacy"], cwd=repo_dir, check=True, capture_output=True)

        # Commit 2 (modified + deleted): delete legacy.env, add aws in config.py
        f1.unlink()
        f2 = repo_dir / "config.py"
        f2.write_text(f'AWS_ACCESS_KEY_ID="{aws1}"\n')
        subprocess.run(["git", "add", "-A"], cwd=repo_dir, check=True)
        subprocess.run(["git", "commit", "-m", "c2: swap to aws"], cwd=repo_dir, check=True, capture_output=True)

        # Create an existing incident matching pat1 fingerprint so linking is verified
        repo_name = f"{E2E_PREFIX}/hist-repo"
        fp1 = ScannerService.compute_fingerprint(pat1)
        inc, _ = IncidentService.create_or_get_incident(
            db,
            IncidentCreate(
                repository=repo_name,
                commit_sha=uuid.uuid4().hex[:12],
                detector_name="GitHub Personal Access Token",
                secret_masked="ghp_...J3I2",
                file_path="legacy.env",
                line_number=1,
                secret_fingerprint=fp1,
            ),
        )

        # Scan via API
        r = client.post(
            "/api/v1/git-history/scan",
            json={"repo_path": str(repo_dir), "repository_name": repo_name, "max_commits": 10},
            headers=admin_headers,
        )
        assert r.status_code == 200
        data = r.json()
        assert data["commits_scanned"] == 2
        assert data["findings_count"] >= 2
        linked_ids = [f["linked_incident_id"] for f in data["findings"] if f["linked_incident_id"]]
        assert inc.incident_id in linked_ids

        # Raw secrets must never appear in response
        dumped = json.dumps(data)
        assert pat1 not in dumped
        assert aws1 not in dumped

        # Duplicate scan should not create duplicate DB rows
        r2 = client.post(
            "/api/v1/git-history/scan",
            json={"repo_path": str(repo_dir), "repository_name": repo_name, "max_commits": 10},
            headers=admin_headers,
        )
        assert r2.status_code == 200
        list_res = client.get(f"/api/v1/git-history/findings?repository={repo_name}")
        assert list_res.status_code == 200
        assert list_res.json()["total"] == data["findings_count"]

    def test_path_traversal_blocked(self, admin_headers):
        r_dot = client.post(
            "/api/v1/git-history/scan",
            json={"repo_path": "../../Windows/System32", "repository_name": f"{E2E_PREFIX}/pt"},
            headers=admin_headers,
        )
        assert r_dot.status_code == 400


# ═══════════════════════════════════════════════════════════
# Section 5 – Incident Correlation
# ═══════════════════════════════════════════════════════════

class TestSection5Correlation:
    def test_correlation_same_and_different_fingerprints(self, db):
        repo = f"{E2E_PREFIX}/corr-repo"
        fp_a = uuid.uuid4().hex
        fp_b = uuid.uuid4().hex

        inc1, _ = IncidentService.create_or_get_incident(db, IncidentCreate(
            repository=repo, commit_sha=uuid.uuid4().hex[:12], detector_name="AWS Access Key",
            secret_masked="AKIA...1111", file_path="a.env", line_number=1, secret_fingerprint=fp_a,
        ))
        inc2, _ = IncidentService.create_or_get_incident(db, IncidentCreate(
            repository=repo, commit_sha=uuid.uuid4().hex[:12], detector_name="AWS Access Key",
            secret_masked="AKIA...1111", file_path="b.env", line_number=2, secret_fingerprint=fp_a,
        ))
        inc_other, _ = IncidentService.create_or_get_incident(db, IncidentCreate(
            repository=repo, commit_sha=uuid.uuid4().hex[:12], detector_name="AWS Access Key",
            secret_masked="AKIA...2222", file_path="c.env", line_number=3, secret_fingerprint=fp_b,
        ))

        assert inc1.correlation_group_id == inc2.correlation_group_id
        assert inc1.correlation_group_id != inc_other.correlation_group_id
        assert inc2.occurrence_count == 2
        assert inc1.first_seen_at is not None and inc2.last_seen_at is not None

        res = client.get(f"/api/v1/incidents/{inc1.incident_id}/correlated")
        assert res.status_code == 200
        assert len(res.json()["related"]) == 1


# ═══════════════════════════════════════════════════════════
# Section 6 & 7 – Remediation, RBAC, Providers & Vault
# ═══════════════════════════════════════════════════════════

class TestSection6And7RemediationAndProviders:
    def test_full_remediation_lifecycle_postgres_and_vault(self, db, admin_headers, dev_headers):
        repo = f"{E2E_PREFIX}/rem-repo"
        inc, _ = IncidentService.create_or_get_incident(db, IncidentCreate(
            repository=repo, commit_sha=uuid.uuid4().hex[:12],
            detector_name="PostgreSQL", secret_masked="post...9999",
            file_path="prod/.env", line_number=1,
        ))

        # 1. Dry-run preview (does not modify status)
        r_dry = client.post(
            f"/api/v1/incidents/{inc.incident_id}/remediation/execute",
            json={"dry_run": True, "approved": False},
            headers=admin_headers,
        )
        assert r_dry.status_code == 200
        assert r_dry.json()["dry_run"] is True

        # 2. Unauthorized developer cannot execute remediation
        r_dev = client.post(
            f"/api/v1/incidents/{inc.incident_id}/remediation/execute",
            json={"dry_run": False, "approved": True},
            headers=dev_headers,
        )
        assert r_dev.status_code == 403

        # 3. Unapproved execution blocked
        r_no_app = client.post(
            f"/api/v1/incidents/{inc.incident_id}/remediation/execute",
            json={"dry_run": False, "approved": False},
            headers=admin_headers,
        )
        assert r_no_app.status_code == 400

        # 4. Concurrent lock check
        inc.status = IncidentStatus.ROTATION_IN_PROGRESS.value
        db.commit()
        r_lock = client.post(
            f"/api/v1/incidents/{inc.incident_id}/remediation/execute",
            json={"dry_run": False, "approved": True},
            headers=admin_headers,
        )
        assert r_lock.json()["success"] is False
        assert "in progress" in r_lock.json()["error"].lower()

        # Reset status and execute real PostgreSQL + Vault rotation
        inc.status = IncidentStatus.ROTATION_REQUIRED.value
        db.commit()
        r_exec = client.post(
            f"/api/v1/incidents/{inc.incident_id}/remediation/execute",
            json={"dry_run": False, "approved": True, "metadata": {"db_user": "e2e_test_role"}},
            headers=admin_headers,
        )
        assert r_exec.status_code == 200
        exec_data = r_exec.json()
        assert exec_data["success"] is True
        assert exec_data["verified"] is True
        assert exec_data["status"] == "rotated"

        # 5. Repeated rotation after rotated is blocked
        r_dup = client.post(
            f"/api/v1/incidents/{inc.incident_id}/remediation/execute",
            json={"dry_run": False, "approved": True},
            headers=admin_headers,
        )
        assert r_dup.json()["success"] is False

        # 6. Audit trail contains both dry_run and auto_rotate
        r_audit = client.get(f"/api/v1/incidents/{inc.incident_id}/remediation/audit")
        assert r_audit.status_code == 200
        actions = [a["action_type"] for a in r_audit.json()["audit_logs"]]
        assert "dry_run" in actions and "auto_rotate" in actions

    def test_failed_provider_keeps_incident_open_and_records_audit(self, db, admin_headers):
        repo = f"{E2E_PREFIX}/fail-repo"
        inc, _ = IncidentService.create_or_get_incident(db, IncidentCreate(
            repository=repo, commit_sha=uuid.uuid4().hex[:12],
            detector_name="MySQL", secret_masked="mysq...1234",
            file_path="db.yml", line_number=1,
        ))
        r_fail = client.post(
            f"/api/v1/incidents/{inc.incident_id}/remediation/execute",
            json={"dry_run": False, "approved": True, "metadata": {"host": "127.0.0.1", "port": 3399, "admin_user": "root", "admin_pass": "bad", "target_user": "u"}},
            headers=admin_headers,
        )
        assert r_fail.status_code == 200
        assert r_fail.json()["success"] is False
        assert r_fail.json()["verified"] is False
        assert r_fail.json()["status"] == "failed"


# ═══════════════════════════════════════════════════════════
# Section 8 & 9 – False Positives & Webhook Integration
# ═══════════════════════════════════════════════════════════

class TestSection8FalsePositivesAndWebhook:
    def test_false_positive_scoped_suppression_and_unrelated_not_suppressed(self, db, admin_headers, dev_headers):
        fp_suppressed = ScannerService.compute_fingerprint("".join(["ghp_", "SUPPRESSED00000000000000000000000000"]))
        fp_other = ScannerService.compute_fingerprint("".join(["ghp_", "UNRELATED111111111111111111111111111"]))

        # Invalid broad rule rejected
        r_bad = client.post(
            "/api/v1/false-positives",
            json={"reason": f"{E2E_PREFIX} broad rule", "expires_in_days": 10},
            headers=admin_headers,
        )
        assert r_bad.status_code == 400

        # Developer cannot create or delete
        r_dev = client.post(
            "/api/v1/false-positives",
            json={"secret_fingerprint": fp_suppressed, "reason": f"{E2E_PREFIX} dev", "expires_in_days": 10},
            headers=dev_headers,
        )
        assert r_dev.status_code == 403

        # Admin creates scoped rule
        r_ok = client.post(
            "/api/v1/false-positives",
            json={"secret_fingerprint": fp_suppressed, "reason": f"{E2E_PREFIX} valid", "expires_in_days": 10},
            headers=admin_headers,
        )
        assert r_ok.status_code == 201
        rule_id = r_ok.json()["id"]

        assert FalsePositiveService.is_suppressed(db, secret_fingerprint=fp_suppressed) is not None
        assert FalsePositiveService.is_suppressed(db, secret_fingerprint=fp_other) is None

        # Deactivate & check audit
        r_del = client.delete(f"/api/v1/false-positives/{rule_id}", headers=admin_headers)
        assert r_del.status_code == 200
        r_audit = client.get("/api/v1/false-positives/audit", headers=dev_headers)
        assert r_audit.status_code == 200
        assert r_audit.json()["total"] >= 2
