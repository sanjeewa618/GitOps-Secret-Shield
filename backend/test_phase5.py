"""
GitOps Secret Shield – Phase 5 Comprehensive Test Suite
Tests:
  1. Universal CLI & Pre-commit Installer (gss init, preserve existing hook, scan, block secret, clean pass, uninstall)
  2. GitHub App Webhook & Least-Privilege Status
  3. Multi-User Signup, Login & Strict Tenant Isolation (User A vs User B across repos, scans, incidents, rotate, Vault)
  4. Repository Management APIs & Input/SSRF Validation
  5. Safe Masked Output (zero raw secrets in CLI/API/DB responses)
"""

import hmac
import hashlib
import json
import os
import subprocess
import sys
import uuid
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.main import app, _apply_phase3_migrations
from app.database.base import Base
from app.database.session import SessionLocal, engine
from app.models.incident import Incident
from app.models.repository import GitHubInstallation, Repository, SecurityScan
from app.models.user import AuthCaptcha, AuthOTP, User

client = TestClient(app)
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GSS_CLI = os.path.join(REPO_ROOT, "cli", "gss.py")
TEST_PREFIX = f"p5test_{uuid.uuid4().hex[:6]}"


@pytest.fixture(scope="module", autouse=True)
def setup_and_cleanup():
    Base.metadata.create_all(bind=engine)
    _apply_phase3_migrations()
    yield
    with SessionLocal() as db:
        db.execute(delete(Incident).where(Incident.repository.like(f"{TEST_PREFIX}%")))
        db.execute(delete(SecurityScan).where(SecurityScan.repository_name.like(f"{TEST_PREFIX}%")))
        db.execute(delete(Repository).where(Repository.full_name.like(f"{TEST_PREFIX}%")))
        db.execute(delete(GitHubInstallation).where(GitHubInstallation.account_login.like(f"{TEST_PREFIX}%")))
        db.execute(delete(AuthOTP).where(AuthOTP.username.like(f"{TEST_PREFIX}%")))
        db.execute(delete(User).where(User.username.like(f"{TEST_PREFIX}%")))
        db.commit()


@pytest.fixture(autouse=True)
def reset_rate_limiter_for_fast_ci():
    """Prevent shared in-memory TestClient rate-limit state from tripping 429 on fast CI runners."""
    from app.middleware.rate_limit import _request_log
    _request_log.clear()
    yield


def _register_and_headers(suffix: str) -> tuple[dict, str]:
    uname = f"{TEST_PREFIX}_{suffix}"
    pw = f"Pass_{uuid.uuid4().hex[:8]}!"
    r = client.post("/api/v1/auth/register", json={"username": uname, "email": f"{uname}@example.com", "password": pw})
    assert r.status_code == 201, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, uname


# ═══════════════════════════════════════════════════════════
# Stage 1 – Universal CLI & Pre-Commit Installer Tests
# ═══════════════════════════════════════════════════════════

class TestUniversalCLIAndHook:
    def test_gss_init_preserves_existing_hook_scans_and_uninstalls(self, tmp_path):
        repo_dir = tmp_path / "external_repo"
        repo_dir.mkdir()
        subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo_dir, check=True)
        subprocess.run(["git", "config", "user.name", "ExternalDev"], cwd=repo_dir, check=True)

        # Create a pre-existing user hook to verify preservation
        hooks_dir = repo_dir / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        existing_hook = hooks_dir / "pre-commit"
        existing_hook.write_text("#!/bin/sh\necho 'user custom hook'\nexit 0\n", encoding="utf-8")

        # 1. gss init
        r_init = subprocess.run([sys.executable, GSS_CLI, "init", "--path", str(repo_dir)], capture_output=True, text=True)
        assert r_init.returncode == 0, r_init.stderr
        assert (hooks_dir / "pre-commit.user-backup").exists()

        # 2. gss status
        r_stat = subprocess.run([sys.executable, GSS_CLI, "status", "--path", str(repo_dir)], capture_output=True, text=True)
        assert r_stat.returncode == 0
        assert "YES (GitOps Secret Shield)" in r_stat.stdout

        # 3. Clean staged commit passes scan
        clean_file = repo_dir / "app.py"
        clean_file.write_text("print('hello safe world')\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=repo_dir, check=True)
        r_clean = subprocess.run([sys.executable, GSS_CLI, "scan", "--staged", "--path", str(repo_dir)], capture_output=True, text=True)
        assert r_clean.returncode == 0, r_clean.stdout

        # 4. Staged synthetic secret is blocked with masked output
        syn_pat = "".join(["ghp_", "A1B2C3", "D4E5F6", "G7H8I9", "J0K1L2", "M3N4O5", "P6Q7R8"])
        sec_file = repo_dir / "secrets.env"
        sec_file.write_text(f"TOKEN={syn_pat}\n", encoding="utf-8")
        subprocess.run(["git", "add", "secrets.env"], cwd=repo_dir, check=True)
        summary_file = tmp_path / "summary.json"
        r_block = subprocess.run(
            [sys.executable, GSS_CLI, "scan", "--staged", "--path", str(repo_dir), "--json-summary", str(summary_file)],
            capture_output=True, text=True,
        )
        assert r_block.returncode == 1
        assert syn_pat not in r_block.stdout
        assert syn_pat not in summary_file.read_text(encoding="utf-8")

        # 5. gss uninstall restores original user hook
        r_un = subprocess.run([sys.executable, GSS_CLI, "uninstall", "--path", str(repo_dir)], capture_output=True, text=True)
        assert r_un.returncode == 0
        assert "user custom hook" in existing_hook.read_text(encoding="utf-8")
        assert not (hooks_dir / "pre-commit.user-backup").exists()


# ═══════════════════════════════════════════════════════════
# Stage 2 – GitHub App Webhook & Status Tests
# ═══════════════════════════════════════════════════════════

class TestGitHubAppIntegration:
    def test_github_app_status_and_installation_webhook(self):
        headers, uname = _register_and_headers("ghapp")
        r_st = client.get("/api/v1/github-app/status", headers=headers)
        assert r_st.status_code == 200
        assert r_st.json()["least_privilege_permissions"]["contents"] == "read"

        secret = os.getenv("GITHUB_APP_WEBHOOK_SECRET") or os.getenv("GITHUB_WEBHOOK_SECRET", "your_local_test_secret_change_me")
        inst_id = int(uuid.uuid4().int % 900000) + 100000
        payload = {
            "action": "created",
            "installation": {
                "id": inst_id,
                "account": {"login": f"{TEST_PREFIX}_org", "type": "Organization"},
                "permissions": {"contents": "read", "checks": "write"},
            },
        }
        body = json.dumps(payload).encode("utf-8")
        sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

        # Invalid signature rejected
        r_bad = client.post("/api/v1/github-app/webhook", content=body, headers={"X-Hub-Signature-256": "sha256=deadbeef", "X-GitHub-Event": "installation"})
        assert r_bad.status_code == 401

        # Valid signature accepted
        r_ok = client.post("/api/v1/github-app/webhook", content=body, headers={"X-Hub-Signature-256": sig, "X-GitHub-Event": "installation"})
        assert r_ok.status_code == 200
        assert r_ok.json()["status"] == "processed"


# ═══════════════════════════════════════════════════════════
# Stage 3 – Multi-User Tenant Isolation & Repository APIs
# ═══════════════════════════════════════════════════════════

class TestMultiUserTenantIsolation:
    def test_user_a_cannot_access_user_b_repos_scans_or_incidents(self):
        headers_a, user_a = _register_and_headers("userA")
        headers_b, user_b = _register_and_headers("userB")

        # Invalid repo name / SSRF URL rejected
        r_ssrf = client.post("/api/v1/repositories", json={"full_name": "http://169.254.169.254/latest"}, headers=headers_a)
        assert r_ssrf.status_code == 400

        # User A registers Repo A; User B registers Repo B
        r_ra = client.post("/api/v1/repositories", json={"full_name": f"{TEST_PREFIX}/repo-a"}, headers=headers_a)
        assert r_ra.status_code == 201
        repo_a_id = r_ra.json()["repository"]["id"]

        r_rb = client.post("/api/v1/repositories", json={"full_name": f"{TEST_PREFIX}/repo-b"}, headers=headers_b)
        assert r_rb.status_code == 201
        repo_b_id = r_rb.json()["repository"]["id"]

        # User B runs a scan with synthetic secret -> creates incident owned by User B
        syn_aws = "".join(["AKIA", "IOSF", "ODNN7", "EXAMPLE"])
        r_scan_b = client.post(
            "/api/v1/scans/run",
            json={"repository_id": repo_b_id, "content": f"KEY={syn_aws}\n", "file_path": "prod.env"},
            headers=headers_b,
        )
        assert r_scan_b.status_code == 201
        scan_b_id = r_scan_b.json()["scan_id"]
        inc_b_id = r_scan_b.json()["incident_ids"][0]
        assert syn_aws not in json.dumps(r_scan_b.json())

        # Isolation checks: User A MUST receive 403/empty on User B's resources
        assert client.get(f"/api/v1/repositories/{repo_b_id}", headers=headers_a).status_code == 403
        assert client.patch(f"/api/v1/repositories/{repo_b_id}", json={"enable_entropy": False}, headers=headers_a).status_code == 403
        assert client.delete(f"/api/v1/repositories/{repo_b_id}", headers=headers_a).status_code == 403
        assert client.get(f"/api/v1/repositories/{repo_b_id}/scans", headers=headers_a).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_b_id}", headers=headers_a).status_code == 403
        assert client.get(f"/api/v1/incidents/{inc_b_id}", headers=headers_a).status_code == 403
        assert client.post(f"/api/v1/incidents/{inc_b_id}/rotate", headers=headers_a).status_code == 403
        assert client.get(f"/api/v1/incidents/{inc_b_id}/vault", headers=headers_a).status_code == 403
        assert client.get(f"/api/v1/incidents/{inc_b_id}/correlated", headers=headers_a).status_code == 403

        # Unauthenticated caller also cannot read User B's incident
        assert client.get(f"/api/v1/incidents/{inc_b_id}").status_code == 401

        # User A's list endpoints only return User A's resources
        repos_a = client.get("/api/v1/repositories", headers=headers_a).json()["repositories"]
        assert all(r["id"] != repo_b_id for r in repos_a)
        incs_a = client.get("/api/v1/incidents", headers=headers_a).json()["incidents"]
        assert all(i["incident_id"] != inc_b_id for i in incs_a)

        # User B CAN access their own repo, scan, and incident
        assert client.get(f"/api/v1/repositories/{repo_b_id}", headers=headers_b).status_code == 200
        assert client.get(f"/api/v1/scans/{scan_b_id}", headers=headers_b).status_code == 200
        assert client.get(f"/api/v1/incidents/{inc_b_id}", headers=headers_b).status_code == 200

        # User A can inspect analytics overview cleanly
        ov_a = client.get("/api/v1/analytics/overview", headers=headers_a)
        assert ov_a.status_code == 200
        assert ov_a.json()["cards"]["connected_repositories"] == 1

        # User B disconnects Repo B
        assert client.delete(f"/api/v1/repositories/{repo_b_id}", headers=headers_b).status_code == 200
        assert client.get(f"/api/v1/repositories/{repo_b_id}/status", headers=headers_b).json()["connection_status"] == "disconnected"


# ═══════════════════════════════════════════════════════════
# Stage 4+ – Hardened CAPTCHA, Email Validation & OTP Auth
# ═══════════════════════════════════════════════════════════

class TestHardenedSignupAndLoginOTP:
    def _solve_captcha_for_test(self) -> tuple[str, str]:
        """Request real SVG CAPTCHA endpoint and resolve answer from DB hash for deterministic testing."""
        from app.services.email_otp_service import _CAPTCHA_ALPHABET, _hash_secret_value
        from app.middleware.rate_limit import _request_log
        _request_log.clear()

        r = client.get("/api/v1/auth/captcha")
        assert r.status_code == 200
        data = r.json()
        assert data["svg_data_uri"].startswith("data:image/svg+xml;base64,")
        cap_id = data["captcha_id"]

        # Read expected code hash from DB (not returned in API!) and verify our solver works
        with SessionLocal() as db:
            rec = db.query(AuthCaptcha).filter(AuthCaptcha.captcha_id == cap_id).first()
            assert rec is not None
            # Decode SVG text nodes purely for test simulation (in real UX user reads image visually)
            import base64, re
            svg = base64.b64decode(data["svg_data_uri"].split(",", 1)[1]).decode("utf-8")
            chars = re.findall(r">([A-Z2-9])</text>", svg)
            code = "".join(chars)
            assert _hash_secret_value(code, cap_id) == rec.answer_hash
        return cap_id, code

    def test_signup_rejects_bad_email_weak_pw_bad_captcha_and_enforces_otp_and_login_2fa(self):
        from unittest.mock import patch
        from app.middleware.rate_limit import _request_log

        uname = f"{TEST_PREFIX}_secuser"
        pw = "Shield#9421Pass"
        real_email = f"{uname}@gmail.com"
        captured_otps = []

        def fake_send_email(to_email: str, username: str, otp_code: str, purpose: str):
            captured_otps.append({"to": to_email, "user": username, "otp": otp_code, "purpose": purpose})

        with patch("app.services.email_otp_service.send_otp_email", side_effect=fake_send_email), \
             patch("app.services.email_otp_service.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("142.250.0.1", 0))]):

            # 1. Wrong CAPTCHA rejected
            cap_id, _ = self._solve_captcha_for_test()
            r_bad_cap = client.post("/api/v1/auth/signup/request-otp", json={
                "username": uname, "email": real_email, "password": pw, "confirm_password": pw,
                "captcha_id": cap_id, "captcha_answer": "WRONG9",
            })
            assert r_bad_cap.status_code == 400
            assert "CAPTCHA" in r_bad_cap.json()["detail"]

            # 2. Replay of already-used CAPTCHA rejected
            r_replay = client.post("/api/v1/auth/signup/request-otp", json={
                "username": uname, "email": real_email, "password": pw, "confirm_password": pw,
                "captcha_id": cap_id, "captcha_answer": "WRONG9",
            })
            assert r_replay.status_code == 400
            assert "already used" in r_replay.json()["detail"]

            # 3. Email without '@' rejected cleanly
            cap_id, cap_code = self._solve_captcha_for_test()
            r_no_at = client.post("/api/v1/auth/signup/request-otp", json={
                "username": uname, "email": "not_an_email_address", "password": pw, "confirm_password": pw,
                "captcha_id": cap_id, "captcha_answer": cap_code,
            })
            assert r_no_at.status_code == 400
            assert "@" in r_no_at.json()["detail"]

            # 4. Disposable / fake email domain rejected
            cap_id, cap_code = self._solve_captcha_for_test()
            r_disp = client.post("/api/v1/auth/signup/request-otp", json={
                "username": uname, "email": "attacker@mailinator.com", "password": pw, "confirm_password": pw,
                "captcha_id": cap_id, "captcha_answer": cap_code,
            })
            assert r_disp.status_code == 400
            assert "not allowed" in r_disp.json()["detail"]

            # 5. Enforce 8-16 chars + number + lower + upper + special char rules
            for bad_pw in ("Ab1!x", "TooLongPassword#12345", "weakpassword1", "NoSpecialChar1"):
                cap_id, cap_code = self._solve_captcha_for_test()
                r_weak = client.post("/api/v1/auth/signup/request-otp", json={
                    "username": uname, "email": real_email, "password": bad_pw, "confirm_password": bad_pw,
                    "captcha_id": cap_id, "captcha_answer": cap_code,
                })
                assert r_weak.status_code == 400, f"Expected 400 for {bad_pw}"

            # 6. Valid signup request sends 6-digit One-Time OTP to email
            assert len(captured_otps) == 0
            cap_id, cap_code = self._solve_captcha_for_test()
            r_ok = client.post("/api/v1/auth/signup/request-otp", json={
                "username": uname, "email": real_email, "password": pw, "confirm_password": pw,
                "captcha_id": cap_id, "captcha_answer": cap_code,
            })
            assert r_ok.status_code == 200, r_ok.text
            challenge_id = r_ok.json()["challenge_id"]
            assert len(captured_otps) == 1
            sent_otp = captured_otps[0]["otp"]
            assert len(sent_otp) == 6 and sent_otp.isdigit()

            # 7. Wrong OTP rejected before account creation
            _request_log.clear()
            r_bad_otp = client.post("/api/v1/auth/signup/verify-otp", json={
                "challenge_id": challenge_id, "otp_code": "000000" if sent_otp != "000000" else "999999",
            })
            assert r_bad_otp.status_code == 400

            # 8. Correct OTP creates verified user & returns JWT
            r_ver = client.post("/api/v1/auth/signup/verify-otp", json={
                "challenge_id": challenge_id, "otp_code": sent_otp,
            })
            assert r_ver.status_code == 201, r_ver.text
            jwt_token = r_ver.json()["access_token"]
            me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {jwt_token}"}).json()
            assert me["email"] == real_email
            assert me["email_verified"] is True

            # 9. Direct CAPTCHA Sign In (no 2FA OTP required): wrong password rejected, valid password+CAPTCHA issues JWT
            cap_id, cap_code = self._solve_captcha_for_test()
            r_direct_bad = client.post("/api/v1/auth/login", json={
                "identifier": real_email, "password": "WrongPassword!99",
                "captcha_id": cap_id, "captcha_answer": cap_code,
            })
            assert r_direct_bad.status_code == 401
            assert len(captured_otps) == 1  # No OTP sent on Sign In!

            cap_id, cap_code = self._solve_captcha_for_test()
            r_direct_ok = client.post("/api/v1/auth/login", json={
                "identifier": real_email, "password": pw,
                "captcha_id": cap_id, "captcha_answer": cap_code,
            })
            assert r_direct_ok.status_code == 200, r_direct_ok.text
            assert r_direct_ok.json()["username"] == uname
            assert len(captured_otps) == 1  # Still no OTP needed for Sign In

            # 10. Optional Login 2FA endpoint still protected: wrong password never sends OTP
            cap_id, cap_code = self._solve_captcha_for_test()
            r_bad_pw = client.post("/api/v1/auth/login/request-otp", json={
                "identifier": real_email, "password": "WrongPassword!99",
                "captcha_id": cap_id, "captcha_answer": cap_code,
            })
            assert r_bad_pw.status_code == 401
            assert len(captured_otps) == 1


class TestLiveGitHubRepositoryScanning:
    def test_register_via_github_url_and_scan_cloned_files(self, tmp_path):
        from unittest.mock import patch

        headers, uname = _register_and_headers("ghscan")

        # 1. Valid https://github.com/owner/repo URL normalizes to owner/repo cleanly
        repo_slug = f"{TEST_PREFIX}/sample-app"
        r_url = client.post(
            "/api/v1/repositories",
            json={"full_name": f"https://github.com/{repo_slug}.git"},
            headers=headers,
        )
        assert r_url.status_code == 201, r_url.text
        repo_obj = r_url.json()["repository"]
        assert repo_obj["full_name"] == repo_slug
        repo_id = repo_obj["id"]

        # 2. Build an isolated local git repo to simulate cloned GitHub repository contents
        sim_repo = tmp_path / "sim_gh_repo"
        sim_repo.mkdir()
        subprocess.run(["git", "init"], cwd=sim_repo, check=True)
        subprocess.run(["git", "config", "user.email", "ci@test.local"], cwd=sim_repo, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=sim_repo, check=True)
        syn_secret = "".join(["ghp_", "Z9Y8X7", "W6V5U4", "T3S2R1", "Q0P9O8", "N7M6L5", "K4J3I2"])
        (sim_repo / ".env").write_text(f"API_KEY={syn_secret}\n", encoding="utf-8")
        subprocess.run(["git", "add", ".env"], cwd=sim_repo, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=sim_repo, check=True)

        real_subprocess_run = subprocess.run

        def fake_git_clone(cmd, *args, **kwargs):
            # Redirect only the remote github.com clone to our isolated local git repo
            if isinstance(cmd, list) and "clone" in cmd and any("github.com" in str(x) for x in cmd):
                local_cmd = ["git", "clone", str(sim_repo), cmd[-1]]
                return real_subprocess_run(local_cmd, *args, **kwargs)
            return real_subprocess_run(cmd, *args, **kwargs)

        with patch("app.routes.repositories.subprocess.run", side_effect=fake_git_clone):
            r_scan = client.post(
                f"/api/v1/repositories/{repo_id}/scan-github",
                json={"scan_history": True},
                headers=headers,
            )

        assert r_scan.status_code == 201, r_scan.text
        body = r_scan.json()
        assert body["engine"] == "github_live_scanner"
        assert body["status"] == "failed"
        assert body["findings_count"] >= 1
        assert body["files_scanned"] >= 1
        assert syn_secret not in json.dumps(body)
        assert any(f["file_path"] == ".env" for f in body["summary"]["findings"])
        assert client.get(f"/api/v1/repositories/{repo_id}/status", headers=headers).json()["protection_status"] == "at_risk"


class TestRepoExplorerAndFixPR:
    def test_explorer_tree_file_commits_pulls_and_tenant_isolation(self):
        import base64
        from unittest.mock import patch, MagicMock

        headers_a, _ = _register_and_headers("expA")
        headers_b, _ = _register_and_headers("expB")

        r_repo = client.post("/api/v1/repositories", json={"full_name": f"{TEST_PREFIX}/explorer-repo"}, headers=headers_a)
        assert r_repo.status_code == 201
        repo_id = r_repo.json()["repository"]["id"]

        # Tenant isolation: User B cannot browse User A's repo
        assert client.get(f"/api/v1/repositories/{repo_id}/tree", headers=headers_b).status_code == 403
        assert client.get(f"/api/v1/repositories/{repo_id}/file?path=README.md", headers=headers_b).status_code == 403
        # Path traversal rejected
        assert client.get(f"/api/v1/repositories/{repo_id}/tree?path=../etc", headers=headers_a).status_code == 400

        syn_secret = "".join(["ghp_", "A1B2C3", "D4E5F6", "G7H8I9", "J0K1L2", "M3N4O5", "P6Q7R8"])
        encoded_file = base64.b64encode(f"print('ok')\nTOKEN={syn_secret}\n".encode("utf-8")).decode("ascii")

        def fake_httpx_get(url, *args, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            if url.endswith("/contents"):
                resp.json.return_value = [
                    {"name": "src", "path": "src", "type": "dir", "size": 0, "sha": "abc1234567"},
                    {"name": ".env", "path": ".env", "type": "file", "size": 52, "sha": "def1234567"},
                ]
            elif "/contents/.env" in url:
                resp.json.return_value = {"type": "file", "size": 52, "sha": "def1234567", "content": encoded_file}
            elif url.endswith("/commits"):
                resp.json.return_value = [{"sha": "111222333444", "commit": {"message": "add config", "author": {"name": "dev", "date": "2026-12-01T10:00:00Z"}}, "html_url": "https://github.com/x/y/commit/111"}]
            elif url.endswith("/pulls"):
                resp.json.return_value = [{"number": 7, "title": "Fix secret", "state": "open", "merged_at": None, "user": {"login": "dev"}, "head": {"ref": "fix"}, "base": {"ref": "main"}, "created_at": "2026-12-01T10:00:00Z", "html_url": "https://github.com/x/y/pull/7"}]
            return resp

        with patch("app.routes.repositories.httpx.get", side_effect=fake_httpx_get):
            t_res = client.get(f"/api/v1/repositories/{repo_id}/tree", headers=headers_a)
            assert t_res.status_code == 200
            assert t_res.json()["entries"][0]["type"] == "dir"

            f_res = client.get(f"/api/v1/repositories/{repo_id}/file?path=.env", headers=headers_a)
            assert f_res.status_code == 200
            f_data = f_res.json()
            assert len(f_data["findings"]) == 1
            assert f_data["lines"][1]["flagged"] is True
            assert syn_secret not in json.dumps(f_data)  # Raw secret masked in preview!

            c_res = client.get(f"/api/v1/repositories/{repo_id}/commits", headers=headers_a)
            assert c_res.status_code == 200
            assert c_res.json()["commits"][0]["short_sha"] == "1112223"

            p_res = client.get(f"/api/v1/repositories/{repo_id}/pulls", headers=headers_a)
            assert p_res.status_code == 200
            assert p_res.json()["pulls"][0]["number"] == 7

    def test_in_explorer_edit_scan_and_commit_push(self):
        import base64
        from unittest.mock import patch, MagicMock

        headers_a, _ = _register_and_headers("editA")
        headers_b, _ = _register_and_headers("editB")

        r_repo = client.post("/api/v1/repositories", json={"full_name": f"{TEST_PREFIX}/editor-repo"}, headers=headers_a)
        assert r_repo.status_code == 201
        repo_id = r_repo.json()["repository"]["id"]

        syn_secret = "".join(["ghp_", "K9L8M7", "N6P5Q4", "R3S2T1", "U0V9W8", "X7Y6Z5", "A4B3C2"])
        # Record an open incident on .env so we verify auto-resolution after clean commit & push
        r_scan = client.post(
            "/api/v1/scans/run",
            json={"repository_id": repo_id, "content": f"TOKEN={syn_secret}\n", "file_path": ".env"},
            headers=headers_a,
        )
        assert r_scan.status_code == 201
        assert len(r_scan.json()["incident_ids"]) == 1

        encoded_env = base64.b64encode(f"APP_ENV=prod\nTOKEN={syn_secret}\n".encode("utf-8")).decode("ascii")

        def fake_get(url, *args, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            if "/contents/.env" in url:
                resp.json.return_value = {"type": "file", "size": 60, "sha": "oldsha1234", "content": encoded_env}
            return resp

        def fake_put(url, *args, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = {
                "commit": {"sha": "abc987654321", "html_url": "https://github.com/x/y/commit/abc9876"},
                "content": {"sha": "newsha5678"},
            }
            return resp

        # Tenant isolation on editable endpoint
        assert client.get(f"/api/v1/repositories/{repo_id}/file/editable?path=.env", headers=headers_b).status_code == 403

        with patch("app.routes.repositories.httpx.get", side_effect=fake_get), \
             patch("app.routes.repositories.httpx.put", side_effect=fake_put):
            ed_res = client.get(f"/api/v1/repositories/{repo_id}/file/editable?path=.env", headers=headers_a)
            assert ed_res.status_code == 200
            ed_data = ed_res.json()
            assert ed_data["sha"] == "oldsha1234"
            assert "${TOKEN}" in ed_data["sanitized_content"]
            assert len(ed_data["findings"]) == 1

            # Live scan preview rejects dirty buffer, passes sanitized buffer
            dirty_scan = client.post(
                f"/api/v1/repositories/{repo_id}/file/scan-preview",
                json={"file_path": ".env", "content": ed_data["content"]},
                headers=headers_a,
            )
            assert dirty_scan.status_code == 200 and dirty_scan.json()["clean"] is False

            clean_scan = client.post(
                f"/api/v1/repositories/{repo_id}/file/scan-preview",
                json={"file_path": ".env", "content": ed_data["sanitized_content"]},
                headers=headers_a,
            )
            assert clean_scan.status_code == 200 and clean_scan.json()["clean"] is True

            # Direct commit with secrets still present is blocked by default
            blocked_push = client.post(
                f"/api/v1/repositories/{repo_id}/file/commit",
                json={
                    "file_path": ".env",
                    "content": ed_data["content"],
                    "commit_message": "update env",
                    "sha": "oldsha1234",
                    "github_token": "ghp_dummy_write_token_for_test_only",
                },
                headers=headers_a,
            )
            assert blocked_push.status_code == 400

            # Clean commit & push succeeds and auto-resolves open incidents for .env
            ok_push = client.post(
                f"/api/v1/repositories/{repo_id}/file/commit",
                json={
                    "file_path": ".env",
                    "content": ed_data["sanitized_content"],
                    "commit_message": "chore(security): remove exposed token from .env",
                    "sha": "oldsha1234",
                    "github_token": "ghp_dummy_write_token_for_test_only",
                },
                headers=headers_a,
            )
            assert ok_push.status_code == 200, ok_push.text
            push_data = ok_push.json()
            assert push_data["status"] == "committed"
            assert push_data["short_sha"] == "abc9876"
            assert push_data["resolved_incidents_count"] == 1
            assert ".env" not in push_data["risk_map"]["files"]



