# GitOps Secret Shield – Phase 5 Architecture Audit (Stage 0)

**Date:** 2026-11-30  
**Baseline Version:** 4.0.0 (Phases 1–4 Complete)

---

## 1. Existing Architecture & Reusable Services

| Layer | Existing Component | Reused in Phase 5? | Notes |
|---|---|---|---|
| **Secret Detection** | `backend/app/services/scanner_service.py` (`ScannerService`) | ✅ Reused directly | Regex + Shannon entropy + context-aware + SHA-256 fingerprinting + masking. Reused by `gss` CLI and reusable GitHub workflow without duplication. |
| **Risk Scoring** | `backend/app/services/risk_scoring_service.py` | ✅ Reused | Categorizes secrets and computes 0–100 score. |
| **Webhook Processing** | `backend/app/routes/webhook.py` + `github_service.py` | ✅ Extended | HMAC-SHA256 verification, diff scanning, incident creation. Extended for GitHub App installation events & per-repo scan settings. |
| **Authentication & RBAC** | `backend/app/services/auth_service.py` | ✅ Extended | Currently uses in-memory `DEMO_USERS` (`admin`, `developer`). Extended with DB-backed `users` table + signup/login while keeping backward-compatible demo accounts. |
| **Incident & Correlation** | `backend/app/models/incident.py`, `incident_service.py`, `correlation_service.py` | ✅ Extended | Scoped with `owner_id` / `repository_id` for strict multi-tenant isolation. |
| **Rotation & Vault** | `rotation_service.py`, `vault_service.py`, `postgres/mysql/redis/mongodb_provider.py` | ✅ Reused | Reused directly for tenant-authorized incidents. |
| **Observability** | `metrics_service.py`, `logging_service.py`, `monitoring.py` | ✅ Extended | Prometheus metrics, JSON masked logs, `/health/live`, `/health/ready`, `/api/v1/monitoring/summary`. |
| **Frontend Dashboard** | `frontend/src/` (React 18 + Tailwind CDN + Vite) | ✅ Redesigned | Upgraded to sleek dark SaaS admin layout (left sidebar, top navbar, custom SVG trend/bar/donut charts, security animations) preserving all 9 views. |

---

## 2. Existing Limitations (Why Phase 5 Is Needed)

1. **Single-Repo Scope:** `.git/hooks/pre-commit` and `.github/workflows/ci.yml` only protect this repository; external developers have no `gss` CLI, portable pre-commit installer, or reusable `workflow_call` action.
2. **In-Memory Single-Tenant Auth:** `DEMO_USERS` in `auth_service.py` is hardcoded in memory; users cannot register or isolate their own repositories.
3. **No Repository Registry or Scan Runs Table:** Repositories only exist implicitly as a string column `Incident.repository`; there is no `repositories`, `security_scans`, or `github_installations` model.
4. **No Tenant Isolation:** `GET /api/v1/incidents` and rotation endpoints currently return all incidents across all repositories without `owner_id` scoping.
5. **Legacy Tabbed UI:** Top-tab layout lacks a persistent left sidebar, unified repository selector, trend/distribution charts, and dedicated Repositories / Security Scans / Reports / Settings views.

---

## 3. Required Database, API & Frontend Changes

### Database Additions (Non-Destructive, via `Base.metadata.create_all` + Safe Migrations)
- `users`: `id`, `username`, `email`, `hashed_password`, `role` (`admin` / `developer`), `is_active`, `created_at`
- `github_installations`: `id`, `installation_id`, `account_login`, `account_type`, `owner_user_id`, `permissions_json`, `status`, `created_at`
- `repositories`: `id`, `full_name`, `owner`, `name`, `default_branch`, `provider`, `owner_user_id`, `installation_id`, `connection_status`, `protection_status`, `scan_config_json`, `webhook_secret_hash`, `last_scan_at`, `created_at`
- `security_scans`: `id`, `scan_id`, `repository_id`, `repository_name`, `owner_user_id`, `engine`, `status`, `findings_count`, `duration_ms`, `commit_sha`, `branch`, `summary_json`, `created_at`
- `incidents` (additive columns): `owner_user_id` (`INTEGER`, nullable for backward compatibility with Phase 1–4 rows), `repository_id` (`INTEGER`, nullable)

### API Additions
- `POST /api/v1/auth/register` (create new user account with bcrypt password hashing)
- `GET/POST /api/v1/repositories`, `GET/PATCH/DELETE /api/v1/repositories/{repo_id}`, `GET /api/v1/repositories/{repo_id}/scans`, `GET /api/v1/repositories/{repo_id}/status`
- `GET /api/v1/scans`, `POST /api/v1/scans/run`, `GET /api/v1/scans/{scan_id}`
- `POST /api/v1/github-app/webhook` (installation & push events), `GET /api/v1/github-app/status`
- Tenant-isolated `incidents`, `stats`, `rotate`, `vault`, `remediation`, and `monitoring` queries (admins retain full visibility; standard users only see their own repositories/incidents, and User A cannot access User B's data!).

### Security Risks Addressed in Phase 5
- Cross-tenant IDOR (`User A` accessing `User B`'s repo/incident/scan/Vault path) → enforced in backend dependencies & SQL filters.
- SSRF / command injection from repo URLs or paths → strict GitHub `owner/name` regex + `os.path.realpath` checks, `subprocess.run` with list args (`shell=False`).
- GitHub App private keys / webhook secrets → read from env, never persisted plaintext in DB or returned by APIs.

---

## 4. Stage 0 Baseline Regression Results

Executed on `2026-11-30` (`SKIP_LIVE_API="true"` against PostgreSQL `127.0.0.1:5434` & Vault `127.0.0.1:8200`):

```powershell
.\venv\Scripts\python.exe -m pytest test_phase4.py test_phase3_e2e.py test_phase3.py test_phase2.py test_full_suite.py test_phase1.py test_phase2_3.py -v --tb=short --no-header
```

- **Passed:** `61`
- **Failed:** `0`
- **Skipped:** `7` (live-server tests requiring `SKIP_LIVE_API="false"`)
- **Duration:** `147.25s`
