# Multi-User & Multi-Tenant Architecture (Phase 5)

GitOps Secret Shield enforces strict database-backed multi-tenancy so each registered developer can manage their own repositories, scans, incidents, and rotations without seeing or mutating another user's resources.

---

## Data Model Overview

### 1. `users` (`backend/app/models/user.py`)
- `id`, `username` (unique indexed), `email`, `hashed_password` (PBKDF2/bcrypt via `auth_service.py`), `role` (`admin` | `developer`), `is_active`, `created_at`.
- Backward-compatible seeded accounts (`ensure_default_users`) remain active alongside self-service registration (`POST /api/v1/auth/register`).

### 2. `github_installations` (`backend/app/models/repository.py`)
- Tracks GitHub App installation metadata (`installation_id`, `account_login`, `account_type`, `owner_user_id`, `permissions_json`, `status`).

### 3. `repositories` (`backend/app/models/repository.py`)
- Stores each connected repository: `full_name`, `owner`, `name`, `default_branch`, `provider`, `owner_user_id`, `installation_id`, `connection_status`, `protection_status`, `scan_config_json`, `webhook_secret_hash`, `last_scan_at`.
- Strict `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$` validation on registration prevents SSRF and malformed URL injection.

### 4. `security_scans` (`backend/app/models/repository.py`)
- Stores scan runs (`scan_id` formatted as `SCN-YYYYMMDD-XXXXXX`, `repository_id`, `repository_name`, `owner_user_id`, `engine`, `status`, `findings_count`, `duration_ms`, `commit_sha`, `branch`, `summary_json`).

### 5. `incidents` (`backend/app/models/incident.py`)
- Retains all Phase 1–4 columns plus additive nullable `owner_user_id` and `repository_id` foreign-key references for full backward compatibility.

---

## Tenant Isolation Enforcement

- **Repositories & Scans (`backend/app/routes/repositories.py`):** `_get_authorized_repo` verifies `repo.owner_user_id == current_user.id` unless `current_user.role == "admin"`, returning `403 Forbidden` on cross-tenant access attempts. `GET /api/v1/scans/{scan_id}` enforces the same ownership check.
- **Incidents & Correlation (`backend/app/routes/incidents.py`, `incident_service.py`, `phase3.py`):** Non-admin users only receive their own `owner_user_id` records in list/stats queries, and `_authorize_incident_access` returns `401`/`403` when accessing another user's incident, remediation plan, or audit log.
- **Analytics (`GET /api/v1/analytics/overview`):** Aggregates KPI cards, severity distribution, daily trend series, and recent scans strictly filtered by `current_user.id` for non-admin accounts.
