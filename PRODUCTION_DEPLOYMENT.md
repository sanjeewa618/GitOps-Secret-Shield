# Production Deployment Guide

This guide describes deploying GitOps Secret Shield with container isolation, PostgreSQL persistence, HashiCorp Vault, Prometheus/Grafana observability, and Nginx reverse proxying.

---

## Architecture Components (`docker-compose.prod.yml`)

- **PostgreSQL 16 (`secret-shield-postgres-prod`):** Internal `backend-net` only (no public port exposed), persistent `postgres_data` volume, healthcheck via `pg_isready`.
- **HashiCorp Vault 1.15 (`secret-shield-vault-prod`):** Configured via `./vault/config/vault.hcl`, `IPC_LOCK` capability enabled, persistent `vault_data` volume.
- **FastAPI Backend (`secret-shield-backend-prod`):** Serves APIs, `/metrics`, `/health/live`, `/health/ready`, and compiled static frontend assets at `/dashboard`. Connected to `backend-net` and `frontend-net`.
- **Nginx Reverse Proxy:** Terminates TLS on ports `80` / `443` via `./nginx` configuration and forwards client traffic to `backend:8000` (restricting internal `/metrics` and monitoring consoles from public access).
- **Observability Stack (`docker-compose.yml`):** Prometheus (`9090`), Alertmanager (`9093`), and Grafana (`3001` mapped internally to `3000`).

---

## Deployment Checklist

1. **Build Frontend Assets**
   ```bash
   cd frontend
   npm install
   npm run build
   ```
   Verify `frontend/dist` is generated before starting the backend image/server.

2. **Prepare Environment Variables**
   Copy `.env.example` to `.env.prod` (never commit `.env.prod` to Git) and configure strong secrets:
   - `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`
   - `JWT_SECRET_KEY` (high-entropy random string)
   - `VAULT_TOKEN` (production AppRole or scoped token — never a dev root token)
   - `GITHUB_WEBHOOK_SECRET` and optional `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY_PATH`, `GITHUB_APP_WEBHOOK_SECRET`
   - `CORS_ALLOWED_ORIGINS` set to your exact HTTPS domain

3. **Start Production Services**
   ```bash
   docker compose -f docker-compose.prod.yml up -d --build
   ```

4. **Verify Health & Readiness**
   - Liveness: `GET /health/live`
   - Readiness: `GET /health/ready` (confirms both `postgres` and `vault` dependencies are `healthy`)

5. **Disaster Recovery & Backups**
   Follow [docs/DISASTER_RECOVERY.md](docs/DISASTER_RECOVERY.md) and `scripts/backup_postgres.ps1` / `scripts/restore_postgres.ps1` for scheduled PostgreSQL dumps and verified restoration drills.
