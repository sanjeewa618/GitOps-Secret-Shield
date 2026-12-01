# GitHub App Integration Setup

GitOps Secret Shield includes GitHub App readiness, installation tracking, and HMAC-SHA256 verified webhook endpoints to onboard external developer repositories under least-privilege permissions.

---

## Least-Privilege Permission Model

The platform expects only minimal GitHub App permissions:
- `contents: read` — inspect committed diffs/files
- `checks: write` — report commit/PR check statuses
- `pull_requests: read` — inspect pull request metadata

> Plaintext GitHub App private keys and installation access tokens are **never** stored in PostgreSQL or returned by API responses.

---

## Environment Configuration

Configure these environment variables in your backend `.env` (or `.env.prod`) before enabling live external GitHub App webhooks:

```ini
GITHUB_APP_ID=<your-github-app-id>
GITHUB_APP_PRIVATE_KEY_PATH=/path/to/github-app-private-key.pem
# Or inline PEM via GITHUB_APP_PRIVATE_KEY (never commit to Git)
GITHUB_APP_WEBHOOK_SECRET=<your-webhook-hmac-secret>
```

If `GITHUB_APP_WEBHOOK_SECRET` is omitted, `POST /api/v1/github-app/webhook` falls back to `GITHUB_WEBHOOK_SECRET`.

---

## Webhook Configuration

1. In your GitHub App settings, set the **Webhook URL** to:
   ```text
   https://<your-domain>/api/v1/github-app/webhook
   ```
2. Set the **Webhook secret** to match `GITHUB_APP_WEBHOOK_SECRET`.
3. Subscribe to **Installation** (`installation`) and **Installation repositories** (`installation_repositories`) events, alongside **Push** events to `/api/v1/webhook/github`.

---

## API Endpoints

- `GET /api/v1/github-app/status`: Reports `configured`, `live_status` (`configured` or `NOT_VERIFIED_EXTERNAL_APP_CREDS_REQUIRED`), `least_privilege_permissions`, and tenant-scoped `installations`.
- `POST /api/v1/github-app/webhook`: Validates `X-Hub-Signature-256` with HMAC-SHA256 and handles `installation` (`created`, `deleted`) and `installation_repositories` (`removed`) events in PostgreSQL (`github_installations` & `repositories` tables).
