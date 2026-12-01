# Universal Repository Protection – Integration Guide

GitOps Secret Shield protects any developer's GitHub repository across three defense layers without duplicating detection logic or exposing raw secrets in logs.

---

## Integration Layers Overview

| Layer | Protection Point | Tool / Workflow | Guide |
|---|---|---|---|
| **1. Pre-Commit Hook** | Developer workstation (`git commit`) | `gss init` CLI | [PRE_COMMIT_SETUP.md](PRE_COMMIT_SETUP.md) |
| **2. CI/CD Workflow** | Pull requests & pushes on GitHub | Reusable `workflow_call` action | [GITHUB_ACTIONS_SETUP.md](GITHUB_ACTIONS_SETUP.md) |
| **3. Platform & GitHub App** | Centralized multi-tenant SOC & auto-rotation | FastAPI Platform + GitHub App Webhook | [GITHUB_APP_SETUP.md](GITHUB_APP_SETUP.md) |

---

## Quick Start for Any External Repository

### Step 1: Install Local Pre-Commit Protection

From the GitOps Secret Shield checkout (or after `pip install -e .`), run inside your target repository:

```bash
python /path/to/GitOps-Secret-Shield/cli/gss.py init --path .
```

Existing `.git/hooks/pre-commit` scripts are automatically preserved as `pre-commit.user-backup` and chained after the secret scan succeeds.

### Step 2: Add Reusable GitHub Actions Security Check

Create `.github/workflows/secret-shield.yml` in your repository:

```yaml
name: Secret Shield Security Check

on:
  push:
    branches: ["main", "develop"]
  pull_request:

jobs:
  secret-scan:
    uses: sanjeewa618/GitOps-Secret-Shield/.github/workflows/reusable-secret-shield.yml@main
    with:
      scan_path: "."
      enable_entropy: true
      enable_trufflehog: true
      fail_on_findings: true
```

### Step 3: Register Repository in Multi-User Platform

1. Open the GitOps Secret Shield Dashboard (`/dashboard`).
2. Register or sign in under **Settings** (`POST /api/v1/auth/register` or `POST /api/v1/auth/token`).
3. Navigate to **Repositories** and click **Connect Repository** with your `<owner>/<repo>` slug and branch (`POST /api/v1/repositories`).
4. Run on-demand scans from **Security Scans** or automate webhooks via GitHub App integration.

---

## Redaction & Log Safety Guarantee

All scanners (`ScannerService`, `gss scan`, CI step summaries, PostgreSQL `incidents` / `security_scans`) enforce secret masking (`raw_secret_masked`) and SHA-256 fingerprinting (`secret_fingerprint`). Raw credentials are never written to CLI output, GitHub Actions logs, Prometheus labels, or PostgreSQL tables.
