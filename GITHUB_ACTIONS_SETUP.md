# GitHub Actions Setup – Reusable Secret Shield Workflow

External repositories can enforce automated secret scanning on every push and pull request by calling the reusable workflow defined in `.github/workflows/reusable-secret-shield.yml`.

---

## Workflow Reference

**Workflow File:** `.github/workflows/reusable-secret-shield.yml`

### Supported `workflow_call` Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `scan_path` | `string` | `"."` | Relative path inside the calling repository to scan |
| `enable_entropy` | `boolean` | `true` | Enable Shannon entropy & context-aware secret detection |
| `enable_trufflehog` | `boolean` | `true` | Run TruffleHog (`trufflesecurity/trufflehog@v3.88.23`) scan |
| `fail_on_findings` | `boolean` | `true` | Fail the CI job when secrets are detected |
| `shield_api_url` | `string` | `""` | Optional GitOps Secret Shield backend URL |

### Optional Secrets

| Secret | Description |
|---|---|
| `SHIELD_WEBHOOK_SECRET` | Optional HMAC-SHA256 secret when forwarding events to GitOps Secret Shield |

---

## Example Consumer Workflow

Add `.github/workflows/secret-shield.yml` to any GitHub repository:

```yaml
name: GitOps Secret Shield CI

on:
  push:
    branches: [main]
  pull_request:

jobs:
  secret-shield:
    uses: sanjeewa618/GitOps-Secret-Shield/.github/workflows/reusable-secret-shield.yml@main
    with:
      scan_path: "."
      enable_entropy: true
      enable_trufflehog: true
      fail_on_findings: true
```

---

## What Happens During Execution

1. Checks out the calling repository (`target-repo`) with `fetch-depth: 0` and the `GitOps-Secret-Shield` engine (`shield-engine`).
2. Installs minimal runtime dependencies (`pydantic`, `python-dotenv`, `httpx`, `sqlalchemy`).
3. Runs `python shield-engine/cli/gss.py scan --path "$SCAN_PATH" --json-summary scan-summary.json` (passing `--no-entropy` / `--no-fail` according to inputs).
4. Optionally runs `trufflesecurity/trufflehog@v3.88.23` with `--no-verification --json`.
5. Publishes a redacted Markdown summary to `$GITHUB_STEP_SUMMARY` showing severity, detector name, `file_path:line_number`, and `raw_secret_masked` only.
