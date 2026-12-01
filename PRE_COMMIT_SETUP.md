# Pre-Commit Hook Setup Guide

The `gss` CLI installs a portable Git `pre-commit` hook into any local Git repository to catch exposed credentials before they enter Git history.

---

## Prerequisites

- Git installed and repository initialized (`.git` present).
- Python 3.11+ environment containing `GitOps-Secret-Shield` dependencies (`pydantic`, `python-dotenv`, `sqlalchemy`).

---

## Installation

Navigate to your target repository (or pass `--path`):

```bash
python /path/to/GitOps-Secret-Shield/cli/gss.py init --path /path/to/your-repo
```

Or if installed as an editable package (`pip install -e /path/to/GitOps-Secret-Shield`):

```bash
gss init --path /path/to/your-repo
```

### Safe Preservation of Existing Hooks

- If `.git/hooks/pre-commit` already exists and does not carry `# GITOPS_SECRET_SHIELD_MANAGED_HOOK`, `gss init` copies it to `.git/hooks/pre-commit.user-backup`.
- The generated hook runs `gss scan --staged` first, and if clean, automatically executes `pre-commit.user-backup` so existing formatters/linters continue working.
- Use `--force` only if you want to replace an older `.user-backup` file.

---

## Verification

Check installation status in any repo:

```bash
python /path/to/GitOps-Secret-Shield/cli/gss.py status --path /path/to/your-repo
```

Example output:
```text
Repository Root : /path/to/your-repo
Hook Installed  : YES (GitOps Secret Shield)
User Hook Backup: YES
Docker CLI      : AVAILABLE
```

---

## Uninstall & Restore

To remove the Secret Shield hook and automatically restore `pre-commit.user-backup` (if one existed):

```bash
python /path/to/GitOps-Secret-Shield/cli/gss.py uninstall --path /path/to/your-repo
```

> **Security Note:** Local pre-commit hooks can be bypassed with `git commit --no-verify`. Always pair local hooks with the reusable GitHub Actions workflow (`GITHUB_ACTIONS_SETUP.md`).
