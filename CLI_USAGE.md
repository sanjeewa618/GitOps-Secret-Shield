# GitOps Secret Shield CLI (`gss`) Reference

The `gss` CLI (`cli/gss.py`, packaged via `pyproject.toml`) exposes GitOps Secret Shield's `ScannerService` intelligence engine for any repository without duplicating detection logic or exposing hardcoded local paths.

---

## Installation

### Option A: Run Directly with Python
```bash
python cli/gss.py <command> [options]
```

### Option B: Editable Package Install (`gss` entry point)
From the `GitOps-Secret-Shield` root directory:
```bash
pip install -e .
gss --help
```

---

## Commands

### 1. `gss init`
Installs a portable POSIX `pre-commit` hook in `<repo>/.git/hooks/pre-commit`, preserving any existing user hook as `pre-commit.user-backup`.

```bash
gss init [--path <repo>] [--force]
```
- `--path`: Target Git repository directory (default: `.`).
- `--force`: Overwrite an existing `pre-commit.user-backup` if present.

### 2. `gss scan`
Scans staged Git index blobs (`--staged`) or a directory tree (`--path`) using `ScannerService.scan_text`.

```bash
gss scan [--staged | --path <dir>] [--no-entropy] [--no-fail] [--json-summary <file>]
```
- `--staged`: Inspects files staged in Git index (`git diff --cached --name-only --diff-filter=ACM` + `git show :<path>`), skipping binary blobs.
- `--path`: Scans files under directory/file (skips `.git`, `node_modules`, `venv`, `__pycache__`, `dist`, `.pytest_cache`, binary files, and files > 2 MB).
- `--no-entropy`: Disables Shannon entropy & context-aware detection (regex patterns only).
- `--no-fail`: Returns exit code `0` even if secrets are found (useful for advisory scans).
- `--json-summary`: Writes redacted findings (`detector_name`, `severity`, `risk_score`, `raw_secret_masked`, `secret_fingerprint`, `file_path`, `line_number`) to a JSON file.

Exit codes: `0` (clean or `--no-fail`), `1` (secrets detected), `2` (invalid repository or path).

### 3. `gss status`
Displays the Git root, managed hook status, user backup presence, and Docker CLI availability.

```bash
gss status [--path <repo>]
```

### 4. `gss uninstall`
Removes the GitOps Secret Shield managed hook and restores `pre-commit.user-backup` if one exists. Never deletes unmanaged third-party hooks.

```bash
gss uninstall [--path <repo>]
```
