#!/usr/bin/env python3
"""
GitOps Secret Shield CLI (gss) – Phase 5 Universal Repository Protection
Commands:
  gss init [--path <repo>] [--force]   Install portable pre-commit hook safely (preserves existing hooks)
  gss scan [--staged | --path <dir>]   Scan staged files or directory reusing ScannerService (never exposes raw secrets)
  gss status [--path <repo>]           Check hook installation and engine readiness
  gss uninstall [--path <repo>]        Remove Secret Shield hook and restore prior user hook if backed up
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Dict, Any

# Locate backend package dynamically relative to this script (no hardcoded absolute paths)
CLI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CLI_DIR.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.scanner_service import ScannerService, DetectionRulesConfig  # noqa: E402

HOOK_MARKER = "# GITOPS_SECRET_SHIELD_MANAGED_HOOK"
BACKUP_SUFFIX = ".user-backup"


def find_git_root(start_path: str = ".") -> Path:
    """Resolve the Git repository root for the target directory."""
    res = subprocess.run(
        ["git", "-C", os.path.abspath(start_path), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise RuntimeError(f"Not a Git repository: {os.path.abspath(start_path)}")
    return Path(res.stdout.strip())


def _build_hook_script(gss_script_path: Path) -> str:
    """Build portable POSIX shell pre-commit hook delegating to gss scan --staged."""
    # Convert Windows paths to forward slashes for Git Bash compatibility
    script_posix = str(gss_script_path).replace("\\", "/")
    py_exe = sys.executable.replace("\\", "/")
    return f"""#!/bin/sh
{HOOK_MARKER}
# Portable pre-commit hook installed by GitOps Secret Shield CLI (gss init)

echo "======================================"
echo "  GITOPS SECRET SHIELD (Pre-Commit)"
echo "======================================"

"{py_exe}" "{script_posix}" scan --staged
SCAN_EXIT=$?

if [ "$SCAN_EXIT" -ne 0 ]; then
    echo ""
    echo "[COMMIT BLOCKED] Remove exposed credentials before committing."
    exit 1
fi

# Chain original user hook if backed up during installation
HOOK_DIR="$(dirname "$0")"
if [ -x "$HOOK_DIR/pre-commit{BACKUP_SUFFIX}" ]; then
    "$HOOK_DIR/pre-commit{BACKUP_SUFFIX}" "$@" || exit $?
fi
exit 0
"""


def cmd_init(args: argparse.Namespace) -> int:
    try:
        git_root = find_git_root(args.path)
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    hooks_dir = git_root / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_file = hooks_dir / "pre-commit"
    backup_file = hooks_dir / f"pre-commit{BACKUP_SUFFIX}"

    if hook_file.exists():
        content = hook_file.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in content:
            if backup_file.exists() and not args.force:
                print(
                    f"[ERROR] Existing user hook and backup already exist at {hooks_dir}. Use --force to overwrite.",
                    file=sys.stderr,
                )
                return 2
            shutil.copy2(hook_file, backup_file)
            print(f"[INFO] Preserved existing pre-commit hook at: {backup_file}")

    hook_content = _build_hook_script(Path(__file__).resolve())
    hook_file.write_text(hook_content, encoding="utf-8", newline="\n")
    try:
        os.chmod(hook_file, 0o755)
    except Exception:
        pass

    print(f"[OK] GitOps Secret Shield pre-commit protection installed in: {git_root}")
    print("[NOTE] Local hooks protect developer commits but can be bypassed with --no-verify; always pair with CI/CD checks.")
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    try:
        git_root = find_git_root(args.path)
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    hooks_dir = git_root / ".git" / "hooks"
    hook_file = hooks_dir / "pre-commit"
    backup_file = hooks_dir / f"pre-commit{BACKUP_SUFFIX}"

    if not hook_file.exists():
        print("[INFO] No pre-commit hook found.")
        return 0

    content = hook_file.read_text(encoding="utf-8", errors="replace")
    if HOOK_MARKER not in content:
        print("[WARNING] Existing pre-commit hook is not managed by GitOps Secret Shield; leaving untouched.")
        return 0

    hook_file.unlink()
    if backup_file.exists():
        shutil.move(str(backup_file), str(hook_file))
        print(f"[OK] Uninstalled Secret Shield hook and restored previous user hook: {hook_file}")
    else:
        print(f"[OK] Uninstalled Secret Shield hook from: {git_root}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    try:
        git_root = find_git_root(args.path)
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    hooks_dir = git_root / ".git" / "hooks"
    hook_file = hooks_dir / "pre-commit"
    backup_file = hooks_dir / f"pre-commit{BACKUP_SUFFIX}"

    installed = hook_file.exists() and HOOK_MARKER in hook_file.read_text(encoding="utf-8", errors="replace")
    docker_ok = shutil.which("docker") is not None
    print(f"Repository Root : {git_root}")
    print(f"Hook Installed  : {'YES (GitOps Secret Shield)' if installed else 'NO'}")
    print(f"User Hook Backup: {'YES' if backup_file.exists() else 'NO'}")
    print(f"Docker CLI      : {'AVAILABLE' if docker_ok else 'NOT FOUND'}")
    return 0


def _is_binary_bytes(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = DetectionRulesConfig(
        enable_entropy_detection=not args.no_entropy,
        enable_context_detection=not args.no_entropy,
    )
    findings: List[Dict[str, Any]] = []
    files_scanned = 0

    if args.staged:
        try:
            git_root = find_git_root(args.path)
        except RuntimeError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2

        res = subprocess.run(
            ["git", "-C", str(git_root), "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        staged_files = [f.strip() for f in res.stdout.splitlines() if f.strip()]
        for rel_path in staged_files:
            blob = subprocess.run(
                ["git", "-C", str(git_root), "show", f":{rel_path}"],
                capture_output=True,
            )
            if blob.returncode != 0 or _is_binary_bytes(blob.stdout):
                continue
            files_scanned += 1
            text = blob.stdout.decode("utf-8", errors="replace")
            findings.extend(ScannerService.scan_text(text, file_path=rel_path, rules_config=cfg))
    else:
        target = Path(os.path.abspath(args.path))
        if not target.exists():
            print(f"[ERROR] Path does not exist: {target}", file=sys.stderr)
            return 2

        skip_dirs = {".git", "node_modules", "venv", "__pycache__", "dist", ".pytest_cache"}
        file_list = [target] if target.is_file() else [
            p for p in target.rglob("*")
            if p.is_file() and not any(part in skip_dirs for part in p.parts)
        ]
        for file_path in file_list:
            try:
                raw = file_path.read_bytes()
            except Exception:
                continue
            if _is_binary_bytes(raw) or len(raw) > 2 * 1024 * 1024:
                continue
            files_scanned += 1
            rel = str(file_path.relative_to(target) if target.is_dir() else file_path.name)
            text = raw.decode("utf-8", errors="replace")
            findings.extend(ScannerService.scan_text(text, file_path=rel, rules_config=cfg))

    if args.json_summary:
        summary = {
            "files_scanned": files_scanned,
            "findings_count": len(findings),
            "findings": [
                {
                    "detector_name": f["detector_name"],
                    "severity": f["severity"],
                    "risk_score": f["risk_score"],
                    "raw_secret_masked": f["raw_secret_masked"],
                    "secret_fingerprint": f["secret_fingerprint"],
                    "file_path": f["file_path"],
                    "line_number": f["line_number"],
                }
                for f in findings
            ],
        }
        Path(args.json_summary).write_text(json.dumps(summary, indent=2), encoding="utf-8")

    if findings:
        print(f"[SECURITY ALERT] {len(findings)} exposed secret(s) detected across {files_scanned} file(s):")
        for f in findings:
            print(
                f"  - [{f['severity']}] {f['detector_name']} in {f['file_path']}:{f['line_number']} "
                f"({f['raw_secret_masked']})"
            )
        return 0 if args.no_fail else 1

    print(f"[PASSED] Scanned {files_scanned} file(s). No exposed secrets detected.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gss", description="GitOps Secret Shield Universal CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Install portable pre-commit secret protection into a Git repository")
    p_init.add_argument("--path", default=".", help="Target Git repository path")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing backup if present")
    p_init.set_defaults(func=cmd_init)

    p_un = sub.add_parser("uninstall", help="Uninstall pre-commit hook and restore prior user hook")
    p_un.add_argument("--path", default=".", help="Target Git repository path")
    p_un.set_defaults(func=cmd_uninstall)

    p_st = sub.add_parser("status", help="Show hook and scanner status for a Git repository")
    p_st.add_argument("--path", default=".", help="Target Git repository path")
    p_st.set_defaults(func=cmd_status)

    p_sc = sub.add_parser("scan", help="Scan staged files or a directory for exposed secrets")
    p_sc.add_argument("--staged", action="store_true", help="Scan staged Git index files")
    p_sc.add_argument("--path", default=".", help="Target repository or directory path")
    p_sc.add_argument("--no-entropy", action="store_true", help="Disable Shannon entropy / context detection")
    p_sc.add_argument("--no-fail", action="store_true", help="Always exit 0 even when findings occur")
    p_sc.add_argument("--json-summary", default="", help="Write redacted JSON summary to file")
    p_sc.set_defaults(func=cmd_scan)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
