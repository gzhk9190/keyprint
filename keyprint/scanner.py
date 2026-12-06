"""Filesystem and git-history scanning.

- Walks files, skips binary-looking blobs and conventional noise
  (node_modules, .git internals unless --git-history, lockfiles).
- --git-history scans `git log -p --all` output so commits that *removed*
  a secret still surface - the majority of real leaks.
- A secret in git history is reported even if the working tree is clean.
"""

from __future__ import annotations

import fnmatch
import subprocess
import sys
from pathlib import Path

from .engine import Engine, Finding

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox",
             "dist", "build", ".mypy_cache", ".pytest_cache", "target"}
BINARY_SNIFF = 8192
MAX_FILE_BYTES = 8 * 1024 * 1024


def _looks_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk or chunk.count(b"\xff") > len(chunk) * 0.3


def _excluded(path: Path, patterns: list[str] | None) -> bool:
    if not patterns:
        return False
    posix = path.as_posix()
    name = path.name
    for pat in patterns:
        if fnmatch.fnmatch(posix, pat) or fnmatch.fnmatch(name, pat) or pat.rstrip("/") in posix:
            return True
    return False


def iter_files(paths: list[str], exclude: list[str] | None = None) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        path = Path(p)
        if path.is_file():
            if not _excluded(path, exclude):
                out.append(path)
        elif path.is_dir():
            for f in path.rglob("*"):
                if f.is_file() and not any(part in SKIP_DIRS for part in f.parts)                         and not _excluded(f, exclude):
                    out.append(f)
    return out


def scan_path(engine: Engine, target: str, exclude: list[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    path = Path(target)
    if path.is_dir():
        files = iter_files([target], exclude)
    else:
        files = [] if _excluded(path, exclude) else [path]
    for f in files:
        try:
            if f.stat().st_size > MAX_FILE_BYTES:
                continue
            with open(f, "rb") as fh:
                head = fh.read(BINARY_SNIFF)
                if _looks_binary(head):
                    continue
                fh.seek(0)
                text = fh.read().decode("utf-8", errors="replace")
        except OSError:
            continue
        findings.extend(engine.scan_text(text, file=str(f)))
    return findings


def scan_stdin(engine: Engine) -> list[Finding]:
    text = sys.stdin.read()
    return engine.scan_text(text, file="<stdin>")


def scan_git_history(engine: Engine, repo: str) -> list[Finding]:
    """Scan every line of every commit diff on the current branch set."""
    try:
        proc = subprocess.run(
            ["git", "-C", repo, "log", "-p", "-U0", "--all", "--no-color", "--full-index"],
            capture_output=True, text=True, errors="replace", timeout=600,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"git history scan failed: {e}") from e
    if proc.returncode != 0:
        raise RuntimeError(f"git log failed: {proc.stderr.strip()}")
    findings = engine.scan_text(proc.stdout, file="<git history>")
    # attribute pseudo-file names from diff headers where possible
    current_file = "<git history>"
    attributed: list[Finding] = []
    lines = proc.stdout.splitlines()
    for f in findings:
        # find the last +++ header before the finding's line
        consumed = 0
        for ln in lines:
            if consumed >= f.line_number:
                break
            if ln.startswith("+++ b/"):
                current_file = ln[6:].split("\t")[0]
            consumed += 1
        f.file = f"<git history> {current_file}"
        attributed.append(f)
    return attributed