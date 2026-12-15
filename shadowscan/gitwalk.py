from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Iterator, List

from .detectors import Finding, scan_text


def _is_git_repo(root: Path) -> bool:
    return (root / ".git").exists()


def iter_workdir_files(root: Path) -> Iterator[Path]:
    skip_dirs = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for name in filenames:
            p = Path(dirpath) / name
            # skip obvious binaries
            if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".pyc"}:
                continue
            yield p


def scan_workdir(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    for path in iter_workdir_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        findings.extend(scan_text(text, path=rel))
    return findings


def scan_history(root: Path, max_commits: int = 200) -> List[Finding]:
    if not _is_git_repo(root):
        return []
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "log", "-p", f"-n{max_commits}", "--pretty=format:COMMIT:%H"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return []
    if proc.returncode != 0:
        return []

    findings: List[Finding] = []
    current_commit = "unknown"
    current_file = "unknown"
    buf: list[str] = []

    def flush() -> None:
        nonlocal buf
        if not buf:
            return
        text = "\n".join(buf)
        for f in scan_text(text, path=f"history:{current_commit[:8]}:{current_file}"):
            findings.append(f)
        buf = []

    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT:"):
            flush()
            current_commit = line.split(":", 1)[1]
        elif line.startswith("diff --git"):
            flush()
            parts = line.split(" b/")
            current_file = parts[-1] if len(parts) > 1 else "unknown"
        elif line.startswith("+") and not line.startswith("+++"):
            buf.append(line[1:])
    flush()
    return findings
