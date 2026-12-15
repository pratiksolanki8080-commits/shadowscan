from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .gitwalk import scan_history, scan_workdir


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="shadowscan",
        description="Find leaked secrets in git history and working tree",
    )
    parser.add_argument("path", nargs="?", default=".", help="Repo path (default: .)")
    parser.add_argument("--history", action="store_true", help="Scan git history")
    parser.add_argument("--max-commits", type=int, default=200, help="History depth")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Attempt live verification for supported secret types (network)",
    )
    args = parser.parse_args(argv)

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"path not found: {root}", file=sys.stderr)
        sys.exit(2)

    findings = scan_workdir(root)
    if args.history:
        findings.extend(scan_history(root, max_commits=args.max_commits))

    # de-dupe by (kind, redacted, path)
    seen: set[tuple[str, str, str]] = set()
    unique = []
    for f in findings:
        key = (f.kind, f.redacted, f.path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    live_count = 0
    for f in unique:
        verify_note = "skipped"
        if args.verify:
            # Placeholder: real verifiers would call provider APIs carefully.
            # We keep this explicit so users know verification is opt-in and limited.
            verify_note = "not implemented in v0.1 (pattern-only)"
        print(f"[{f.severity}] {f.kind}  path={f.path}:{f.line}")
        print(f"       value={f.redacted}")
        print(f"       verify={verify_note}")
        print()

    print(f"Summary: {len(unique)} findings" + (f" ({live_count} live)" if args.verify else ""))
    sys.exit(1 if unique else 0)


if __name__ == "__main__":
    main()
