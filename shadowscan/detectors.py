from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable, List


@dataclass
class Finding:
    kind: str
    severity: str  # HIGH | MED | LOW
    path: str
    line: int
    redacted: str
    raw: str


# High-signal patterns (precision over recall)
PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws_access_key", "HIGH", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github_pat", "HIGH", re.compile(r"\b(ghp_[A-Za-z0-9]{36,})\b")),
    ("github_oauth", "HIGH", re.compile(r"\b(gho_[A-Za-z0-9]{36,})\b")),
    ("github_fine_grained", "HIGH", re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b")),
    ("slack_token", "HIGH", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("stripe_live", "HIGH", re.compile(r"\b(sk_live_[A-Za-z0-9]{20,})\b")),
    ("openai_key", "HIGH", re.compile(r"\b(sk-[A-Za-z0-9]{20,})\b")),
    ("google_api", "MED", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("jwt", "MED", re.compile(r"\b(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b")),
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    ent = 0.0
    n = len(s)
    for v in freq.values():
        p = v / n
        ent -= p * math.log2(p)
    return ent


def _redact(value: str) -> str:
    if len(value) <= 12:
        return value[:4] + "*" * max(0, len(value) - 4)
    return value[:4] + "*" * 32 + value[-4:]


def scan_text(text: str, path: str = "<memory>") -> List[Finding]:
    findings: List[Finding] = []
    for i, line in enumerate(text.splitlines(), start=1):
        for kind, severity, pattern in PATTERNS:
            for m in pattern.finditer(line):
                raw = m.group(1)
                findings.append(
                    Finding(
                        kind=kind,
                        severity=severity,
                        path=path,
                        line=i,
                        redacted=_redact(raw),
                        raw=raw,
                    )
                )
        # generic high-entropy assignment (lower priority)
        for m in re.finditer(
            r"(?i)(api[_-]?key|secret|token|password)\s*[=:]\s*['\"]([A-Za-z0-9/+=_\-]{20,})['\"]",
            line,
        ):
            raw = m.group(2)
            if _entropy(raw) >= 3.5:
                findings.append(
                    Finding(
                        kind="generic_secret",
                        severity="MED",
                        path=path,
                        line=i,
                        redacted=_redact(raw),
                        raw=raw,
                    )
                )
    return findings


def scan_files(paths: Iterable[str]) -> List[Finding]:
    out: List[Finding] = []
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                out.extend(scan_text(f.read(), path=path))
        except OSError:
            continue
    return out
