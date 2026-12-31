"""
Chapter 2: Secret Redactor & Context-Safe Log Slicer.

Strips accidental credentials before text hits any model (even local ones)
and shrinks huge log files down to high-signal lines that fit safely inside
a small context window.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Tuple

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{16,}")),
    ("GENERIC_API_KEY", re.compile(r"(?i)(api[_-]?key\s*[=:]\s*['\"]?)[A-Za-z0-9_\-]{12,}")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
]

SECURITY_KEYWORDS = (
    "failed",
    "denied",
    "unauthorized",
    "forbidden",
    "error",
    "sql",
    "sudo",
    "root",
    "blocked",
    "invalid",
    "timeout",
    "exploit",
)


def redact_secrets(text: str) -> str:
    """Replaces known secret patterns with safe placeholder tags."""
    cleaned = text
    for tag, pattern in SECRET_PATTERNS:
        if tag in ("BEARER_TOKEN", "GENERIC_API_KEY"):
            cleaned = pattern.sub(rf"\1[REDACTED_{tag}]", cleaned)
        else:
            cleaned = pattern.sub(f"[REDACTED_{tag}]", cleaned)
    return cleaned


def slice_security_logs(
    lines: Iterable[str],
    max_chars: int = 4000,
    context_before: int = 1,
) -> str:
    """
    Filters a huge raw log stream down to security-relevant lines,
    deduplicates repeated noise, redacts secrets, and enforces a hard
    character cap so the model's context window never overflows.
    """
    raw_lines = [line.rstrip("\n") for line in lines]
    selected: List[str] = []
    seen = set()

    for idx, line in enumerate(raw_lines):
        lower = line.lower()
        if any(kw in lower for kw in SECURITY_KEYWORDS):
            start = max(0, idx - context_before)
            for j in range(start, idx + 1):
                candidate = redact_secrets(raw_lines[j])
                # Deduplicate identical noisy repeats
                if candidate not in seen:
                    seen.add(candidate)
                    selected.append(f"L{j + 1}: {candidate}")

    # Enforce hard character budget from the end (most recent events first)
    kept: List[str] = []
    total = 0
    for entry in reversed(selected):
        if total + len(entry) + 1 > max_chars:
            break
        kept.append(entry)
        total += len(entry) + 1

    kept.reverse()
    return "\n".join(kept)
