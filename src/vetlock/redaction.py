from __future__ import annotations

import re
from dataclasses import replace
from functools import partial

from vetlock.models import Finding

__all__ = [
    "SECRET_TOKEN_PATTERNS",
    "redact_finding",
    "redact_text",
    "redact_value",
]

# Order matters: more specific prefixes (e.g., sk-ant-) must precede generic ones (sk-).
SECRET_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat_classic", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("github_pat_fine", re.compile(r"github_pat_[A-Za-z0-9_]{22,}")),
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("bearer_token", re.compile(r"Bearer\s+([A-Za-z0-9._\-]{20,})")),
    ("url_password", re.compile(r"://[^/\s:@]+:([^/\s@]+)@")),
)


def redact_value(value: str) -> str:
    """Redact a secret string, preserving at most a 4-character prefix when length >= 8."""
    return f"{value[:4]}…" if len(value) >= 8 else "…"


def _replace_match(name: str, match: re.Match[str]) -> str:
    full = match.group(0)
    if name == "bearer_token":
        prefix = full[: match.start(1) - match.start(0)]
        return f"{prefix}{redact_value(match.group(1))}"
    if name == "url_password":
        # Strip the entire password so zero characters of URL credentials leak.
        prefix = full[: match.start(1) - match.start(0)]
        suffix = full[match.end(1) - match.start(0) :]
        return f"{prefix}…{suffix}"
    return redact_value(full)


def redact_text(text: str) -> str:
    """Replace every known secret pattern in arbitrary free text with a redacted form."""
    result = text
    for name, pattern in SECRET_TOKEN_PATTERNS:
        result = pattern.sub(partial(_replace_match, name), result)
    return result


def redact_finding(finding: Finding) -> Finding:
    """Return a copy of finding with text metadata, message, and evidence redacted."""
    return replace(
        finding,
        target_key=redact_text(finding.target_key),
        tool=redact_text(finding.tool) if finding.tool is not None else None,
        message=redact_text(finding.message),
        evidence=redact_text(finding.evidence),
    )
