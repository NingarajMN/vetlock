from __future__ import annotations

import contextlib
import os
import re
from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from vetlock.models import Finding

__all__ = [
    "SECRET_TOKEN_PATTERNS",
    "enforce_owner_only_permissions",
    "redact_finding",
    "redact_json_value",
    "redact_text",
    "redact_value",
    "sanitize_url_for_display",
]

# Order matters: PEM/URL credentials precede token prefixes; sk-ant- must precede sk-.
SECRET_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("url_password", re.compile(r"://[^/\s:@]+:([^/\s@]+)@")),
    (
        "url_query_secret",
        re.compile(
            r"(?i)([?&][A-Za-z0-9_.-]*(?:key|token|secret|password|sig|signature|auth)"
            r"[A-Za-z0-9_.-]*=)([^&#\s\"']{4,})"
        ),
    ),
    ("github_pat_classic", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("github_pat_fine", re.compile(r"github_pat_[A-Za-z0-9_]{22,}")),
    ("gitlab_pat", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("npm_token", re.compile(r"npm_[A-Za-z0-9]{20,}")),
    ("huggingface_token", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("pypi_token", re.compile(r"pypi-[A-Za-z0-9_-]{20,}")),
    ("sendgrid_key", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    ("stripe_live_key", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("aws_access_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("google_oauth_token", re.compile(r"ya29\.[A-Za-z0-9_-]{20,}")),
    (
        "jwt_token",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{12,}=*)")),
    ("basic_auth", re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/]{12,}={0,2})")),
)


def redact_value(value: str) -> str:
    """Redact a secret string, preserving at most a 4-character prefix when length >= 8."""
    return f"{value[:4]}…" if len(value) >= 8 else "…"


def _replace_match(name: str, match: re.Match[str]) -> str:
    full = match.group(0)
    if name == "pem_private_key":
        return "[REDACTED_PRIVATE_KEY]"
    if name == "bearer_token":
        prefix = full[: match.start(1) - match.start(0)]
        return f"{prefix}{redact_value(match.group(1))}"
    if name == "basic_auth":
        prefix = full[: match.start(1) - match.start(0)]
        return f"{prefix}…"
    if name == "url_query_secret":
        return f"{match.group(1)}…"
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


def redact_json_value(value: Any) -> Any:
    """Recursively apply redact_text to all strings and mapping keys in JSON-compatible values."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            (redact_text(k) if isinstance(k, str) else k): redact_json_value(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_json_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_json_value(item) for item in value)
    return value


def sanitize_url_for_display(url: str) -> str:
    """Sanitize a URL for display/logging by masking userinfo, query values, and fragments."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_text(url)

    netloc = parts.netloc
    if "@" in netloc:
        _userinfo, _at, hostport = netloc.rpartition("@")
        netloc = f"***@{hostport}"

    sanitized_query = ""
    if parts.query:
        redacted_pairs: list[str] = []
        for item in parts.query.split("&"):
            if not item:
                continue
            key, _sep, _value = item.partition("=")
            redacted_pairs.append(f"{key}=***")
        sanitized_query = "&".join(redacted_pairs)

    rebuilt = urlunsplit((parts.scheme, netloc, parts.path, sanitized_query, ""))
    return redact_text(rebuilt)


def enforce_owner_only_permissions(path: Path, *, is_dir: bool = False) -> None:
    """Restrict permissions to 0o700 (dir) or 0o600 (file) on POSIX, skipping symlinks."""
    if os.name == "nt":
        return
    mode = 0o700 if is_dir else 0o600
    with contextlib.suppress(OSError):
        if path.is_symlink():
            return
        os.chmod(path, mode)


def redact_finding(finding: Finding) -> Finding:
    """Return a copy of finding with text metadata, message, and evidence redacted."""
    return replace(
        finding,
        target_key=redact_text(finding.target_key),
        tool=redact_text(finding.tool) if finding.tool is not None else None,
        message=redact_text(finding.message),
        evidence=redact_text(finding.evidence),
    )
