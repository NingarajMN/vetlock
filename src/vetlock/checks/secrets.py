from __future__ import annotations

import re

from vetlock.models import Finding, ServerConfig, Severity
from vetlock.redaction import SECRET_TOKEN_PATTERNS, redact_text, redact_value

__all__ = ["check_config_secrets"]

_SUSPICIOUS_ENV_KEY_RE = re.compile(
    r"(?i)(?:token|secret|key|password|passwd|(?:^|[^a-z])pat(?:$|[^a-z])|credential)"
)
_SECRET_REFERENCE_RE = re.compile(
    r"^(?:"
    r"\$\{[^}]+\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]*"
    r"|%[^%\s]+%"
    r"|env:.+"
    r"|op://.+"
    r"|vault:.+"
    r")$"
)
_CONTEXT_REDACT_PATTERNS = frozenset({"bearer_token", "url_password"})
_MIN_GENERIC_SECRET_LEN = 16


def _format_vl001_evidence(pattern_name: str, matched: str) -> str:
    """Format redacted evidence for a VL001 match without leaking secret characters."""
    if pattern_name in _CONTEXT_REDACT_PATTERNS:
        return redact_text(matched)
    return redact_value(matched)


def _overlaps(span: tuple[int, int], seen: list[tuple[int, int]]) -> bool:
    """Return True if span overlaps any previously matched span in seen."""
    start, end = span
    return any(start < prev_end and end > prev_start for prev_start, prev_end in seen)


def _scan_known_secrets(cfg: ServerConfig, value: str, location: str) -> list[Finding]:
    """Scan a single string value against SECRET_TOKEN_PATTERNS and emit VL001 findings."""
    findings: list[Finding] = []
    matched_spans: list[tuple[int, int]] = []

    for name, pattern in SECRET_TOKEN_PATTERNS:
        for match in pattern.finditer(value):
            if name == "url_password" and _is_secret_reference(match.group(1)):
                continue
            span = match.span()
            if _overlaps(span, matched_spans):
                continue
            matched_spans.append(span)
            findings.append(
                Finding(
                    rule_id="VL001",
                    severity=Severity.HIGH,
                    target_key=cfg.key,
                    message=f"Hardcoded secret ({name}) detected in {location}",
                    evidence=_format_vl001_evidence(name, match.group(0)),
                    source=cfg.source,
                )
            )

    return findings


def _is_secret_reference(value: str) -> bool:
    """Return True if value is a placeholder/secret-manager reference rather than a literal."""
    return _SECRET_REFERENCE_RE.match(value.strip()) is not None


def check_config_secrets(cfg: ServerConfig) -> list[Finding]:
    """Run VL001-VL002 secret checks against a normalized MCP server configuration."""
    findings: list[Finding] = []

    for env_key, env_val in cfg.env.items():
        env_findings = _scan_known_secrets(cfg, env_val, f"env variable {env_key!r}")
        if env_findings:
            findings.extend(env_findings)
        elif (
            _SUSPICIOUS_ENV_KEY_RE.search(env_key) is not None
            and len(env_val) >= _MIN_GENERIC_SECRET_LEN
            and not _is_secret_reference(env_val)
        ):
            findings.append(
                Finding(
                    rule_id="VL002",
                    severity=Severity.MEDIUM,
                    target_key=cfg.key,
                    message=f"Potential hardcoded secret in env variable {env_key!r}",
                    evidence=f"{env_key}={redact_value(env_val)}",
                    source=cfg.source,
                )
            )

    for idx, arg in enumerate(cfg.args):
        findings.extend(_scan_known_secrets(cfg, arg, f"argument[{idx}]"))

    if cfg.url:
        findings.extend(_scan_known_secrets(cfg, cfg.url, "server URL"))

    for header_key, header_val in cfg.headers.items():
        findings.extend(_scan_known_secrets(cfg, header_val, f"header {header_key!r}"))

    return findings
