from __future__ import annotations

import fnmatch
from collections.abc import Sequence
from urllib.parse import SplitResult, urlsplit

from vetlock.models import Finding, ServerConfig, Severity, SkillArtifact
from vetlock.pins import skill_hash
from vetlock.policy.schema import ServerRule, VetLockPolicy
from vetlock.redaction import redact_text

__all__ = [
    "evaluate_policy",
    "matches_server_rule",
]


def _default_port(scheme: str) -> int | None:
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _split_url_pattern(pattern: str) -> SplitResult | None:
    try:
        parts = urlsplit(pattern)
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return None
    return parts


def _url_matches(url: str, pattern: str) -> bool:
    """Match URL against a pattern component-by-component without crossing boundaries."""
    cfg_parts = _split_url_pattern(url)
    rule_parts = _split_url_pattern(pattern)
    if cfg_parts is None or rule_parts is None:
        return False

    cfg_scheme = cfg_parts.scheme.lower()
    rule_scheme = rule_parts.scheme.lower()
    if cfg_scheme != rule_scheme:
        return False

    # Reject userinfo (@) in candidate URL unless the rule explicitly specifies userinfo.
    rule_has_userinfo = rule_parts.username is not None or rule_parts.password is not None
    cfg_has_userinfo = cfg_parts.username is not None or cfg_parts.password is not None
    if cfg_has_userinfo and not rule_has_userinfo:
        return False
    if rule_has_userinfo and (
        cfg_parts.username != rule_parts.username or cfg_parts.password != rule_parts.password
    ):
        return False

    cfg_host = (cfg_parts.hostname or "").lower()
    rule_host = (rule_parts.hostname or "").lower()
    if not fnmatch.fnmatchcase(cfg_host, rule_host):
        return False

    try:
        cfg_port = cfg_parts.port if cfg_parts.port is not None else _default_port(cfg_scheme)
        rule_port = rule_parts.port if rule_parts.port is not None else _default_port(rule_scheme)
    except ValueError:
        return False
    if rule_parts.port is not None and cfg_port != rule_port:
        return False
    if rule_parts.port is None and cfg_parts.port is not None and cfg_port != rule_port:
        return False

    cfg_path = cfg_parts.path or "/"
    rule_path = rule_parts.path or "/"
    if not fnmatch.fnmatchcase(cfg_path, rule_path):
        return False

    if rule_parts.query and not fnmatch.fnmatchcase(cfg_parts.query, rule_parts.query):
        return False
    return not rule_parts.fragment or fnmatch.fnmatchcase(cfg_parts.fragment, rule_parts.fragment)


def matches_server_rule(cfg: ServerConfig, rule: ServerRule) -> bool:
    """Return True when a local MCP server configuration matches a policy ServerRule."""
    if rule.server_url is not None:
        return cfg.url is not None and _url_matches(cfg.url, rule.server_url)
    if rule.server_command is not None:
        return cfg.command is not None and [cfg.command, *cfg.args] == rule.server_command
    return cfg.name == rule.server_name


def _is_server_allowed(cfg: ServerConfig, allow_rules: Sequence[ServerRule]) -> bool:
    """Return True only when every configured transport on cfg is allowed."""
    if cfg.url is not None and cfg.command is not None:
        url_ok = any(
            (rule.server_url is not None or rule.server_name is not None)
            and matches_server_rule(cfg, rule)
            for rule in allow_rules
        )
        cmd_ok = any(
            (rule.server_command is not None or rule.server_name is not None)
            and matches_server_rule(cfg, rule)
            for rule in allow_rules
        )
        return url_ok and cmd_ok
    return any(matches_server_rule(cfg, rule) for rule in allow_rules)


def _describe_rule(rule: ServerRule) -> str:
    if rule.server_url is not None:
        return f"server_url={rule.server_url}"
    if rule.server_command is not None:
        return f"server_command={' '.join(rule.server_command)}"
    return f"server_name={rule.server_name}"


def _describe_server(cfg: ServerConfig) -> str:
    if cfg.url is not None:
        return f"url={cfg.url}"
    if cfg.command is not None:
        return f"command={' '.join([cfg.command, *cfg.args])}"
    return f"name={cfg.name}"


def evaluate_policy(
    policy: VetLockPolicy,
    configs: Sequence[ServerConfig] = (),
    skills: Sequence[SkillArtifact] = (),
) -> list[Finding]:
    """Evaluate local MCP server configs and skills against a VetLockPolicy."""
    findings: list[Finding] = []

    for cfg in configs:
        denied_rule = next(
            (rule for rule in policy.deny_mcp if matches_server_rule(cfg, rule)),
            None,
        )
        if denied_rule is not None:
            findings.append(
                Finding(
                    rule_id="VL401",
                    severity=Severity.HIGH,
                    target_key=redact_text(cfg.key),
                    message=redact_text(
                        f"MCP server '{cfg.key}' matches a denied policy rule"
                    ),
                    evidence=redact_text(f"deny_mcp={_describe_rule(denied_rule)}"),
                    source=cfg.source,
                )
            )
            continue

        if policy.strict_managed_only and not _is_server_allowed(cfg, policy.allow_mcp):
            findings.append(
                Finding(
                    rule_id="VL402",
                    severity=Severity.HIGH,
                    target_key=redact_text(cfg.key),
                    message=redact_text(
                        f"MCP server '{cfg.key}' is not listed in allow_mcp while "
                        "strict_managed_only is enabled"
                    ),
                    evidence=redact_text(_describe_server(cfg)),
                    source=cfg.source,
                )
            )

    allowed_sha256 = policy.skills.allowed_sha256
    for artifact in skills:
        expected_sha256: str | None = None
        if artifact.key in allowed_sha256:
            expected_sha256 = allowed_sha256[artifact.key]
        elif artifact.name in allowed_sha256:
            expected_sha256 = allowed_sha256[artifact.name]

        if expected_sha256 is not None:
            actual_sha256 = skill_hash(artifact)
            if actual_sha256 != expected_sha256:
                findings.append(
                    Finding(
                        rule_id="VL403",
                        severity=Severity.CRITICAL,
                        target_key=redact_text(artifact.key),
                        message=redact_text(
                            f"Skill or rule '{artifact.key}' SHA-256 digest does not match "
                            "policy pin"
                        ),
                        evidence=redact_text(
                            f"expected={expected_sha256[:12]} actual={actual_sha256[:12]}"
                        ),
                        source=artifact.path,
                    )
                )
        elif policy.skills.block_unpinned:
            actual_sha256 = skill_hash(artifact)
            findings.append(
                Finding(
                    rule_id="VL404",
                    severity=Severity.MEDIUM,
                    target_key=redact_text(artifact.key),
                    message=redact_text(
                        f"Skill or rule '{artifact.key}' is not listed in "
                        "policy.skills.allowed_sha256"
                    ),
                    evidence=redact_text(f"sha256={actual_sha256[:12]}"),
                    source=artifact.path,
                )
            )

    return findings
