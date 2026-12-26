from __future__ import annotations

import fnmatch
from collections.abc import Sequence

from vetlock.models import Finding, ServerConfig, Severity, SkillArtifact
from vetlock.pins import skill_hash
from vetlock.policy.schema import ServerRule, VetLockPolicy
from vetlock.redaction import redact_text

__all__ = [
    "evaluate_policy",
    "matches_server_rule",
]


def matches_server_rule(cfg: ServerConfig, rule: ServerRule) -> bool:
    """Return True when a local MCP server configuration matches a policy ServerRule."""
    if rule.server_url is not None:
        return cfg.url is not None and fnmatch.fnmatchcase(cfg.url, rule.server_url)
    if rule.server_command is not None:
        return cfg.command is not None and [cfg.command, *cfg.args] == rule.server_command
    return cfg.name == rule.server_name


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

        if policy.strict_managed_only and not any(
            matches_server_rule(cfg, rule) for rule in policy.allow_mcp
        ):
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
