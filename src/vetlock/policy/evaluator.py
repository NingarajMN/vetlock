from __future__ import annotations

import fnmatch
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

from vetlock.models import Finding, ServerConfig, Severity, SkillArtifact, ToolDef
from vetlock.pins import project_pin_key, skill_hash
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


def _host_matches(cfg_host: str, rule_host: str) -> bool:
    """Match hostnames with strict subdomain boundaries for leading '*.' wildcards."""
    cfg = cfg_host.lower().rstrip(".")
    raw_rule = rule_host.lower()
    if raw_rule.startswith("*."):
        suffix = raw_rule[2:].rstrip(".")
        if not cfg or not suffix or suffix.startswith("."):
            return False
        if not any(ch in suffix for ch in "*?["):
            if cfg == suffix or not cfg.endswith("." + suffix):
                return False
            prefix = cfg[: -len(suffix) - 1]
            return bool(prefix) and all(label for label in prefix.split("."))
        for idx, ch in enumerate(cfg):
            if ch == "." and idx > 0:
                prefix = cfg[:idx]
                if all(label for label in prefix.split(".")) and fnmatch.fnmatchcase(
                    cfg[idx + 1 :], suffix
                ):
                    return True
        return False
    rule = raw_rule.rstrip(".")
    if not cfg or not rule:
        return False
    if not any(ch in rule for ch in "*?["):
        return cfg == rule
    return fnmatch.fnmatchcase(cfg, rule)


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

    cfg_host = cfg_parts.hostname or ""
    rule_host = rule_parts.hostname or ""
    if not _host_matches(cfg_host, rule_host):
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


def _extract_server_tool_names(
    cfg: ServerConfig,
    tools_by_server: Mapping[str, Sequence[str | ToolDef]] | None,
) -> tuple[str, ...] | None:
    """Resolve advertised tool names for cfg from an optional tools_by_server mapping."""
    if tools_by_server is None:
        return None
    raw_tools = tools_by_server.get(cfg.key)
    if raw_tools is None:
        raw_tools = tools_by_server.get(cfg.name)
    if raw_tools is None:
        return None
    return tuple(item if isinstance(item, str) else item.name for item in raw_tools)


def _skill_lookup_candidates(artifact: SkillArtifact) -> list[str]:
    """Return ordered allowed_sha256 lookup keys from most specific path to bare name."""
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(key: str) -> None:
        if key and key not in seen:
            seen.add(key)
            candidates.append(key)

    path_variants: list[Path] = [artifact.path]
    try:
        resolved = artifact.path.resolve()
        if resolved != artifact.path:
            path_variants.insert(0, resolved)
    except (OSError, RuntimeError, ValueError):
        pass

    for variant in path_variants:
        _add(variant.as_posix())

    cwd: Path | None = None
    cwd_resolved: Path | None = None
    try:
        cwd = Path.cwd()
        cwd_resolved = cwd.resolve()
    except (OSError, RuntimeError, ValueError):
        cwd = None
        cwd_resolved = None

    for variant in path_variants:
        for base in (cwd, cwd_resolved):
            if base is None:
                continue
            try:
                _add(variant.relative_to(base).as_posix())
            except ValueError:
                continue

    for variant in path_variants:
        parts = [part for part in variant.parts if part not in ("", "/", "\\") and ":" not in part]
        for start in range(len(parts) - 1):
            subpath = "/".join(parts[start:])
            if "/" in subpath:
                _add(subpath)

    _add(project_pin_key(artifact.key, artifact.path))
    _add(artifact.key)
    _add(artifact.name)
    return candidates


def _lookup_allowed_sha256(
    artifact: SkillArtifact,
    allowed_sha256: Mapping[str, str],
) -> str | None:
    """Look up an expected SHA-256 digest by scoped path/key before bare artifact name."""
    for candidate in _skill_lookup_candidates(artifact):
        if candidate in allowed_sha256:
            return allowed_sha256[candidate]
    return None


def evaluate_policy(
    policy: VetLockPolicy,
    configs: Sequence[ServerConfig] = (),
    skills: Sequence[SkillArtifact] = (),
    *,
    tools_by_server: Mapping[str, Sequence[str | ToolDef]] | None = None,
) -> list[Finding]:
    """Evaluate local MCP server configs and skills against a VetLockPolicy."""
    findings: list[Finding] = []

    for cfg in configs:
        server_tools = _extract_server_tool_names(cfg, tools_by_server)
        matching_deny_rules = [
            rule for rule in policy.deny_mcp if matches_server_rule(cfg, rule)
        ]
        server_level_deny = next(
            (rule for rule in matching_deny_rules if "*" in rule.tools or server_tools is None),
            None,
        )
        if server_level_deny is not None:
            findings.append(
                Finding(
                    rule_id="VL401",
                    severity=Severity.HIGH,
                    target_key=redact_text(cfg.key),
                    message=redact_text(
                        f"MCP server '{cfg.key}' matches a denied policy rule"
                    ),
                    evidence=redact_text(f"deny_mcp={_describe_rule(server_level_deny)}"),
                    source=cfg.source,
                )
            )
            continue

        denied_tools: set[str] = set()
        if matching_deny_rules and server_tools is not None:
            for tool_name in server_tools:
                matched_rule = next(
                    (
                        rule
                        for rule in matching_deny_rules
                        if any(fnmatch.fnmatchcase(tool_name, pat) for pat in rule.tools)
                    ),
                    None,
                )
                if matched_rule is not None:
                    denied_tools.add(tool_name)
                    findings.append(
                        Finding(
                            rule_id="VL401",
                            severity=Severity.HIGH,
                            target_key=redact_text(cfg.key),
                            tool=redact_text(tool_name),
                            message=redact_text(
                                f"Tool '{tool_name}' on MCP server '{cfg.key}' matches a "
                                "denied policy rule"
                            ),
                            evidence=redact_text(
                                f"deny_mcp={_describe_rule(matched_rule)} "
                                f"tools={','.join(matched_rule.tools)}"
                            ),
                            source=cfg.source,
                        )
                    )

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
            continue

        matching_allow_rules = [
            rule for rule in policy.allow_mcp if matches_server_rule(cfg, rule)
        ]
        if matching_allow_rules and server_tools is not None:
            allowed_patterns = [pat for rule in matching_allow_rules for pat in rule.tools]
            if "*" not in allowed_patterns:
                for tool_name in server_tools:
                    if tool_name in denied_tools:
                        continue
                    if not any(
                        fnmatch.fnmatchcase(tool_name, pat) for pat in allowed_patterns
                    ):
                        findings.append(
                            Finding(
                                rule_id="VL402",
                                severity=Severity.HIGH,
                                target_key=redact_text(cfg.key),
                                tool=redact_text(tool_name),
                                message=redact_text(
                                    f"Tool '{tool_name}' on MCP server '{cfg.key}' is not "
                                    "allowed by policy rule tools allowlist"
                                ),
                                evidence=redact_text(
                                    f"tools={','.join(allowed_patterns)}"
                                ),
                                source=cfg.source,
                            )
                        )

    allowed_sha256 = policy.skills.allowed_sha256
    for artifact in skills:
        expected_sha256 = _lookup_allowed_sha256(artifact, allowed_sha256)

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
