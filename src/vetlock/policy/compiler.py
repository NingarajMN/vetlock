from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from vetlock.policy.schema import ServerRule, VetLockPolicy
from vetlock.redaction import redact_text

__all__ = [
    "ALL_TARGETS",
    "CompatibilityItem",
    "CompiledTarget",
    "CompileResult",
    "SupportLevel",
    "TargetIDE",
    "compile_policy",
]

TargetIDE = Literal["claude-code", "copilot", "cursor"]
ALL_TARGETS: tuple[TargetIDE, ...] = ("claude-code", "copilot", "cursor")
SupportLevel = Literal["supported", "partial", "unsupported", "requires_admin_deployment"]

_CLAUDE_CODE_SCHEMA = "https://json.schemastore.org/claude-code-settings.json"
_CURSOR_SCHEMA = "https://cursor.com/schemas/permissions.json"


@dataclass(frozen=True)
class CompatibilityItem:
    """Single compatibility assessment entry for a policy control on a target IDE."""

    ide: TargetIDE
    control: str
    status: SupportLevel
    detail: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "detail", redact_text(self.detail))


@dataclass(frozen=True)
class CompiledTarget:
    """Compiled native policy payload and compatibility report for one IDE."""

    ide: TargetIDE
    filename: str
    payload: dict[str, Any]
    compatibility: tuple[CompatibilityItem, ...]


@dataclass(frozen=True)
class CompileResult:
    """Aggregated compilation output across all requested target IDEs."""

    targets: tuple[CompiledTarget, ...]

    @property
    def has_unsupported(self) -> bool:
        return any(
            item.status == "unsupported"
            for target in self.targets
            for item in target.compatibility
        )

    @property
    def unsupported_items(self) -> tuple[CompatibilityItem, ...]:
        return tuple(
            item
            for target in self.targets
            for item in target.compatibility
            if item.status == "unsupported"
        )


def _rule_to_native_matcher(rule: ServerRule) -> dict[str, Any]:
    """Convert a ServerRule into a single-key Claude Code / Copilot matcher dict."""
    if rule.server_url is not None:
        return {"serverUrl": rule.server_url}
    if rule.server_command is not None:
        return {"serverCommand": list(rule.server_command)}
    assert rule.server_name is not None
    return {"serverName": rule.server_name}


def _rule_label(rule: ServerRule) -> str:
    if rule.server_url is not None:
        return f"server_url={rule.server_url}"
    if rule.server_command is not None:
        return f"server_command={' '.join(rule.server_command)}"
    return f"server_name={rule.server_name}"


def _has_tool_restrictions(rule: ServerRule) -> bool:
    return rule.tools != ["*"]


def _has_skills_policy(policy: VetLockPolicy) -> bool:
    return bool(policy.skills.allowed_sha256) or policy.skills.block_unpinned


def _compile_claude_code(policy: VetLockPolicy) -> CompiledTarget:
    items: list[CompatibilityItem] = []

    allowed = [_rule_to_native_matcher(rule) for rule in policy.allow_mcp]
    denied = [_rule_to_native_matcher(rule) for rule in policy.deny_mcp]

    payload: dict[str, Any] = {
        "$schema": _CLAUDE_CODE_SCHEMA,
        "allowManagedMcpServersOnly": policy.strict_managed_only,
        "allowedMcpServers": allowed,
        "deniedMcpServers": denied,
    }

    items.append(
        CompatibilityItem(
            ide="claude-code",
            control="strict_managed_only",
            status="requires_admin_deployment",
            detail=(
                "allowManagedMcpServersOnly requires OS-level MDM or admin deployment "
                "of claude-code/managed-settings.json."
            ),
        )
    )

    if policy.allow_mcp:
        items.append(
            CompatibilityItem(
                ide="claude-code",
                control="allow_mcp",
                status="supported",
                detail=f"Compiled {len(policy.allow_mcp)} allow_mcp rule(s) to allowedMcpServers.",
            )
        )

    if policy.deny_mcp:
        items.append(
            CompatibilityItem(
                ide="claude-code",
                control="deny_mcp",
                status="supported",
                detail=f"Compiled {len(policy.deny_mcp)} deny_mcp rule(s) to deniedMcpServers.",
            )
        )

    all_rules = (*policy.allow_mcp, *policy.deny_mcp)
    if any(rule.matcher_kind == "server_name" for rule in all_rules):
        items.append(
            CompatibilityItem(
                ide="claude-code",
                control="server_name",
                status="partial",
                detail=(
                    "serverName is a user-chosen label, not a security boundary; "
                    "prefer server_url or server_command."
                ),
            )
        )

    allow_has_name = any(rule.matcher_kind == "server_name" for rule in policy.allow_mcp)
    allow_has_structural = any(
        rule.matcher_kind in {"server_url", "server_command"} for rule in policy.allow_mcp
    )
    if allow_has_name and allow_has_structural:
        items.append(
            CompatibilityItem(
                ide="claude-code",
                control="allow_mcp.server_name_precedence",
                status="partial",
                detail=(
                    "Mixing serverName with serverUrl/serverCommand in allowedMcpServers "
                    "causes Claude Code to ignore serverName fallback for transports that "
                    "have structural matchers."
                ),
            )
        )

    tool_restricted = [rule for rule in all_rules if _has_tool_restrictions(rule)]
    if tool_restricted:
        labels = ", ".join(_rule_label(rule) for rule in tool_restricted)
        items.append(
            CompatibilityItem(
                ide="claude-code",
                control="tools",
                status="unsupported",
                detail=(
                    "Claude Code managed-settings.json governs servers, not per-tool globs "
                    f"({labels})."
                ),
            )
        )

    if _has_skills_policy(policy):
        items.append(
            CompatibilityItem(
                ide="claude-code",
                control="skills",
                status="unsupported",
                detail=(
                    "Skills SHA-256 pinning and block_unpinned have no native Claude Code "
                    "managed-settings.json equivalent; enforce via vetlock policy check or "
                    "vetlock pin."
                ),
            )
        )

    return CompiledTarget(
        ide="claude-code",
        filename="claude-code/managed-settings.json",
        payload=payload,
        compatibility=tuple(items),
    )


def _compile_copilot(policy: VetLockPolicy) -> CompiledTarget:
    items: list[CompatibilityItem] = []

    allowed = [_rule_to_native_matcher(rule) for rule in policy.allow_mcp]
    denied = [_rule_to_native_matcher(rule) for rule in policy.deny_mcp]

    payload: dict[str, Any] = {
        "allowedMcpServers": allowed,
        "deniedMcpServers": denied,
    }

    items.append(
        CompatibilityItem(
            ide="copilot",
            control="managed_deployment",
            status="requires_admin_deployment",
            detail=(
                "Copilot managed-settings.json requires enterprise admin or MDM deployment "
                "to enforce allowedMcpServers and deniedMcpServers."
            ),
        )
    )

    items.append(
        CompatibilityItem(
            ide="copilot",
            control="builtin_github_mcp",
            status="partial",
            detail=(
                "GitHub Copilot's built-in GitHub MCP server is exempt from "
                "managed-settings.json allow/deny controls."
            ),
        )
    )

    if not policy.strict_managed_only:
        items.append(
            CompatibilityItem(
                ide="copilot",
                control="strict_managed_only",
                status="partial",
                detail=(
                    "Copilot managed-settings.json is always fail-closed when "
                    "allowedMcpServers is set; strict_managed_only=false cannot be relaxed "
                    "natively."
                ),
            )
        )

    if policy.allow_mcp:
        items.append(
            CompatibilityItem(
                ide="copilot",
                control="allow_mcp",
                status="supported",
                detail=f"Compiled {len(policy.allow_mcp)} allow_mcp rule(s) to allowedMcpServers.",
            )
        )

    if policy.deny_mcp:
        items.append(
            CompatibilityItem(
                ide="copilot",
                control="deny_mcp",
                status="supported",
                detail=f"Compiled {len(policy.deny_mcp)} deny_mcp rule(s) to deniedMcpServers.",
            )
        )

    all_rules = (*policy.allow_mcp, *policy.deny_mcp)
    if any(rule.matcher_kind == "server_name" for rule in all_rules):
        items.append(
            CompatibilityItem(
                ide="copilot",
                control="server_name",
                status="partial",
                detail=(
                    "serverName is a user-chosen label, not a security boundary; "
                    "prefer server_url or server_command."
                ),
            )
        )

    tool_restricted = [rule for rule in all_rules if _has_tool_restrictions(rule)]
    if tool_restricted:
        labels = ", ".join(_rule_label(rule) for rule in tool_restricted)
        items.append(
            CompatibilityItem(
                ide="copilot",
                control="tools",
                status="unsupported",
                detail=(
                    "Copilot managed-settings.json governs servers, not per-tool globs "
                    f"({labels})."
                ),
            )
        )

    if _has_skills_policy(policy):
        items.append(
            CompatibilityItem(
                ide="copilot",
                control="skills",
                status="unsupported",
                detail=(
                    "Skills SHA-256 pinning and block_unpinned have no native Copilot "
                    "managed-settings.json equivalent; enforce via vetlock policy check or "
                    "vetlock pin."
                ),
            )
        )

    return CompiledTarget(
        ide="copilot",
        filename="copilot/managed-settings.json",
        payload=payload,
        compatibility=tuple(items),
    )


def _compile_cursor(policy: VetLockPolicy) -> CompiledTarget:
    items: list[CompatibilityItem] = []

    payload: dict[str, Any] = {
        "$schema": _CURSOR_SCHEMA,
    }

    allowlist_entries: list[str] = []
    seen: set[str] = set()
    unmapped_allow_rules: list[ServerRule] = []

    for rule in policy.allow_mcp:
        cursor_label = rule.cursor_name or rule.server_name
        if cursor_label is None:
            unmapped_allow_rules.append(rule)
            continue
        for tool in rule.tools:
            entry = f"{cursor_label}:{tool}"
            if entry not in seen:
                seen.add(entry)
                allowlist_entries.append(entry)

    if allowlist_entries:
        payload["mcpAllowlist"] = allowlist_entries
        items.append(
            CompatibilityItem(
                ide="cursor",
                control="allow_mcp",
                status="supported",
                detail=(
                    f"Compiled {len(allowlist_entries)} mcpAllowlist entry/entries to "
                    "cursor/permissions.json."
                ),
            )
        )
    else:
        items.append(
            CompatibilityItem(
                ide="cursor",
                control="mcpAllowlist",
                status="unsupported",
                detail=(
                    "No Cursor-named allow rules; omitted mcpAllowlist to avoid "
                    "state.vscdb fallback."
                ),
            )
        )

    for rule in unmapped_allow_rules:
        items.append(
            CompatibilityItem(
                ide="cursor",
                control="allow_mcp",
                status="unsupported",
                detail=(
                    f"Rule {_rule_label(rule)} has no cursor_name; URL/command rules without "
                    "cursor_name require Cursor Enterprise admin policy / MDM mcp.json."
                ),
            )
        )

    if policy.deny_mcp:
        items.append(
            CompatibilityItem(
                ide="cursor",
                control="deny_mcp",
                status="unsupported",
                detail=(
                    f"{len(policy.deny_mcp)} deny_mcp rule(s) cannot be expressed in "
                    "cursor/permissions.json (allowlist-only); deny requires Cursor "
                    "Enterprise admin controls."
                ),
            )
        )

    items.append(
        CompatibilityItem(
            ide="cursor",
            control="strict_managed_only",
            status="requires_admin_deployment",
            detail=(
                "Enforcing managed-only MCP servers in Cursor requires Enterprise admin "
                "deployment or MDM distribution of cursor/permissions.json."
            ),
        )
    )

    if _has_skills_policy(policy):
        items.append(
            CompatibilityItem(
                ide="cursor",
                control="skills",
                status="unsupported",
                detail=(
                    "Skills SHA-256 pinning and block_unpinned have no native Cursor "
                    "permissions.json equivalent; enforce via vetlock policy check or "
                    "vetlock pin."
                ),
            )
        )

    return CompiledTarget(
        ide="cursor",
        filename="cursor/permissions.json",
        payload=payload,
        compatibility=tuple(items),
    )


def compile_policy(
    policy: VetLockPolicy,
    targets: Sequence[TargetIDE] = ALL_TARGETS,
) -> CompileResult:
    """Compile a VetLockPolicy into native managed configs for the requested target IDEs."""
    compiled: list[CompiledTarget] = []
    for target in targets:
        if target == "claude-code":
            compiled.append(_compile_claude_code(policy))
        elif target == "copilot":
            compiled.append(_compile_copilot(policy))
        elif target == "cursor":
            compiled.append(_compile_cursor(policy))
        else:
            raise ValueError(redact_text(f"Unsupported target IDE: {target!r}"))
    return CompileResult(targets=tuple(compiled))
