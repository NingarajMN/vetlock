from __future__ import annotations

import pytest

from vetlock.policy.compiler import (
    ALL_TARGETS,
    CompatibilityItem,
    compile_policy,
)
from vetlock.policy.schema import ServerRule, SkillPolicy, VetLockPolicy

VALID_SHA256 = "b" * 64


def test_compile_all_three_ides_single_key_matchers() -> None:
    policy = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[
            ServerRule(server_url="https://mcp.company.com/*"),
            ServerRule(
                server_command=["npx", "-y", "@modelcontextprotocol/server-postgres"],
                cursor_name="postgres",
                tools=["query_*", "describe_table"],
            ),
        ],
        deny_mcp=[
            ServerRule(server_url="http://evil.example.com/*"),
        ],
    )

    result = compile_policy(policy, targets=ALL_TARGETS)
    by_ide = {target.ide: target for target in result.targets}
    assert set(by_ide) == {"claude-code", "copilot", "cursor"}

    # Claude Code
    claude = by_ide["claude-code"]
    assert claude.filename == "claude-code/managed-settings.json"
    assert claude.payload["$schema"] == "https://json.schemastore.org/claude-code-settings.json"
    assert claude.payload["allowManagedMcpServersOnly"] is True
    assert claude.payload["allowedMcpServers"] == [
        {"serverUrl": "https://mcp.company.com/*"},
        {"serverCommand": ["npx", "-y", "@modelcontextprotocol/server-postgres"]},
    ]
    assert claude.payload["deniedMcpServers"] == [
        {"serverUrl": "http://evil.example.com/*"},
    ]
    for entry in claude.payload["allowedMcpServers"] + claude.payload["deniedMcpServers"]:
        assert len(entry) == 1

    # GitHub Copilot
    copilot = by_ide["copilot"]
    assert copilot.filename == "copilot/managed-settings.json"
    assert copilot.payload == {
        "allowedMcpServers": [
            {"serverUrl": "https://mcp.company.com/*"},
            {"serverCommand": ["npx", "-y", "@modelcontextprotocol/server-postgres"]},
        ],
        "deniedMcpServers": [
            {"serverUrl": "http://evil.example.com/*"},
        ],
    }
    for entry in copilot.payload["allowedMcpServers"] + copilot.payload["deniedMcpServers"]:
        assert len(entry) == 1

    # Cursor
    cursor = by_ide["cursor"]
    assert cursor.filename == "cursor/permissions.json"
    assert cursor.payload == {
        "$schema": "https://cursor.com/schemas/permissions.json",
        "mcpAllowlist": ["postgres:query_*", "postgres:describe_table"],
    }


def test_claude_code_mixed_servername_and_structural_matcher_warns_partial() -> None:
    policy = VetLockPolicy(
        allow_mcp=[
            ServerRule(server_url="https://mcp.company.com/*"),
            ServerRule(server_name="internal-docs"),
        ],
    )

    result = compile_policy(policy, targets=("claude-code",))
    claude = result.targets[0]

    partial_items = [item for item in claude.compatibility if item.status == "partial"]
    controls = {item.control for item in partial_items}
    assert "server_name" in controls
    assert "allow_mcp.server_name_precedence" in controls

    precedence_item = next(
        item for item in partial_items if item.control == "allow_mcp.server_name_precedence"
    )
    assert "serverName" in precedence_item.detail
    assert "ignore" in precedence_item.detail.lower()


def test_cursor_omits_empty_mcp_allowlist_and_marks_unsupported() -> None:
    policy = VetLockPolicy(
        allow_mcp=[
            ServerRule(server_url="https://mcp.company.com/*"),
        ],
    )

    result = compile_policy(policy, targets=("cursor",))
    cursor = result.targets[0]

    assert "mcpAllowlist" not in cursor.payload
    assert result.has_unsupported is True
    unsupported_controls = {item.control for item in result.unsupported_items}
    assert "mcpAllowlist" in unsupported_controls
    assert "allow_mcp" in unsupported_controls


def test_deny_mcp_and_tool_globs_flagged_unsupported_for_strict_mode() -> None:
    policy = VetLockPolicy(
        allow_mcp=[
            ServerRule(
                server_command=["npx", "-y", "db-mcp"],
                cursor_name="db",
                tools=["read_*"],
            ),
        ],
        deny_mcp=[
            ServerRule(server_url="https://blocked.example.com/*"),
        ],
    )

    result = compile_policy(policy, targets=ALL_TARGETS)
    assert result.has_unsupported is True

    unsupported_by_ide: dict[str, set[str]] = {}
    for item in result.unsupported_items:
        unsupported_by_ide.setdefault(item.ide, set()).add(item.control)

    assert "tools" in unsupported_by_ide["claude-code"]
    assert "tools" in unsupported_by_ide["copilot"]
    assert "deny_mcp" in unsupported_by_ide["cursor"]


def test_skills_policy_flagged_unsupported_across_native_ide_targets() -> None:
    policy = VetLockPolicy(
        allow_mcp=[
            ServerRule(server_name="docs"),
        ],
        skills=SkillPolicy(
            allowed_sha256={"deploy-helper": VALID_SHA256},
            block_unpinned=True,
        ),
    )

    result = compile_policy(policy, targets=ALL_TARGETS)
    assert result.has_unsupported is True

    for target in result.targets:
        skills_items = [
            item
            for item in target.compatibility
            if item.control == "skills" and item.status == "unsupported"
        ]
        assert len(skills_items) == 1


def test_copilot_strict_managed_only_false_and_builtin_github_warnings() -> None:
    policy = VetLockPolicy(
        strict_managed_only=False,
        allow_mcp=[],
    )

    result = compile_policy(policy, targets=("copilot",))
    copilot = result.targets[0]

    assert copilot.payload == {"allowedMcpServers": [], "deniedMcpServers": []}
    partial_controls = {
        item.control for item in copilot.compatibility if item.status == "partial"
    }
    assert "builtin_github_mcp" in partial_controls
    assert "strict_managed_only" in partial_controls


def test_cursor_deduplicates_allowlist_entries_preserving_order() -> None:
    policy = VetLockPolicy(
        allow_mcp=[
            ServerRule(
                server_command=["npx", "pg-a"],
                cursor_name="postgres",
                tools=["query_*", "list_tables"],
            ),
            ServerRule(
                server_command=["npx", "pg-b"],
                cursor_name="postgres",
                tools=["query_*", "describe_table"],
            ),
        ],
    )

    result = compile_policy(policy, targets=("cursor",))
    assert result.targets[0].payload["mcpAllowlist"] == [
        "postgres:query_*",
        "postgres:list_tables",
        "postgres:describe_table",
    ]


def test_compatibility_item_redacts_secrets_in_detail() -> None:
    secret_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    policy = VetLockPolicy(
        allow_mcp=[
            ServerRule(
                server_url=f"https://mcp.example.com/{secret_token}",
                tools=["read_only"],
            ),
        ],
    )

    result = compile_policy(policy, targets=ALL_TARGETS)
    for target in result.targets:
        for item in target.compatibility:
            assert secret_token not in item.detail

    direct = CompatibilityItem(
        ide="claude-code",
        control="tools",
        status="unsupported",
        detail=f"leaked {secret_token}",
    )
    assert secret_token not in direct.detail
    assert "ghp_…" in direct.detail


def test_compile_policy_rejects_unknown_target() -> None:
    policy = VetLockPolicy()
    with pytest.raises(ValueError, match="Unsupported target IDE"):
        compile_policy(policy, targets=("unknown-ide",))  # type: ignore[arg-type]
