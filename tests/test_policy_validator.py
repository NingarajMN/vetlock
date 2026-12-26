from __future__ import annotations

import pytest

from vetlock.policy.compiler import ALL_TARGETS, CompiledTarget, compile_policy
from vetlock.policy.schema import ServerRule, VetLockPolicy
from vetlock.policy.validator import (
    CompiledPolicyValidationError,
    assert_valid_compiled_target,
    validate_compiled_target,
)


def test_validates_compiler_outputs_cleanly() -> None:
    policy = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[
            ServerRule(server_url="https://mcp.company.com/*"),
            ServerRule(
                server_command=["npx", "-y", "@modelcontextprotocol/server-postgres"],
                cursor_name="postgres",
                tools=["query_*"],
            ),
            ServerRule(server_name="internal-docs"),
        ],
        deny_mcp=[
            ServerRule(server_url="http://evil.example.com/*"),
        ],
    )

    result = compile_policy(policy, targets=ALL_TARGETS)
    for target in result.targets:
        assert validate_compiled_target(target) == []
        assert_valid_compiled_target(target)

    # Also validate empty-cursor-allowlist output (omitted mcpAllowlist is valid)
    no_cursor_policy = VetLockPolicy(
        allow_mcp=[ServerRule(server_url="https://mcp.company.com/*")],
    )
    cursor_target = compile_policy(no_cursor_policy, targets=("cursor",)).targets[0]
    assert validate_compiled_target(cursor_target) == []
    assert_valid_compiled_target(cursor_target)


def test_rejects_multi_key_claude_and_copilot_matchers() -> None:
    claude_bad = CompiledTarget(
        ide="claude-code",
        filename="claude-code/managed-settings.json",
        payload={
            "$schema": "https://json.schemastore.org/claude-code-settings.json",
            "allowManagedMcpServersOnly": True,
            "allowedMcpServers": [
                {
                    "serverUrl": "https://mcp.company.com/*",
                    "serverName": "company",
                }
            ],
            "deniedMcpServers": [],
        },
        compatibility=(),
    )
    claude_errors = validate_compiled_target(claude_bad)
    assert any("exactly one matcher key" in err for err in claude_errors)
    with pytest.raises(CompiledPolicyValidationError):
        assert_valid_compiled_target(claude_bad)

    copilot_bad = CompiledTarget(
        ide="copilot",
        filename="copilot/managed-settings.json",
        payload={
            "allowedMcpServers": [],
            "deniedMcpServers": [
                {
                    "serverCommand": ["npx", "evil"],
                    "serverName": "evil",
                }
            ],
        },
        compatibility=(),
    )
    copilot_errors = validate_compiled_target(copilot_bad)
    assert any("exactly one matcher key" in err for err in copilot_errors)
    with pytest.raises(CompiledPolicyValidationError):
        assert_valid_compiled_target(copilot_bad)


def test_rejects_cursor_empty_mcp_allowlist() -> None:
    cursor_empty = CompiledTarget(
        ide="cursor",
        filename="cursor/permissions.json",
        payload={
            "$schema": "https://cursor.com/schemas/permissions.json",
            "mcpAllowlist": [],
        },
        compatibility=(),
    )

    errors = validate_compiled_target(cursor_empty)
    assert len(errors) == 1
    assert "state.vscdb" in errors[0]

    with pytest.raises(CompiledPolicyValidationError, match="state.vscdb"):
        assert_valid_compiled_target(cursor_empty)


def test_rejects_invalid_cursor_allowlist_entry_without_colon() -> None:
    cursor_bad = CompiledTarget(
        ide="cursor",
        filename="cursor/permissions.json",
        payload={
            "$schema": "https://cursor.com/schemas/permissions.json",
            "mcpAllowlist": ["postgres_without_tool", ":missing_server", "missing_tool:"],
        },
        compatibility=(),
    )

    errors = validate_compiled_target(cursor_bad)
    assert len(errors) == 3
    for err in errors:
        assert "<server>:<tool>" in err

    with pytest.raises(CompiledPolicyValidationError):
        assert_valid_compiled_target(cursor_bad)


def test_rejects_invalid_claude_and_copilot_field_types() -> None:
    claude_bad = CompiledTarget(
        ide="claude-code",
        filename="claude-code/managed-settings.json",
        payload={
            "$schema": "",
            "allowManagedMcpServersOnly": "yes",
            "allowedMcpServers": [
                {"serverCommand": []},
                {"serverUrl": ""},
                {"unknownKey": "x"},
            ],
            "deniedMcpServers": "not-a-list",
        },
        compatibility=(),
    )

    errors = validate_compiled_target(claude_bad)
    assert any("$schema" in err for err in errors)
    assert any("allowManagedMcpServersOnly" in err for err in errors)
    assert any("serverCommand" in err for err in errors)
    assert any("serverUrl" in err for err in errors)
    assert any("unsupported matcher key" in err for err in errors)
    assert any("deniedMcpServers must be a list" in err for err in errors)


def test_validation_errors_redact_secrets() -> None:
    secret_token = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    cursor_bad = CompiledTarget(
        ide="cursor",
        filename="cursor/permissions.json",
        payload={
            "$schema": "https://cursor.com/schemas/permissions.json",
            "mcpAllowlist": [f"no_colon_{secret_token}"],
        },
        compatibility=(),
    )

    errors = validate_compiled_target(cursor_bad)
    assert len(errors) == 1
    assert secret_token not in errors[0]
    assert "ghp_…" in errors[0]

    with pytest.raises(CompiledPolicyValidationError) as exc_info:
        assert_valid_compiled_target(cursor_bad)
    assert secret_token not in str(exc_info.value)
