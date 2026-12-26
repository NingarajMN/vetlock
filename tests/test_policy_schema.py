from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from vetlock.policy.schema import (
    PolicyLoadError,
    ServerRule,
    SkillPolicy,
    VetLockPolicy,
    load_policy,
)

VALID_SHA256 = "a" * 64


def test_load_valid_policy_yaml(tmp_path: Path) -> None:
    policy_file = tmp_path / "vetlock.yaml"
    policy_file.write_text(
        f"""\
version: 1
strict_managed_only: true
allow_mcp:
  - server_url: https://mcp.company.com/*
  - server_command: ["npx", "-y", "@modelcontextprotocol/server-postgres"]
    cursor_name: postgres
    tools: ["query_*", "describe_table"]
  - server_name: internal-docs
deny_mcp:
  - server_url: http://evil.example.com/*
  - server_command: ["python", "-m", "untrusted_server"]
skills:
  block_unpinned: true
  allowed_sha256:
    deploy-helper: "{VALID_SHA256}"
""",
        encoding="utf-8",
    )

    policy = load_policy(policy_file)

    assert isinstance(policy, VetLockPolicy)
    assert policy.version == 1
    assert policy.strict_managed_only is True
    assert len(policy.allow_mcp) == 3

    url_rule, cmd_rule, name_rule = policy.allow_mcp
    assert url_rule.matcher_kind == "server_url"
    assert url_rule.server_url == "https://mcp.company.com/*"
    assert url_rule.tools == ["*"]
    assert url_rule.cursor_name is None

    assert cmd_rule.matcher_kind == "server_command"
    assert cmd_rule.server_command == [
        "npx",
        "-y",
        "@modelcontextprotocol/server-postgres",
    ]
    assert cmd_rule.cursor_name == "postgres"
    assert cmd_rule.tools == ["query_*", "describe_table"]

    assert name_rule.matcher_kind == "server_name"
    assert name_rule.server_name == "internal-docs"
    assert name_rule.tools == ["*"]

    assert len(policy.deny_mcp) == 2
    assert policy.deny_mcp[0].matcher_kind == "server_url"
    assert policy.deny_mcp[1].matcher_kind == "server_command"

    assert policy.skills.block_unpinned is True
    assert policy.skills.allowed_sha256 == {"deploy-helper": VALID_SHA256}


def test_rejects_zero_or_multiple_transport_matchers() -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        ServerRule()

    with pytest.raises(ValidationError, match="exactly one"):
        ServerRule(
            server_url="https://x.example.com",
            server_command=["npx", "a"],
        )

    with pytest.raises(ValidationError, match="exactly one"):
        ServerRule(
            server_url="https://x.example.com",
            server_name="my-server",
        )

    with pytest.raises(ValidationError, match="exactly one"):
        ServerRule(
            server_command=["npx", "a"],
            server_name="my-server",
        )

    with pytest.raises(ValidationError, match="exactly one"):
        ServerRule(
            server_url="https://x.example.com",
            server_command=["npx", "a"],
            server_name="my-server",
        )


def test_rejects_invalid_url_scheme_empty_command_unknown_fields_bad_sha256(
    tmp_path: Path,
) -> None:
    # Invalid URL scheme
    with pytest.raises(ValidationError):
        ServerRule(server_url="file:///etc/passwd")

    with pytest.raises(ValidationError):
        ServerRule(server_url="ws://mcp.example.com")

    # Empty command or empty command argument
    with pytest.raises(ValidationError):
        ServerRule(server_command=[])

    with pytest.raises(ValidationError):
        ServerRule(server_command=["npx", ""])

    # Invalid server_name
    with pytest.raises(ValidationError):
        ServerRule(server_name="bad server/name!")

    # Empty tools list or blank tool name
    with pytest.raises(ValidationError):
        ServerRule(server_name="ok", tools=[])

    with pytest.raises(ValidationError):
        ServerRule(server_name="ok", tools=[" "])

    # Bad SHA-256 (wrong length / uppercase / non-hex)
    with pytest.raises(ValidationError):
        SkillPolicy(allowed_sha256={"skill-a": "not-a-sha256"})

    with pytest.raises(ValidationError):
        SkillPolicy(allowed_sha256={"skill-a": "A" * 64})

    # Extra unknown fields rejected via ConfigDict(extra="forbid")
    extra_field_yaml = tmp_path / "extra.yaml"
    extra_field_yaml.write_text(
        """\
version: 1
unknown_top_level_key: true
""",
        encoding="utf-8",
    )
    with pytest.raises(PolicyLoadError):
        load_policy(extra_field_yaml)

    # Bad SHA-256 via YAML loader raises PolicyLoadError
    bad_sha_yaml = tmp_path / "bad_sha.yaml"
    bad_sha_yaml.write_text(
        """\
version: 1
skills:
  allowed_sha256:
    my-skill: "12345"
""",
        encoding="utf-8",
    )
    with pytest.raises(PolicyLoadError):
        load_policy(bad_sha_yaml)

    # Non-mapping YAML root raises PolicyLoadError
    list_yaml = tmp_path / "list.yaml"
    list_yaml.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(PolicyLoadError):
        load_policy(list_yaml)

    # Missing file raises PolicyLoadError
    with pytest.raises(PolicyLoadError):
        load_policy(tmp_path / "does-not-exist.yaml")


def test_load_policy_redacts_secrets_in_errors(tmp_path: Path) -> None:
    secret_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    bad_yaml = tmp_path / "secret_broken.yaml"
    bad_yaml.write_text(
        f"allow_mcp: *{secret_token}\n",
        encoding="utf-8",
    )

    with pytest.raises(PolicyLoadError) as exc_info:
        load_policy(bad_yaml)

    message = str(exc_info.value)
    assert secret_token not in message
    assert "ghp_…" in message

    bad_schema_yaml = tmp_path / "secret_schema.yaml"
    bad_schema_yaml.write_text(
        f"version: 1\nallow_mcp:\n  - server_url: ftp://{secret_token}\n",
        encoding="utf-8",
    )

    with pytest.raises(PolicyLoadError) as schema_exc:
        load_policy(bad_schema_yaml)

    schema_message = str(schema_exc.value)
    assert secret_token not in schema_message
    assert "ghp_…" in schema_message


def test_policy_load_error_always_redacts_message() -> None:
    secret_token = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    err = PolicyLoadError(f"failed with token {secret_token}")
    assert secret_token not in str(err)
    assert "ghp_…" in str(err)
