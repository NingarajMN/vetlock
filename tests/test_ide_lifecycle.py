from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vetlock.cli import app
from vetlock.guard.evaluator import evaluate_hook_stream
from vetlock.guard.installer import (
    SUPPORTED_CLIENTS,
    GuardInstallError,
    guard_status,
    install_client_hooks,
    install_hooks,
    resolve_hook_path,
    uninstall_client_hooks,
    uninstall_hooks,
)
from vetlock.guard.toml_editor import GuardTomlError

_SAMPLE_POLICY = """\
version: 1
strict_managed_only: true
allow_mcp:
  - server_name: approved-docs
deny_mcp:
  - server_name: blocked-shell
"""


@pytest.mark.parametrize("client", SUPPORTED_CLIENTS)
@pytest.mark.parametrize("managed", [False, True], ids=["user", "managed"])
def test_isolated_full_ide_lifecycle(tmp_path: Path, client: str, managed: bool) -> None:
    """Verify missing -> install -> status -> reinstall -> policy -> backup -> uninstall."""
    home = tmp_path / "home"
    managed_root = tmp_path / "managed"
    policy_file = tmp_path / "vetlock.yaml"
    policy_file.write_text(_SAMPLE_POLICY, encoding="utf-8")

    # 1. Missing client behavior before installation.
    before = guard_status([client], managed=managed, home=home, managed_root=managed_root)
    assert len(before) == 1
    assert before[0].exists is False
    assert before[0].installed is False
    assert before[0].error is None

    un_missing = uninstall_client_hooks(
        client,
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    assert un_missing.action == "not_installed"
    assert un_missing.changed is False

    # 2. Fresh installation with policy & fail-mode.
    inst = install_client_hooks(
        client,
        managed=managed,
        home=home,
        managed_root=managed_root,
        policy_path=policy_file,
        fail_mode="closed",
    )
    assert inst.action == "installed"
    assert inst.changed is True
    assert inst.target_path.exists()
    assert inst.backup_path is None  # Nothing existed prior to install.

    # 3. Status reporting reflects active installation.
    active = guard_status([client], managed=managed, home=home, managed_root=managed_root)
    assert active[0].exists is True
    assert active[0].installed is True
    assert active[0].error is None
    assert len(active[0].events) >= 2

    # 4. Repeated idempotent installation updates in place and writes backup.
    reinst = install_client_hooks(
        client,
        managed=managed,
        home=home,
        managed_root=managed_root,
        policy_path=policy_file,
        fail_mode="open",
    )
    assert reinst.action == "updated"
    assert reinst.changed is True
    assert reinst.backup_path is not None
    assert reinst.backup_path.exists()

    # Ensure policy path & updated fail mode are reflected without duplicating entries.
    text_after = reinst.target_path.read_text(encoding="utf-8")
    assert "vetlock guard eval" in text_after
    assert "--fail-mode open" in text_after
    assert text_after.count("vetlock guard eval") == len(reinst.events)

    # 5. Clean uninstallation removes VetLock-only config file cleanly.
    un = uninstall_client_hooks(
        client,
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    assert un.action == "uninstalled"
    assert un.changed is True
    assert not inst.target_path.exists()

    after = guard_status([client], managed=managed, home=home, managed_root=managed_root)
    assert after[0].exists is False
    assert after[0].installed is False


@pytest.mark.parametrize("client", SUPPORTED_CLIENTS)
def test_isolated_recovery_after_interrupted_temp_and_corrupt_config(
    tmp_path: Path,
    client: str,
) -> None:
    """Verify leftover temp files do not break install and corrupt configs fail safely."""
    home = tmp_path / "home"
    target = resolve_hook_path(client, managed=False, home=home)
    target.parent.mkdir(parents=True, exist_ok=True)

    # Simulate an orphaned temp file from an interrupted prior run.
    leftover_tmp = target.parent / ".vl_deadbeef0000.tmp"
    leftover_tmp.write_text("partial interrupted write", encoding="utf-8")

    # Fresh install must succeed cleanly despite leftover sibling file.
    res = install_client_hooks(client, managed=False, home=home)
    assert res.action == "installed"
    assert target.exists()

    # Corrupt the target file and verify install/uninstall abort safely without clobbering it.
    corrupt_payload = "{corrupt json not closed"
    target.write_text(corrupt_payload, encoding="utf-8")
    with pytest.raises((GuardInstallError, GuardTomlError)):
        install_client_hooks(client, managed=False, home=home)
    assert target.read_text(encoding="utf-8") == corrupt_payload

    status = guard_status([client], managed=False, home=home)
    assert status[0].installed is False
    assert status[0].error is not None


def test_unsupported_client_rejected_without_filesystem_changes(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    with pytest.raises(ValueError, match="Unsupported guard client"):
        install_hooks(["unknown-ide"], home=home)
    with pytest.raises(ValueError, match="Unsupported guard client"):
        uninstall_hooks(["unknown-ide"], home=home)
    with pytest.raises(ValueError, match="Unsupported guard client"):
        guard_status(["unknown-ide"], home=home)

    runner = CliRunner()
    cli_res = runner.invoke(
        app,
        ["guard", "install", "--client", "unknown-ide", "--home", str(home)],
    )
    assert cli_res.exit_code == 2
    assert list(home.iterdir()) == []


@pytest.mark.parametrize(
    ("client", "payload_allow", "payload_deny"),
    [
        (
            "claude_code",
            {"hook_event_name": "PreToolUse", "tool_name": "mcp__approved-docs__read"},
            {"hook_event_name": "PreToolUse", "tool_name": "mcp__blocked-shell__exec"},
        ),
        (
            "cursor",
            {
                "hook_event_name": "beforeMCPExecution",
                "server_name": "approved-docs",
                "tool_name": "read",
            },
            {
                "hook_event_name": "beforeMCPExecution",
                "server_name": "blocked-shell",
                "tool_name": "exec",
            },
        ),
        (
            "codex",
            {"event": "PreToolUse", "server_name": "approved-docs", "tool_name": "read"},
            {"event": "PreToolUse", "server_name": "blocked-shell", "tool_name": "exec"},
        ),
        (
            "copilot",
            {"event": "PreToolUse", "server_name": "approved-docs", "tool_name": "read"},
            {"event": "PreToolUse", "server_name": "blocked-shell", "tool_name": "exec"},
        ),
    ],
)
def test_isolated_policy_enforcement_across_all_four_clients(
    tmp_path: Path,
    client: str,
    payload_allow: dict[str, str],
    payload_deny: dict[str, str],
) -> None:
    policy_file = tmp_path / "vetlock.yaml"
    policy_file.write_text(_SAMPLE_POLICY, encoding="utf-8")

    import io

    allow_decision = evaluate_hook_stream(
        io.StringIO(json.dumps(payload_allow)),
        client=client,
        policy_path=policy_file,
        fail_mode="closed",
    )
    assert allow_decision.decision == "allow"
    assert allow_decision.degraded is False

    deny_decision = evaluate_hook_stream(
        io.StringIO(json.dumps(payload_deny)),
        client=client,
        policy_path=policy_file,
        fail_mode="closed",
    )
    assert deny_decision.decision == "deny"
    assert deny_decision.degraded is False
    assert "VL401" in deny_decision.rule_ids
