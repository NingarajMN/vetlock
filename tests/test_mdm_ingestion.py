from __future__ import annotations

import json
import plistlib
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import vetlock.cli as cli_mod
from vetlock.inventory.mdm import (
    ManagedMdmSettings,
    load_managed_mdm_settings,
    render_intune_oma_uri,
    render_macos_mobileconfig,
    render_windows_gpo_reg,
)

_DENY_POLICY = """\
version: 1
strict_managed_only: true
allow_mcp:
  - server_name: safe-srv
deny_mcp:
  - server_name: evil-srv
"""


def test_macos_mobileconfig_round_trip_ingestion(tmp_path: Path) -> None:
    xml_text = render_macos_mobileconfig(
        policy_path="/etc/vetlock/vetlock.yaml",
        fail_mode="closed",
        org_identifier="dev.vetlock.managed",
    )
    plist_file = tmp_path / "dev.vetlock.managed.plist"
    plist_file.write_text(xml_text, encoding="utf-8")

    settings = load_managed_mdm_settings(plist_path=plist_file)
    assert settings.is_configured is True
    assert settings.policy_path == Path("/etc/vetlock/vetlock.yaml")
    assert settings.fail_mode == "closed"
    assert settings.managed_by == "vetlock"
    assert settings.warnings == ()


def test_macos_flat_managed_preferences_plist_and_validation(tmp_path: Path) -> None:
    flat_plist = tmp_path / "flat.plist"
    flat_plist.write_bytes(
        plistlib.dumps(
            {
                "PolicyPath": "/Library/VetLock/policy.yaml",
                "FailMode": "open",
                "ManagedBy": "vetlock",
            },
            fmt=plistlib.FMT_XML,
        )
    )
    settings = load_managed_mdm_settings(plist_path=flat_plist)
    assert settings.policy_path == Path("/Library/VetLock/policy.yaml")
    assert settings.fail_mode == "open"
    assert settings.warnings == ()

    # Malformed FailMode & control chars in PolicyPath produce warnings and are ignored.
    bad_plist = tmp_path / "bad.plist"
    bad_plist.write_bytes(
        plistlib.dumps(
            {
                "PolicyPath": "/etc/vetlock/bad\npath.yaml",
                "FailMode": "allow_all",
            },
            fmt=plistlib.FMT_XML,
        )
    )
    bad_settings = load_managed_mdm_settings(plist_path=bad_plist)
    assert bad_settings.policy_path is None
    assert bad_settings.fail_mode is None
    assert len(bad_settings.warnings) == 2

    # Missing plist returns empty ManagedMdmSettings cleanly.
    missing = load_managed_mdm_settings(plist_path=tmp_path / "absent.plist")
    assert missing.is_configured is False
    assert missing.warnings == ()


def test_macos_plist_refuses_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    plist_file = tmp_path / "linked.plist"
    plist_file.write_bytes(
        plistlib.dumps({"PolicyPath": "/etc/vetlock.yaml"}, fmt=plistlib.FMT_XML)
    )

    monkeypatch.setattr(
        "vetlock.inventory.mdm.os_is_symlink",
        lambda p: p == plist_file,
    )
    settings = load_managed_mdm_settings(plist_path=plist_file)
    assert settings.is_configured is False
    assert any("symlinked MDM plist" in w for w in settings.warnings)


def test_windows_registry_mdm_ingestion_matches_intune_and_gpo_keys() -> None:
    intune = render_intune_oma_uri(
        policy_path=r"C:\ProgramData\VetLock\vetlock.yaml",
        fail_mode="closed",
    )
    gpo = render_windows_gpo_reg(
        policy_path=r"C:\ProgramData\VetLock\vetlock.yaml",
        fail_mode="closed",
    )
    assert "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\VetLock" in gpo

    # Reconstruct the registry key map implied by the Intune OMA-URI payload.
    reg_map: dict[str, Any] = {
        item["omaUri"].rsplit("/", 1)[-1]: item["value"]
        for item in intune["oma_settings"]
    }
    settings = load_managed_mdm_settings(registry_reader=lambda: reg_map)
    assert settings.is_configured is True
    assert settings.policy_path == Path(r"C:\ProgramData\VetLock\vetlock.yaml")
    assert settings.fail_mode == "closed"
    assert settings.managed_by == "vetlock"
    assert settings.source is not None and "SOFTWARE\\Policies\\VetLock" in settings.source

    # Empty / removed registry key reverts cleanly.
    empty = load_managed_mdm_settings(registry_reader=lambda: None)
    assert empty.is_configured is False
    assert empty.policy_path is None
    assert empty.fail_mode is None


def test_guard_eval_and_status_consume_mdm_settings_with_cli_precedence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_file = tmp_path / "managed-vetlock.yaml"
    policy_file.write_text(_DENY_POLICY, encoding="utf-8")

    mdm = ManagedMdmSettings(
        policy_path=policy_file,
        fail_mode="open",
        managed_by="vetlock",
        source=f"macos_plist:{tmp_path / 'dev.vetlock.managed.plist'}",
    )
    monkeypatch.setattr(cli_mod, "load_managed_mdm_settings", lambda: mdm)
    runner = CliRunner()

    # 1. guard status --json surfaces active MDM settings for admin verification.
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    st_res = runner.invoke(
        cli_mod.app,
        ["guard", "status", "--home", str(fake_home), "--json"],
    )
    assert st_res.exit_code == 0, st_res.output
    st_payload = json.loads(st_res.stdout)
    assert st_payload["mdm_settings"]["policy_path"] == str(policy_file)
    assert st_payload["mdm_settings"]["fail_mode"] == "open"

    # 2. guard eval without --policy uses MDM PolicyPath and denies evil-srv.
    deny_res = runner.invoke(
        cli_mod.app,
        ["guard", "eval", "--client", "cursor"],
        input=json.dumps(
            {
                "hook_event_name": "beforeMCPExecution",
                "server_name": "evil-srv",
                "tool_name": "run",
            }
        ),
    )
    assert deny_res.exit_code == 0, deny_res.output
    deny_out = json.loads(deny_res.stdout)
    assert deny_out["permission"] == "deny"
    assert "evil-srv" in deny_out["agent_message"]
    assert "denied" in deny_out["agent_message"].lower()
    assert "degraded" not in deny_out["agent_message"].lower()

    # 3. guard eval without --fail-mode uses MDM FailMode ('open') on malformed JSON.
    open_res = runner.invoke(
        cli_mod.app,
        ["guard", "eval", "--client", "cursor"],
        input="{not valid json",
    )
    assert open_res.exit_code == 0, open_res.output
    assert json.loads(open_res.stdout)["permission"] == "allow"

    # 4. Explicit CLI --fail-mode closed overrides MDM FailMode ('open').
    override_res = runner.invoke(
        cli_mod.app,
        ["guard", "eval", "--client", "cursor", "--fail-mode", "closed"],
        input="{not valid json",
    )
    assert override_res.exit_code == 0, override_res.output
    assert json.loads(override_res.stdout)["permission"] == "deny"

    # 5. Removing MDM configuration reverts guard eval to default fail-closed.
    monkeypatch.setattr(cli_mod, "load_managed_mdm_settings", lambda: ManagedMdmSettings())
    reverted_res = runner.invoke(
        cli_mod.app,
        ["guard", "eval", "--client", "cursor"],
        input="{not valid json",
    )
    assert reverted_res.exit_code == 0, reverted_res.output
    assert json.loads(reverted_res.stdout)["permission"] == "deny"


def test_mdm_negative_cases_and_explicit_policy_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Path traversal in org_identifier is rejected.
    with pytest.raises(ValueError, match="path traversal"):
        load_managed_mdm_settings(org_identifier="../evil")

    # 2. Malformed plist XML returns warning without crashing.
    corrupt_plist = tmp_path / "corrupt.plist"
    corrupt_plist.write_text("<not valid plist", encoding="utf-8")
    corrupt_res = load_managed_mdm_settings(plist_path=corrupt_plist)
    assert corrupt_res.is_configured is False
    assert any("Malformed MDM plist" in w for w in corrupt_res.warnings)

    # 3. Oversized plist (> 1 MiB) is rejected with warning.
    big_plist = tmp_path / "oversized.plist"
    big_plist.write_bytes(b"a" * (1_048_576 + 16))
    big_res = load_managed_mdm_settings(plist_path=big_plist)
    assert big_res.is_configured is False
    assert any("Unable to read MDM plist" in w for w in big_res.warnings)

    # 4. Windows registry reader OSError returns warning cleanly.
    def _fail_reg() -> dict[str, Any] | None:
        raise OSError("registry read failed")

    reg_err = load_managed_mdm_settings(registry_reader=_fail_reg)
    assert reg_err.is_configured is False
    assert any("Unable to read Windows MDM registry" in w for w in reg_err.warnings)

    # 5. Explicit CLI --policy overrides MDM PolicyPath.
    mdm_policy = tmp_path / "mdm.yaml"
    mdm_policy.write_text(_DENY_POLICY, encoding="utf-8")
    cli_policy = tmp_path / "cli.yaml"
    cli_policy.write_text(
        "version: 1\nstrict_managed_only: false\nallow_mcp:\n  - server_name: evil-srv\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cli_mod,
        "load_managed_mdm_settings",
        lambda: ManagedMdmSettings(policy_path=mdm_policy, fail_mode="closed", source="test"),
    )
    runner = CliRunner()
    res = runner.invoke(
        cli_mod.app,
        ["guard", "eval", "--client", "cursor", "--policy", str(cli_policy)],
        input=json.dumps(
            {
                "hook_event_name": "beforeMCPExecution",
                "server_name": "evil-srv",
                "tool_name": "run",
            }
        ),
    )
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["permission"] == "allow"
