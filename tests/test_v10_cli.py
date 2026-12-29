from __future__ import annotations

import json
import os
import plistlib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vetlock import __version__
from vetlock.cli import app
from vetlock.inventory import (
    INVENTORY_SCHEMA_URL,
    INVENTORY_SCHEMA_VERSION,
    FleetInventoryReport,
    InventoryServerEntry,
    UserInventoryReport,
    verify_inventory_bundle,
)
from vetlock.sandbox.gvisor_exec import RuntimeAvailability


def _make_fake_fleet_report() -> FleetInventoryReport:
    return FleetInventoryReport(
        generated_at="2026-12-29T00:00:00+00:00",
        hostname="workstation-01",
        platform="linux",
        all_users=False,
        verify_signatures=False,
        users=(
            UserInventoryReport(
                username="alice",
                home_dir="/home/alice",
                is_current_user=True,
                servers=(
                    InventoryServerEntry(
                        client="cursor",
                        name="demo-server",
                        transport="stdio",
                        source_path="/home/alice/.cursor/mcp.json",
                        command="python",
                        args=("server.py",),
                        env_keys=("API_TOKEN",),
                    ),
                ),
                skills=(),
                errors=(),
            ),
        ),
        errors=(),
    )


def _write_minimal_policy(path: Path) -> Path:
    path.write_text("version: 1\n", encoding="utf-8")
    return path


def test_inventory_collect_unsigned_signed_and_missing_sign_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "vetlock.cli.collect_fleet_inventory",
        lambda **_kwargs: _make_fake_fleet_report(),
    )
    runner = CliRunner()

    # 1. Unsigned JSON bundle written to --out.
    unsigned_out = tmp_path / "bundle-unsigned.json"
    res_unsigned = runner.invoke(
        app,
        ["inventory", "collect", "--out", str(unsigned_out), "--json"],
    )
    assert res_unsigned.exit_code == 0, res_unsigned.stderr
    payload = json.loads(res_unsigned.stdout)
    assert payload["$schema"] == INVENTORY_SCHEMA_URL
    assert payload["schema_version"] == INVENTORY_SCHEMA_VERSION
    assert payload["vetlock_version"] == __version__
    assert payload["summary"]["servers"] == 1
    assert "signature" not in payload
    assert unsigned_out.exists()
    assert json.loads(unsigned_out.read_text(encoding="utf-8")) == payload

    # 2. Signed JSON bundle via --sign-env + --key-id, verified with verify_inventory_bundle.
    signing_secret = "super-secret-fleet-hmac-key-v1"
    monkeypatch.setenv("VETLOCK_TEST_HMAC_KEY", signing_secret)
    signed_out = tmp_path / "bundle-signed.json"
    res_signed = runner.invoke(
        app,
        [
            "inventory",
            "collect",
            "--out",
            str(signed_out),
            "--sign-env",
            "VETLOCK_TEST_HMAC_KEY",
            "--key-id",
            "fleet-k1",
            "--json",
        ],
    )
    assert res_signed.exit_code == 0, res_signed.stderr
    signed_payload = json.loads(res_signed.stdout)
    assert signed_payload["signature"]["algorithm"] == "hmac-sha256"
    assert signed_payload["signature"]["key_id"] == "fleet-k1"
    assert verify_inventory_bundle(signed_payload, signing_secret.encode("utf-8")) is True
    assert verify_inventory_bundle(signed_payload, b"wrong-key") is False
    assert signing_secret not in res_signed.stdout
    assert signing_secret not in res_signed.stderr
    disk_bundle = json.loads(signed_out.read_text(encoding="utf-8"))
    assert verify_inventory_bundle(disk_bundle, signing_secret.encode("utf-8")) is True

    # 3. Rich summary text output succeeds and escapes markup cleanly.
    res_text = runner.invoke(
        app,
        ["inventory", "collect", "--sign-env", "VETLOCK_TEST_HMAC_KEY"],
        env={"COLUMNS": "120"},
    )
    assert res_text.exit_code == 0, res_text.stderr
    assert "workstation-01" in res_text.stdout
    assert "Signed: yes" in res_text.stdout
    assert "demo-server" in res_text.stdout

    # 4. Unset --sign-env fails with exit 2 and empty stdout.
    monkeypatch.delenv("VETLOCK_UNSET_KEY", raising=False)
    res_unset = runner.invoke(
        app,
        ["inventory", "collect", "--sign-env", "VETLOCK_UNSET_KEY", "--json"],
    )
    assert res_unset.exit_code == 2
    assert res_unset.stdout == ""
    assert "unset or empty" in res_unset.stderr

    # 5. Empty --sign-env value fails with exit 2 and empty stdout.
    monkeypatch.setenv("VETLOCK_EMPTY_KEY", "")
    res_empty = runner.invoke(
        app,
        ["inventory", "collect", "--sign-env", "VETLOCK_EMPTY_KEY", "--json"],
    )
    assert res_empty.exit_code == 2
    assert res_empty.stdout == ""
    assert "unset or empty" in res_empty.stderr


def test_inventory_mdm_template_formats_stdout_and_out(tmp_path: Path) -> None:
    runner = CliRunner()

    # 1. macOS .mobileconfig to stdout and --out.
    res_macos = runner.invoke(
        app,
        [
            "inventory",
            "mdm-template",
            "--format",
            "macos",
            "--policy-path",
            "/Library/Application Support/VetLock/vetlock.yaml",
            "--fail-mode",
            "closed",
            "--org-id",
            "com.acme.vetlock",
        ],
    )
    assert res_macos.exit_code == 0, res_macos.stderr
    plist_obj = plistlib.loads(res_macos.stdout.encode("utf-8"))
    assert plist_obj["PayloadIdentifier"] == "com.acme.vetlock"
    assert plist_obj["PayloadContent"][0]["PolicyPath"] == (
        "/Library/Application Support/VetLock/vetlock.yaml"
    )

    macos_out = tmp_path / "vetlock.mobileconfig"
    res_macos_file = runner.invoke(
        app,
        [
            "inventory",
            "mdm-template",
            "--format",
            "macos",
            "--org-id",
            "com.acme.vetlock",
            "--out",
            str(macos_out),
        ],
    )
    assert res_macos_file.exit_code == 0, res_macos_file.stderr
    assert macos_out.exists()
    assert plistlib.loads(macos_out.read_bytes())["PayloadIdentifier"] == "com.acme.vetlock"

    # 2. Intune OMA-URI JSON to stdout and --out.
    res_intune = runner.invoke(
        app,
        [
            "inventory",
            "mdm-template",
            "--format",
            "intune",
            "--policy-path",
            "C:\\ProgramData\\VetLock\\vetlock.yaml",
            "--fail-mode",
            "open",
        ],
    )
    assert res_intune.exit_code == 0, res_intune.stderr
    intune_payload = json.loads(res_intune.stdout)
    assert intune_payload["platform"] == "windows10AndLater"
    values = {item["displayName"]: item["value"] for item in intune_payload["oma_settings"]}
    assert values["VetLock Policy Path"] == "C:\\ProgramData\\VetLock\\vetlock.yaml"
    assert values["VetLock Fail Mode"] == "open"

    intune_out = tmp_path / "intune.json"
    res_intune_file = runner.invoke(
        app,
        ["inventory", "mdm-template", "--format", "intune", "--out", str(intune_out)],
    )
    assert res_intune_file.exit_code == 0, res_intune_file.stderr
    assert json.loads(intune_out.read_text(encoding="utf-8"))["schema_version"] == 1

    # 3. Windows GPO .reg to stdout and --out.
    res_gpo = runner.invoke(
        app,
        [
            "inventory",
            "mdm-template",
            "--format",
            "gpo",
            "--policy-path",
            "C:\\ProgramData\\VetLock\\vetlock.yaml",
        ],
    )
    assert res_gpo.exit_code == 0, res_gpo.stderr
    assert "Windows Registry Editor Version 5.00" in res_gpo.stdout
    assert "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\VetLock" in res_gpo.stdout

    gpo_out = tmp_path / "vetlock.reg"
    res_gpo_file = runner.invoke(
        app,
        ["inventory", "mdm-template", "--format", "gpo", "--out", str(gpo_out)],
    )
    assert res_gpo_file.exit_code == 0, res_gpo_file.stderr
    assert "Windows Registry Editor Version 5.00" in gpo_out.read_text(encoding="utf-8")

    # 4. Invalid --format exits 2.
    res_bad_fmt = runner.invoke(
        app,
        ["inventory", "mdm-template", "--format", "jamf"],
    )
    assert res_bad_fmt.exit_code == 2
    assert res_bad_fmt.stdout == ""
    assert "--format" in res_bad_fmt.stderr


def test_policy_check_verify_mdm_perms_clean_and_unsafe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vetlock.inventory import verify_mdm_permissions as real_verify_mdm_permissions

    # Scope ancestor walk to tmp_path so Linux /tmp (0o1777) does not fail the clean-file case.
    monkeypatch.setattr(
        "vetlock.cli.verify_mdm_permissions",
        lambda paths: real_verify_mdm_permissions(paths, trusted_root=tmp_path),
    )

    policy_path = _write_minimal_policy(tmp_path / "vetlock.yaml")
    managed_dir = tmp_path / "managed"
    managed_dir.mkdir(mode=0o755)
    if os.name != "nt":
        os.chmod(managed_dir, 0o755)

    clean_file = managed_dir / "managed-settings.json"
    clean_file.write_text("{}", encoding="utf-8")
    if os.name != "nt":
        os.chmod(clean_file, 0o644)

    runner = CliRunner()

    # 1. Clean managed file passes (JSON + Rich text).
    res_clean_json = runner.invoke(
        app,
        [
            "policy",
            "check",
            str(policy_path),
            "--no-configs",
            "--no-skills",
            "--verify-mdm-perms",
            "--mdm-path",
            str(clean_file),
            "--json",
        ],
    )
    assert res_clean_json.exit_code == 0, res_clean_json.stderr
    clean_payload = json.loads(res_clean_json.stdout)
    assert clean_payload["mdm_permissions"]["findings"] == []

    res_clean_text = runner.invoke(
        app,
        [
            "policy",
            "check",
            str(policy_path),
            "--no-configs",
            "--no-skills",
            "--verify-mdm-perms",
            "--mdm-path",
            str(clean_file),
        ],
    )
    assert res_clean_text.exit_code == 0, res_clean_text.stderr
    assert "MDM permission check passed" in res_clean_text.stdout

    # 2. Missing managed file fails non-zero with finding.
    missing_file = managed_dir / "missing.json"
    res_missing = runner.invoke(
        app,
        [
            "policy",
            "check",
            str(policy_path),
            "--no-configs",
            "--no-skills",
            "--verify-mdm-perms",
            "--mdm-path",
            str(missing_file),
            "--json",
        ],
    )
    assert res_missing.exit_code == 1
    missing_payload = json.loads(res_missing.stdout)
    assert any(f["code"] == "missing" for f in missing_payload["mdm_permissions"]["findings"])

    # 3. Symlinked (or non-regular directory) managed target fails non-zero.
    unsafe_target = managed_dir / "symlink-or-dir"
    created_symlink = False
    try:
        unsafe_target.symlink_to(clean_file)
        created_symlink = True
    except OSError:
        unsafe_target.mkdir()

    res_unsafe = runner.invoke(
        app,
        [
            "policy",
            "check",
            str(policy_path),
            "--no-configs",
            "--no-skills",
            "--verify-mdm-perms",
            "--mdm-path",
            str(unsafe_target),
            "--json",
        ],
    )
    assert res_unsafe.exit_code == 1
    unsafe_payload = json.loads(res_unsafe.stdout)
    expected_code = "symlink" if created_symlink else "non_regular_file"
    assert any(
        f["code"] == expected_code for f in unsafe_payload["mdm_permissions"]["findings"]
    )

    res_unsafe_text = runner.invoke(
        app,
        [
            "policy",
            "check",
            str(policy_path),
            "--no-configs",
            "--no-skills",
            "--verify-mdm-perms",
            "--mdm-path",
            str(unsafe_target),
        ],
        env={"COLUMNS": "140"},
    )
    assert res_unsafe_text.exit_code == 1
    assert expected_code in res_unsafe_text.stdout


def test_sandbox_run_gvisor_runtime_unavailable_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "vetlock.sandbox.gvisor_exec.check_gvisor_runtime",
        lambda **_kwargs: RuntimeAvailability(
            docker_available=True,
            runsc_available=False,
            docker_path="/usr/bin/docker",
            reason="gVisor runtime 'runsc' is not registered with the Docker daemon",
        ),
    )

    runner = CliRunner()

    # JSON output: verdict=="error", never "clean", non-zero exit code.
    res_json = runner.invoke(
        app,
        [
            "sandbox",
            "run",
            "--cmd",
            "python",
            "--arg",
            "server.py",
            "--runtime",
            "gvisor",
            "--gvisor-image",
            "python:3.12-slim",
            "--json",
        ],
    )
    assert res_json.exit_code == 2
    payload = json.loads(res_json.stdout)
    assert payload["runtime"] == "gvisor"
    assert payload["verdict"] == "error"
    assert payload["verdict"] != "clean"
    assert payload["isolation_level"] == "gvisor_container"
    assert "runtime_unavailable" in (payload["error"] or "")

    # Rich text output: explicit error displayed and non-zero exit code.
    res_text = runner.invoke(
        app,
        [
            "sandbox",
            "run",
            "--cmd",
            "python",
            "--arg",
            "server.py",
            "--runtime",
            "gvisor",
            "--gvisor-image",
            "python:3.12-slim",
        ],
        env={"COLUMNS": "140"},
    )
    assert res_text.exit_code == 2
    assert "Verdict: ERROR" in res_text.stdout
    assert "runtime_unavailable" in res_text.stdout
