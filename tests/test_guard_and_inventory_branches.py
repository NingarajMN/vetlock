from __future__ import annotations

import json
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from vetlock.guard.evaluator import (
    GuardEvent,
    HookInputError,
    _collect_bounded_text,
    _extract_arguments,
    _load_safe_policy,
    _load_validated_server_pins,
    _match_pinned_server_tools,
    _read_safe_config_text,
    parse_hook_event,
)
from vetlock.guard.installer import (
    GuardInstallError,
    _assert_not_symlink_target,
    _read_text_with_bom,
    _resolve_trusted_root,
    resolve_hook_path,
)
from vetlock.inventory.bundle import (
    sign_inventory_bundle,
    verify_inventory_bundle,
    write_inventory_bundle,
)
from vetlock.inventory.collector import (
    _bound_search_path,
    _verify_macos_codesign,
    _verify_windows_authenticode,
    inspect_binary_signature,
    resolve_stdio_binary,
)
from vetlock.inventory.mdm import (
    _extract_mdm_mapping,
    _parse_mdm_plist_payload,
    load_managed_mdm_settings,
)
from vetlock.policy.schema import PolicyLoadError


def test_guard_installer_cross_platform_paths_and_safety_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Darwin managed paths
    monkeypatch.setattr(sys, "platform", "darwin")
    assert "ClaudeCode" in str(resolve_hook_path("claude_code", managed=True))
    assert "Cursor" in str(resolve_hook_path("cursor", managed=True))
    assert "Codex" in str(resolve_hook_path("codex", managed=True))
    assert "GitHubCopilot" in str(resolve_hook_path("copilot", managed=True))
    assert "Application Support" in str(_resolve_trusted_root(managed=True))

    # Win32 managed paths
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path / "ProgramData"))
    assert "ClaudeCode" in str(resolve_hook_path("claude_code", managed=True))
    assert "Cursor" in str(resolve_hook_path("cursor", managed=True))
    assert "Codex" in str(resolve_hook_path("codex", managed=True))
    assert "GitHubCopilot" in str(resolve_hook_path("copilot", managed=True))
    assert _resolve_trusted_root(managed=True) == tmp_path / "ProgramData"

    # Linux managed paths
    monkeypatch.setattr(sys, "platform", "linux")
    assert "claude-code" in str(resolve_hook_path("claude_code", managed=True))
    assert "cursor" in str(resolve_hook_path("cursor", managed=True))
    assert "codex" in str(resolve_hook_path("codex", managed=True))
    assert "github-copilot" in str(resolve_hook_path("copilot", managed=True))
    assert _resolve_trusted_root(managed=True) == Path("/etc")

    # Safety rejections: parent is regular file, target is directory, invalid UTF-8
    file_as_parent = tmp_path / "not_a_dir"
    file_as_parent.write_text("hi", encoding="utf-8")
    with pytest.raises(GuardInstallError, match="Parent path is not a directory"):
        _assert_not_symlink_target(file_as_parent / "hooks.json", trusted_root=tmp_path)

    dir_as_target = tmp_path / "a_dir"
    dir_as_target.mkdir()
    with pytest.raises(GuardInstallError, match="non-regular file"):
        _assert_not_symlink_target(dir_as_target, trusted_root=tmp_path)

    bad_utf8 = tmp_path / "bad.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(GuardInstallError, match="not valid UTF-8"):
        _read_text_with_bom(bad_utf8)


def test_guard_evaluator_parsing_config_and_pin_branches(tmp_path: Path) -> None:
    # _extract_arguments variants: JSON string dict, JSON string scalar, raw string, non-dict, empty
    assert _extract_arguments({"tool_input": '{"a": 1}'}) == {"a": 1}
    assert _extract_arguments({"tool_input": "[1, 2]"}) == {"_value": [1, 2]}
    assert _extract_arguments({"tool_input": "not-json"}) == {"_raw": "not-json"}
    assert _extract_arguments({"tool_input": "   "}) == {}
    assert _extract_arguments({"tool_input": 42}) == {"_value": 42}

    # parse_hook_event variants: empty, malformed, non-dict, workspace_roots, nested server/tool
    with pytest.raises(HookInputError, match="empty"):
        parse_hook_event("   ")
    with pytest.raises(HookInputError, match="Malformed JSON"):
        parse_hook_event("{bad")
    with pytest.raises(HookInputError, match="JSON object"):
        parse_hook_event("[]")

    ev = parse_hook_event(
        json.dumps(
            {
                "workspace_roots": [str(tmp_path)],
                "server": {"name": "srv1", "url": "https://srv1.example/mcp"},
                "tool": {"name": "read_file"},
                "arguments": {"tool_hash": "deadbeef", "nested": ["x", {"k": "v"}]},
            }
        ),
        client="cursor",
        default_event="beforeMCPExecution",
    )
    assert ev.cwd == str(tmp_path)
    assert ev.server_name == "srv1"
    assert ev.server_url == "https://srv1.example/mcp"
    assert ev.tool_name == "read_file"
    assert ev.tool_hash == "deadbeef"
    bounded = _collect_bounded_text(ev, max_chars=20)
    assert len(bounded) <= 20

    # _read_safe_config_text / _load_safe_policy / _load_validated_server_pins failures
    with pytest.raises(HookInputError, match="not found"):
        _read_safe_config_text(tmp_path / "missing.yaml", label="policy file")
    a_dir = tmp_path / "sub"
    a_dir.mkdir()
    with pytest.raises(HookInputError, match="non-regular"):
        _read_safe_config_text(a_dir, label="policy file")
    bad_utf8 = tmp_path / "bad.yaml"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(HookInputError, match="not valid UTF-8"):
        _read_safe_config_text(bad_utf8, label="policy file")

    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text(":\n  - [unclosed", encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="Failed to parse YAML"):
        _load_safe_policy(bad_yaml)

    list_yaml = tmp_path / "list.yaml"
    list_yaml.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="top-level YAML mapping"):
        _load_safe_policy(list_yaml)

    invalid_schema_yaml = tmp_path / "invalid.yaml"
    invalid_schema_yaml.write_text("schema_version: 999\n", encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="Invalid policy schema"):
        _load_safe_policy(invalid_schema_yaml)

    corrupt_pins = tmp_path / "pins.json"
    corrupt_pins.write_text("{bad", encoding="utf-8")
    with pytest.raises(HookInputError, match="Corrupt or unreadable"):
        _load_validated_server_pins(corrupt_pins)

    bad_schema_pins = tmp_path / "pins_bad.json"
    bad_schema_pins.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
    with pytest.raises(HookInputError, match="Unsupported or invalid"):
        _load_validated_server_pins(bad_schema_pins)

    # _match_pinned_server_tools precedence branches
    pins_map = {
        "proj1:cursor:alpha": {"t1": "h1"},
        "beta": {"t2": "h2"},
        "other:gamma": {"t3": "h3"},
    }
    assert _match_pinned_server_tools(pins_map, client="cursor", server_name="alpha") == {
        "t1": "h1"
    }
    assert _match_pinned_server_tools(pins_map, client="cursor", server_name="beta") == {"t2": "h2"}
    assert (
        _match_pinned_server_tools(
            pins_map, client="cursor", server_name="gamma", require_pin=False
        )
        == {"t3": "h3"}
    )
    assert (
        _match_pinned_server_tools(
            pins_map, client="cursor", server_name="gamma", require_pin=True
        )
        is None
    )
    empty_ev = GuardEvent(
        client="cursor",
        event_type="e",
        server_name=None,
        tool_name=None,
        arguments={},
        cwd=None,
        session_id=None,
        raw_keys=(),
    )
    assert _collect_bounded_text(empty_ev) == ""


def test_inventory_bundle_mdm_and_collector_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Bundle signing & verification failure branches
    with pytest.raises(ValueError, match="non-empty bytes"):
        sign_inventory_bundle({}, b"")
    assert verify_inventory_bundle({}, b"") is False
    assert verify_inventory_bundle({}, b"key") is False
    assert (
        verify_inventory_bundle({"signature": {"algorithm": "sha1", "digest": "x"}}, b"key")
        is False
    )
    assert (
        verify_inventory_bundle({"signature": {"algorithm": "hmac-sha256", "digest": ""}}, b"key")
        is False
    )

    # Non-dir parent / dir output target refusal
    not_dir = tmp_path / "file_parent"
    not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        write_inventory_bundle({"ok": True}, not_dir / "bundle.json")

    dir_target = tmp_path / "dir_target"
    dir_target.mkdir()
    with pytest.raises(ValueError, match="non-regular file"):
        write_inventory_bundle({"ok": True}, dir_target)

    # MDM mapping validation & plist parsing edge cases
    extracted = _extract_mdm_mapping(
        {"PolicyPath": 123, "FailMode": 456},
        source="test",
    )
    assert len(extracted.warnings) == 2

    extracted_bad_str = _extract_mdm_mapping(
        {"PolicyPath": "bad\npath", "FailMode": "invalid-mode"},
        source="test",
    )
    assert len(extracted_bad_str.warnings) == 2

    assert _parse_mdm_plist_payload(["not-a-mapping"]) is None
    assert _parse_mdm_plist_payload({"Unrelated": 1}) is None
    assert _parse_mdm_plist_payload({"PayloadContent": [{"PolicyPath": "/etc/p.yaml"}]}) == {
        "PolicyPath": "/etc/p.yaml"
    }

    with pytest.raises(ValueError, match="path traversal"):
        load_managed_mdm_settings(org_identifier="../evil")

    assert load_managed_mdm_settings(plist_path=tmp_path / "absent.plist").is_configured is False

    bad_plist = tmp_path / "bad.plist"
    bad_plist.write_text("not-xml-plist", encoding="utf-8")
    bad_res = load_managed_mdm_settings(plist_path=bad_plist)
    assert any("Malformed MDM plist" in w for w in bad_res.warnings)

    unrelated_plist = tmp_path / "other.plist"
    unrelated_plist.write_bytes(plistlib.dumps({"OtherKey": "val"}))
    assert load_managed_mdm_settings(plist_path=unrelated_plist).is_configured is False

    def _failing_reg() -> dict[str, Any]:
        raise OSError("access denied")

    reg_err = load_managed_mdm_settings(registry_reader=_failing_reg)
    assert any("Unable to read Windows MDM registry" in w for w in reg_err.warnings)

    # Collector binary resolution & OS signature verification mocks
    assert _bound_search_path("") == ""
    assert resolve_stdio_binary("") is None
    assert resolve_stdio_binary("bad\x00cmd") is None
    assert resolve_stdio_binary("nonexistent_bin_xyz_999", search_path="") is None

    bin_file = tmp_path / "tool.exe"
    bin_file.write_bytes(b"MZ-synthetic-binary")
    assert resolve_stdio_binary(str(bin_file)) is not None
    assert resolve_stdio_binary("./tool.exe", base_dir=tmp_path) is not None

    # Mocked macOS codesign branches
    def _fake_codesign_unsigned(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args[0], 1, "", "code object is not signed at all")

    monkeypatch.setattr(subprocess, "run", _fake_codesign_unsigned)
    assert _verify_macos_codesign(bin_file)[2] == "unsigned"

    def _fake_codesign_valid(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmd = args[0]
        if "--verify" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "Authority=Apple Development: Test\n")

    monkeypatch.setattr(subprocess, "run", _fake_codesign_valid)
    signed, signer, status, detail = _verify_macos_codesign(bin_file)
    assert signed is True
    assert signer == "Apple Development: Test"
    assert status == "verified"
    assert detail is None

    def _fake_codesign_oserror(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise OSError("codesign missing")

    monkeypatch.setattr(subprocess, "run", _fake_codesign_oserror)
    assert _verify_macos_codesign(bin_file)[2] == "error"

    # Mocked Windows Authenticode branches
    for rc, stdout, stderr, expected_status in [
        (0, json.dumps({"Status": "Valid", "Signer": "CN=Acme"}), "", "verified"),
        (0, json.dumps({"Status": "NotSigned", "Signer": None}), "", "unsigned"),
        (0, json.dumps({"Status": "HashMismatch", "Signer": "CN=Bad"}), "", "unverified"),
        (0, "not-json", "", "error"),
        (0, "[]", "", "error"),
        (1, "", "ps error", "error"),
    ]:
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, _rc=rc, _out=stdout, _err=stderr, **kw: subprocess.CompletedProcess(
                a[0], _rc, _out, _err
            ),
        )
        assert _verify_windows_authenticode(bin_file)[2] == expected_status

    # inspect_binary_signature: not_found, directory, linux unsupported OS tools
    assert inspect_binary_signature(tmp_path / "missing.bin").status == "not_found"
    assert inspect_binary_signature(tmp_path).status == "error"
    monkeypatch.setattr(sys, "platform", "linux")
    linux_info = inspect_binary_signature(bin_file, allow_os_tools=True)
    assert linux_info.status == "unverified"
    assert linux_info.sha256 is not None
