from __future__ import annotations

import json
import os
import stat
import tomllib
from pathlib import Path
from typing import Any

import pytest

from vetlock.guard.installer import (
    SUPPORTED_CLIENTS,
    GuardInstallError,
    _quote_cli_arg_posix,
    _quote_cli_arg_windows,
    _read_text_with_bom,
    build_guard_command,
    compute_tightened_policy_mode,
    guard_status,
    install_client_hooks,
    install_hooks,
    resolve_hook_path,
    tighten_copilot_policy_permissions,
    uninstall_client_hooks,
    uninstall_hooks,
)
from vetlock.guard.toml_editor import (
    GuardTomlError,
    TomlHookEntry,
    inspect_codex_requirements_toml,
    remove_codex_requirements_toml,
    upsert_codex_requirements_toml,
)

_UTF8_BOM = b"\xef\xbb\xbf"


def _can_create_symlink(tmp_path: Path) -> bool:
    probe_target = tmp_path / "_symlink_probe_target"
    probe_link = tmp_path / "_symlink_probe_link"
    probe_target.write_text("ok", encoding="utf-8")
    try:
        os.symlink(probe_target, probe_link)
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        probe_link.unlink(missing_ok=True)
        probe_target.unlink(missing_ok=True)


@pytest.mark.parametrize("managed", [False, True], ids=["user", "managed"])
@pytest.mark.parametrize("client", SUPPORTED_CLIENTS)
def test_round_trip_install_status_uninstall_all_clients(
    tmp_path: Path,
    client: str,
    managed: bool,
) -> None:
    home = tmp_path / "home"
    managed_root = tmp_path / "managed"
    policy_path = tmp_path / "vetlock.yaml"
    pins_path = tmp_path / "pins.json"

    # Initial status: not installed
    before = guard_status(
        [client],
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    assert len(before) == 1
    assert before[0].exists is False
    assert before[0].installed is False
    assert before[0].error is None

    # Install
    installed = install_hooks(
        [client],
        managed=managed,
        home=home,
        managed_root=managed_root,
        policy_path=policy_path,
        pins_path=pins_path,
        fail_mode="closed",
    )
    assert len(installed) == 1
    res = installed[0]
    assert res.action == "installed"
    assert res.changed is True
    assert res.error is None
    assert res.target_path.exists()
    assert res.backup_path is None  # file did not previously exist

    expected_events = (
        ("SessionStart", "beforeMCPExecution")
        if client == "cursor"
        else ("PreToolUse", "SessionStart")
    )

    # Status after install
    mid = guard_status(
        [client],
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    assert len(mid) == 1
    assert mid[0].exists is True
    assert mid[0].installed is True
    assert mid[0].events == expected_events
    assert mid[0].error is None

    # Verify generated command contains offline CLI invocation and flags
    raw_text = res.target_path.read_text(encoding="utf-8")
    assert f"vetlock guard eval --client {client} --fail-mode closed" in raw_text
    assert "--policy" in raw_text
    assert "--pins" in raw_text

    # Uninstall
    uninstalled = uninstall_hooks(
        [client],
        managed=managed,
        home=home,
        managed_root=managed_root,
        create_backup=False,
    )
    assert len(uninstalled) == 1
    assert uninstalled[0].action == "uninstalled"
    assert uninstalled[0].changed is True
    assert uninstalled[0].error is None
    # VetLock-owned empty scaffolding/file removed cleanly
    assert not res.target_path.exists()

    # Status after uninstall
    after = guard_status(
        [client],
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    assert len(after) == 1
    assert after[0].exists is False
    assert after[0].installed is False
    assert after[0].events == ()
    assert after[0].error is None


def test_preserves_unrelated_user_and_admin_hooks_all_clients(tmp_path: Path) -> None:
    home = tmp_path / "home"
    managed_root = tmp_path / "managed"

    # 1. Claude Code (user settings.json)
    claude_path = resolve_hook_path("claude_code", managed=False, home=home)
    claude_path.parent.mkdir(parents=True, exist_ok=True)
    claude_orig: dict[str, Any] = {
        "model": "claude-sonnet-4-5",
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [{"type": "command", "command": "/usr/local/bin/user-audit.sh"}],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "*",
                    "hooks": [{"type": "command", "command": "/usr/local/bin/post-hook.sh"}],
                }
            ],
        },
    }
    claude_path.write_text(json.dumps(claude_orig, indent=2) + "\n", encoding="utf-8")

    # 2. Cursor (user hooks.json)
    cursor_path = resolve_hook_path("cursor", managed=False, home=home)
    cursor_path.parent.mkdir(parents=True, exist_ok=True)
    cursor_orig: dict[str, Any] = {
        "version": 1,
        "hooks": {
            "beforeMCPExecution": [{"command": "/opt/corp/cursor-check.sh"}],
            "afterFileEdit": [{"command": "/opt/corp/format.sh"}],
        },
    }
    cursor_path.write_text(json.dumps(cursor_orig, indent=2) + "\n", encoding="utf-8")

    # 3. Codex (user hooks.json)
    codex_user_path = resolve_hook_path("codex", managed=False, home=home)
    codex_user_path.parent.mkdir(parents=True, exist_ok=True)
    codex_user_orig: dict[str, Any] = {
        "hooks": {
            "PreToolUse": [{"matcher": "Shell", "command": "/opt/corp/codex-user.sh"}],
        }
    }
    codex_user_path.write_text(json.dumps(codex_user_orig, indent=2) + "\n", encoding="utf-8")

    # 4. Codex (managed requirements.toml with comments and admin entries)
    codex_managed_path = resolve_hook_path(
        "codex", managed=True, managed_root=managed_root
    )
    codex_managed_path.parent.mkdir(parents=True, exist_ok=True)
    codex_toml_orig = (
        "# Corporate Codex policy - DO NOT REMOVE\n"
        'approval_policy = "on-request"\n'
        "\n"
        "[sandbox]\n"
        'network = "disabled" # offline-only\n'
        "\n"
        "[[hooks.PreToolUse]]\n"
        'matcher = "Bash"\n'
        'command = "/opt/corp/codex-admin-audit.sh"\n'
    )
    codex_managed_path.write_text(codex_toml_orig, encoding="utf-8")

    # 5. Copilot (user vetlock-guard.json with an extra custom hook)
    copilot_path = resolve_hook_path("copilot", managed=False, home=home)
    copilot_path.parent.mkdir(parents=True, exist_ok=True)
    copilot_orig: dict[str, Any] = {
        "version": 1,
        "custom_note": "keep-me",
        "hooks": {
            "PreToolUse": [{"type": "command", "command": "/opt/corp/copilot-custom.sh"}],
        },
    }
    copilot_path.write_text(json.dumps(copilot_orig, indent=2) + "\n", encoding="utf-8")

    # Install all user clients + managed codex
    user_results = install_hooks(home=home, create_backup=False)
    assert all(r.action == "updated" and r.changed for r in user_results)
    codex_m_res = install_client_hooks(
        "codex", managed=True, managed_root=managed_root, create_backup=False
    )
    assert codex_m_res.action == "updated"

    # Verify managed requirements.toml is valid TOML and preserves comments + admin hook
    installed_toml = codex_managed_path.read_text(encoding="utf-8")
    assert "# Corporate Codex policy - DO NOT REMOVE" in installed_toml
    assert 'network = "disabled" # offline-only' in installed_toml
    parsed_toml = tomllib.loads(installed_toml)
    assert len(parsed_toml["hooks"]["PreToolUse"]) == 2
    assert parsed_toml["hooks"]["PreToolUse"][0]["command"] == "/opt/corp/codex-admin-audit.sh"

    # Uninstall all user clients + managed codex
    user_un = uninstall_hooks(home=home, create_backup=False)
    assert all(r.action == "uninstalled" and r.changed for r in user_un)
    codex_m_un = uninstall_client_hooks(
        "codex", managed=True, managed_root=managed_root, create_backup=False
    )
    assert codex_m_un.action == "uninstalled"

    # Verify all unrelated user/admin hooks and configs are restored intact
    assert json.loads(claude_path.read_text(encoding="utf-8")) == claude_orig
    assert json.loads(cursor_path.read_text(encoding="utf-8")) == cursor_orig
    assert json.loads(codex_user_path.read_text(encoding="utf-8")) == codex_user_orig
    assert json.loads(copilot_path.read_text(encoding="utf-8")) == copilot_orig
    # Byte-for-byte preservation on Codex requirements.toml!
    assert codex_managed_path.read_text(encoding="utf-8") == codex_toml_orig


@pytest.mark.parametrize(
    "bad_toml",
    [
        # Syntax error
        'approval_policy = "on-request\n[broken\n',
        # Inline table for hooks conflicts with [[hooks.PreToolUse]]
        'hooks = { PreToolUse = [{ command = "/opt/admin.sh" }] }\n',
        # Inline array inside [hooks] conflicts with [[hooks.PreToolUse]]
        '[hooks]\nPreToolUse = [{ matcher = "*", command = "/opt/admin.sh" }]\n',
        # Regular table [hooks.PreToolUse] conflicts with [[hooks.PreToolUse]]
        '[hooks.PreToolUse]\ncommand = "/opt/admin.sh"\n',
        # Non-table hooks value
        'hooks = "disabled"\n',
        # Mismatched VetLock markers
        '# vetlock-guard:begin\napproval_policy = "never"\n',
    ],
    ids=[
        "malformed_syntax",
        "inline_table_hooks",
        "inline_array_event",
        "regular_table_event",
        "non_table_hooks",
        "mismatched_markers",
    ],
)
def test_malformed_or_unsupported_requirements_toml_aborts_untouched(
    tmp_path: Path,
    bad_toml: str,
) -> None:
    managed_root = tmp_path / "managed"
    toml_path = resolve_hook_path("codex", managed=True, managed_root=managed_root)
    toml_path.parent.mkdir(parents=True, exist_ok=True)
    orig_bytes = bad_toml.encode("utf-8")
    toml_path.write_bytes(orig_bytes)

    # Direct editor raises GuardTomlError
    with pytest.raises(GuardTomlError):
        upsert_codex_requirements_toml(
            bad_toml,
            (TomlHookEntry(event="PreToolUse", command="vetlock guard eval --client codex"),),
        )

    # install_client_hooks raises GuardTomlError and leaves file byte-for-byte untouched
    with pytest.raises(GuardTomlError):
        install_client_hooks("codex", managed=True, managed_root=managed_root)
    assert toml_path.read_bytes() == orig_bytes

    # install_hooks isolates error and leaves file byte-for-byte untouched
    results = install_hooks(["codex"], managed=True, managed_root=managed_root)
    assert len(results) == 1
    assert results[0].action == "error"
    assert results[0].changed is False
    assert results[0].error is not None
    assert toml_path.read_bytes() == orig_bytes


def test_backup_redacts_secrets_and_enforces_owner_only_permissions(tmp_path: Path) -> None:
    home = tmp_path / "home"
    managed_root = tmp_path / "managed"

    gh_secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    openai_secret = "sk-" + "ProjTestSecretKey1234567890abcdef"
    bearer_secret = "Bearer " + "eyJhbGciOiJIUzI1NiJ9SuperSecretTokenValue"

    # JSON target (Claude Code) with embedded secrets
    claude_path = resolve_hook_path("claude_code", managed=False, home=home)
    claude_path.parent.mkdir(parents=True, exist_ok=True)
    claude_path.write_text(
        json.dumps(
            {
                "env": {
                    "GITHUB_TOKEN": gh_secret,
                    "OPENAI_API_KEY": openai_secret,
                    "AUTH_HEADER": bearer_secret,
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    res_json = install_client_hooks("claude_code", managed=False, home=home, create_backup=True)
    assert res_json.backup_path is not None
    assert res_json.backup_path.exists()
    backup_json_text = res_json.backup_path.read_text(encoding="utf-8")
    assert gh_secret not in backup_json_text
    assert openai_secret not in backup_json_text
    assert "eyJhbGciOiJIUzI1NiJ9SuperSecretTokenValue" not in backup_json_text
    # Ensure backup is still valid JSON
    parsed_backup = json.loads(backup_json_text)
    assert "env" in parsed_backup

    # TOML target (Codex managed) with embedded secrets
    codex_path = resolve_hook_path("codex", managed=True, managed_root=managed_root)
    codex_path.parent.mkdir(parents=True, exist_ok=True)
    codex_path.write_text(
        f'# token = "{gh_secret}"\n'
        f'api_key = "{openai_secret}"\n'
        f'auth = "{bearer_secret}"\n',
        encoding="utf-8",
    )

    res_toml = install_client_hooks(
        "codex", managed=True, managed_root=managed_root, create_backup=True
    )
    assert res_toml.backup_path is not None
    assert res_toml.backup_path.exists()
    backup_toml_text = res_toml.backup_path.read_text(encoding="utf-8")
    assert gh_secret not in backup_toml_text
    assert openai_secret not in backup_toml_text
    assert "eyJhbGciOiJIUzI1NiJ9SuperSecretTokenValue" not in backup_toml_text

    if os.name != "nt":
        for backup in (res_json.backup_path, res_toml.backup_path):
            mode = stat.S_IMODE(backup.lstat().st_mode)
            assert mode == 0o600


def test_copilot_policy_permissions_tightening_cross_platform(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Pure bit-mask logic works on all platforms including Windows
    assert compute_tightened_policy_mode(0o666) == 0o644
    assert compute_tightened_policy_mode(0o664) == 0o644
    assert compute_tightened_policy_mode(0o660) == 0o640
    assert compute_tightened_policy_mode(0o644) == 0o644
    assert compute_tightened_policy_mode(0o600) == 0o600
    assert (compute_tightened_policy_mode(0o777) & 0o022) == 0

    home = tmp_path / "home"
    res = install_client_hooks("copilot", managed=False, home=home)
    assert res.action == "installed"
    assert res.target_path.exists()

    if os.name != "nt":
        # Fresh file has no group/other write bits
        mode = stat.S_IMODE(res.target_path.lstat().st_mode)
        assert (mode & 0o022) == 0

        # Loosen permissions to 0o666 and verify re-install tightens them back
        os.chmod(res.target_path, 0o666)
        assert (stat.S_IMODE(res.target_path.lstat().st_mode) & 0o022) != 0
        install_client_hooks("copilot", managed=False, home=home)
        tightened = stat.S_IMODE(res.target_path.lstat().st_mode)
        assert (tightened & 0o022) == 0
    else:
        # Simulate POSIX tightening path on Windows via monkeypatch
        chmod_calls: list[tuple[str, int]] = []

        class _FakeStat:
            st_mode = stat.S_IFREG | 0o666

        monkeypatch.setattr(os, "name", "posix")
        monkeypatch.setattr(Path, "lstat", lambda self: _FakeStat())
        monkeypatch.setattr(os, "chmod", lambda p, m: chmod_calls.append((str(p), m)))

        new_mode = tighten_copilot_policy_permissions(res.target_path)
        assert new_mode == 0o644
        assert chmod_calls == [(str(res.target_path), 0o644)]


def test_utf8_bom_preservation_json_and_toml(tmp_path: Path) -> None:
    home = tmp_path / "home"
    managed_root = tmp_path / "managed"

    # JSON with UTF-8 BOM
    claude_path = resolve_hook_path("claude_code", managed=False, home=home)
    claude_path.parent.mkdir(parents=True, exist_ok=True)
    claude_path.write_bytes(_UTF8_BOM + b'{"theme": "dark"}\n')

    install_client_hooks("claude_code", managed=False, home=home, create_backup=True)
    assert claude_path.read_bytes().startswith(_UTF8_BOM)
    parsed_json = json.loads(claude_path.read_bytes().decode("utf-8-sig"))
    assert parsed_json["theme"] == "dark"
    assert "PreToolUse" in parsed_json["hooks"]

    uninstall_client_hooks("claude_code", managed=False, home=home, create_backup=False)
    assert claude_path.read_bytes().startswith(_UTF8_BOM)
    assert json.loads(claude_path.read_bytes().decode("utf-8-sig")) == {"theme": "dark"}

    # TOML with UTF-8 BOM
    codex_path = resolve_hook_path("codex", managed=True, managed_root=managed_root)
    codex_path.parent.mkdir(parents=True, exist_ok=True)
    orig_toml = _UTF8_BOM + b'approval_policy = "on-request"\n'
    codex_path.write_bytes(orig_toml)

    install_client_hooks("codex", managed=True, managed_root=managed_root, create_backup=False)
    assert codex_path.read_bytes().startswith(_UTF8_BOM)

    uninstall_client_hooks("codex", managed=True, managed_root=managed_root, create_backup=False)
    assert codex_path.read_bytes() == orig_toml


def test_refuses_symlink_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    claude_path = resolve_hook_path("claude_code", managed=False, home=home)
    claude_path.parent.mkdir(parents=True, exist_ok=True)
    decoy = tmp_path / "decoy.json"
    decoy.write_text('{"decoy": true}\n', encoding="utf-8")

    if _can_create_symlink(tmp_path):
        os.symlink(decoy, claude_path)
    else:
        # Windows without symlink privileges: simulate symlink via Path.is_symlink
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self == claude_path:
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

    with pytest.raises(GuardInstallError, match="symlink"):
        install_client_hooks("claude_code", managed=False, home=home)

    with pytest.raises(GuardInstallError, match="symlink"):
        uninstall_client_hooks("claude_code", managed=False, home=home)

    results = install_hooks(["claude_code"], managed=False, home=home)
    assert results[0].action == "error"
    assert results[0].error is not None
    assert "symlink" in results[0].error.lower()

    statuses = guard_status(["claude_code"], managed=False, home=home)
    assert statuses[0].installed is False
    assert statuses[0].error is not None
    assert "symlink" in statuses[0].error.lower()

    # Decoy target was never modified
    assert decoy.read_text(encoding="utf-8") == '{"decoy": true}\n'


@pytest.mark.parametrize("managed", [False, True], ids=["user", "managed"])
@pytest.mark.parametrize("client", SUPPORTED_CLIENTS)
def test_idempotent_reinstall_and_in_place_update(
    tmp_path: Path,
    client: str,
    managed: bool,
) -> None:
    home = tmp_path / "home"
    managed_root = tmp_path / "managed"

    first = install_client_hooks(
        client,
        managed=managed,
        home=home,
        managed_root=managed_root,
        fail_mode="closed",
        create_backup=True,
    )
    assert first.action == "installed"
    assert first.changed is True
    first_bytes = first.target_path.read_bytes()

    # Second identical install is a no-op with no duplicates and no backup
    second = install_client_hooks(
        client,
        managed=managed,
        home=home,
        managed_root=managed_root,
        fail_mode="closed",
        create_backup=True,
    )
    assert second.action == "unchanged"
    assert second.changed is False
    assert second.backup_path is None
    assert second.target_path.read_bytes() == first_bytes

    # Changing fail_mode updates in place without duplicating entries
    third = install_client_hooks(
        client,
        managed=managed,
        home=home,
        managed_root=managed_root,
        fail_mode="open",
        create_backup=True,
    )
    assert third.action == "updated"
    assert third.changed is True
    assert third.backup_path is not None

    content = third.target_path.read_text(encoding="utf-8")
    assert "--fail-mode open" in content
    assert "--fail-mode closed" not in content

    if client == "codex" and managed:
        parsed = tomllib.loads(content)
        assert len(parsed["hooks"]["PreToolUse"]) == 1
        assert len(parsed["hooks"]["SessionStart"]) == 1
    else:
        parsed_json = json.loads(content)
        for event_entries in parsed_json["hooks"].values():
            assert len(event_entries) == 1


def test_toml_editor_crlf_and_direct_helpers() -> None:
    orig = "# header\r\napproval_policy = \"on-request\"\r\n"
    entries = (
        TomlHookEntry(event="PreToolUse", command="vetlock guard eval --client codex"),
        TomlHookEntry(event="SessionStart", command="vetlock guard eval --client codex"),
    )
    upserted = upsert_codex_requirements_toml(orig, entries)
    assert upserted.changed is True
    assert upserted.has_vetlock_hooks is True
    assert "\r\n" in upserted.content

    installed, events = inspect_codex_requirements_toml(upserted.content)
    assert installed is True
    assert events == ("PreToolUse", "SessionStart")

    removed = remove_codex_requirements_toml(upserted.content)
    assert removed.changed is True
    assert removed.has_vetlock_hooks is False
    assert removed.content == orig


def test_build_guard_command_quotes_paths_with_spaces() -> None:
    cmd = build_guard_command(
        "claude_code",
        event="PreToolUse",
        policy_path=Path("/tmp/my policy/vetlock.yaml"),
        pins_path=Path("/tmp/my pins/pins.json"),
        fail_mode="open",
    )
    assert "--client claude_code" in cmd
    assert "--fail-mode open" in cmd
    assert "--event PreToolUse" in cmd
    if os.name == "nt":
        assert '"\\tmp\\my policy\\vetlock.yaml"' in cmd
        assert '"\\tmp\\my pins\\pins.json"' in cmd
    else:
        assert "'/tmp/my policy/vetlock.yaml'" in cmd
        assert "'/tmp/my pins/pins.json'" in cmd


@pytest.mark.parametrize(
    "payload",
    [
        "$(id)",
        "`id`",
        "$HOME/vetlock.yaml",
        "path\\trailing\\",
        'has"double"quotes',
        "has'single'quotes",
        "a&b",
        "%USERPROFILE%\\vetlock.yaml",
    ],
)
def test_quote_cli_arg_posix_neutralizes_shell_metacharacters(payload: str) -> None:
    quoted = _quote_cli_arg_posix(payload)
    # shlex.quote wraps payloads with metacharacters in single quotes (escaping embedded ')
    assert quoted.startswith("'")
    assert quoted.endswith("'")


@pytest.mark.parametrize("bad_ctrl", ["foo\nbar", "foo\rbar", "foo\x00bar"])
def test_quote_cli_arg_rejects_control_characters_both_platforms(bad_ctrl: str) -> None:
    with pytest.raises(GuardInstallError, match="control characters"):
        _quote_cli_arg_posix(bad_ctrl)
    with pytest.raises(GuardInstallError, match="control characters"):
        _quote_cli_arg_windows(bad_ctrl)


@pytest.mark.parametrize(
    "bad_win",
    [
        "foo&calc",
        "foo|whoami",
        "foo<in",
        "foo>out",
        "%COMSPEC%",
        "foo^bar",
        "!SECRET!",
        'foo"bar',
        "`id`",
    ],
)
def test_quote_cli_arg_windows_rejects_cmd_metacharacters(bad_win: str) -> None:
    with pytest.raises(GuardInstallError, match="Windows shell metacharacters"):
        _quote_cli_arg_windows(bad_win)


def test_quote_cli_arg_windows_safely_quotes_spaces_and_trailing_backslash() -> None:
    assert _quote_cli_arg_windows("C:\\Program Files\\vetlock.exe") == (
        '"C:\\Program Files\\vetlock.exe"'
    )
    assert _quote_cli_arg_windows("C:\\my dir\\") == '"C:\\my dir\\\\"'


def test_build_guard_command_rejects_control_chars_in_all_args() -> None:
    with pytest.raises(GuardInstallError):
        build_guard_command("claude_code", vetlock_command="vetlock\necho pwned")
    with pytest.raises(GuardInstallError):
        build_guard_command("claude_code", event="PreToolUse\r\nid")
    with pytest.raises(GuardInstallError):
        build_guard_command("claude_code", policy_path=Path("vetlock\n.yaml"))
    with pytest.raises(GuardInstallError):
        build_guard_command("claude_code", pins_path=Path("pins\x00.json"))


def test_refuses_symlink_ancestor_directory_for_multilevel_copilot_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    decoy_dir = tmp_path / "decoy_copilot"
    decoy_dir.mkdir()
    copilot_root = home / ".copilot"

    if _can_create_symlink(tmp_path):
        os.symlink(decoy_dir, copilot_root, target_is_directory=True)
    else:
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self == copilot_root:
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

    with pytest.raises(GuardInstallError, match="symlink directory"):
        install_client_hooks("copilot", managed=False, home=home)

    with pytest.raises(GuardInstallError, match="symlink directory"):
        uninstall_client_hooks("copilot", managed=False, home=home)

    statuses = guard_status(["copilot"], managed=False, home=home)
    assert statuses[0].installed is False
    assert statuses[0].error is not None
    assert "symlink" in statuses[0].error.lower()
    assert not (decoy_dir / "hooks").exists()


def test_read_text_with_bom_enforces_fstat_regular_and_size_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = tmp_path / "settings.json"
    sample.write_text('{"ok": true}\n', encoding="utf-8")

    # Non-regular file detected via os.fstat
    class _FifoStat:
        st_mode = stat.S_IFIFO | 0o600
        st_size = 12

    monkeypatch.setattr(os, "fstat", lambda _fd: _FifoStat())
    with pytest.raises(GuardInstallError, match="non-regular"):
        _read_text_with_bom(sample)

    # Oversized file detected via os.fstat
    class _HugeStat:
        st_mode = stat.S_IFREG | 0o600
        st_size = 100 * 1024 * 1024

    monkeypatch.setattr(os, "fstat", lambda _fd: _HugeStat())
    with pytest.raises(GuardInstallError, match="maximum supported size"):
        _read_text_with_bom(sample)


def test_unknown_client_raises_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unsupported guard client"):
        install_hooks(["unknown_ide"], home=tmp_path)
    with pytest.raises(ValueError, match="Unsupported guard client"):
        uninstall_hooks(["unknown_ide"], home=tmp_path)
    with pytest.raises(ValueError, match="Unsupported guard client"):
        guard_status(["unknown_ide"], home=tmp_path)
