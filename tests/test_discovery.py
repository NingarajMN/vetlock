from __future__ import annotations

import json
from pathlib import Path

import pytest

from vetlock.discovery import (
    discover_mcp_configs,
    discover_schema_paths,
    load_config_file,
    load_schema_file,
    parse_jsonc,
)


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_discovers_all_six_clients(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    appdata = tmp_path / "appdata"

    _write_json(
        appdata / "Claude" / "claude_desktop_config.json",
        {
            "mcpServers": {
                "fs-win": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                    "env": {"MODE": "ro"},
                }
            }
        },
    )
    _write_json(
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        {"mcpServers": {"fs-mac": {"command": "node", "args": ["mac.js"]}}},
    )
    _write_json(
        home / ".config" / "Claude" / "claude_desktop_config.json",
        {"mcpServers": {"fs-linux": {"command": "node", "args": ["linux.js"]}}},
    )
    _write_json(
        home / ".claude.json",
        {
            "mcpServers": {
                "cc-top": {"command": "uvx", "args": ["mcp-server-git"]},
            },
            "projects": {
                "/work/repo-a": {
                    "allowedTools": ["Read"],
                    "mcpServers": {
                        "cc-proj": {
                            "url": "https://proj.example.com/mcp",
                            "headers": {"X-Test": "1"},
                        }
                    },
                },
                "/work/repo-b": {"allowedTools": []},
            },
        },
    )
    _write_json(
        cwd / ".mcp.json",
        {"mcpServers": {"cc-cwd": {"command": "python", "args": ["-m", "srv"]}}},
    )
    _write_json(
        home / ".cursor" / "mcp.json",
        {"mcpServers": {"cur-home": {"command": "npx", "args": ["cur"]}}},
    )
    _write_json(
        cwd / ".cursor" / "mcp.json",
        {"mcpServers": {"cur-cwd": {"command": "npx", "args": ["cur-cwd"]}}},
    )
    _write_json(
        home / ".codeium" / "windsurf" / "mcp_config.json",
        {"mcpServers": {"ws-home": {"command": "npx", "args": ["ws"]}}},
    )
    _write_json(
        home / ".gemini" / "settings.json",
        {"theme": "dark", "mcpServers": {"gem-home": {"command": "npx", "args": ["gem"]}}},
    )
    _write_json(
        cwd / ".gemini" / "settings.json",
        {"mcpServers": {"gem-cwd": {"command": "npx", "args": ["gem-cwd"]}}},
    )
    _write_json(
        cwd / ".vscode" / "mcp.json",
        {"servers": {"vsc-cwd": {"command": "node", "args": ["server.js"]}}},
    )

    configs, errors = discover_mcp_configs(home=home, cwd=cwd, appdata=appdata)

    assert errors == []
    assert {c.client for c in configs} == {
        "claude-desktop",
        "claude-code",
        "cursor",
        "windsurf",
        "gemini-cli",
        "vscode",
    }

    by_key = {c.key: c for c in configs}
    assert set(by_key) == {
        "claude-desktop:fs-win",
        "claude-desktop:fs-mac",
        "claude-desktop:fs-linux",
        "claude-code:cc-top",
        "claude-code:cc-proj",
        "claude-code:cc-cwd",
        "cursor:cur-home",
        "cursor:cur-cwd",
        "windsurf:ws-home",
        "gemini-cli:gem-home",
        "gemini-cli:gem-cwd",
        "vscode:vsc-cwd",
    }

    fs_win = by_key["claude-desktop:fs-win"]
    assert fs_win.transport == "stdio"
    assert isinstance(fs_win.args, tuple)
    assert fs_win.args == ("-y", "@modelcontextprotocol/server-filesystem", "/tmp")
    assert fs_win.env == {"MODE": "ro"}

    cc_proj = by_key["claude-code:cc-proj"]
    assert cc_proj.transport == "http"
    assert cc_proj.url == "https://proj.example.com/mcp"
    assert cc_proj.headers == {"X-Test": "1"}


def test_http_url_variants(tmp_path: Path) -> None:
    cfg_path = tmp_path / "mcp.json"
    _write_json(
        cfg_path,
        {
            "mcpServers": {
                "a": {"url": "https://a.example.com/mcp"},
                "b": {"serverUrl": "https://b.example.com/sse"},
                "c": {"httpUrl": "https://c.example.com/http"},
            }
        },
    )

    configs = load_config_file(cfg_path, client="cursor")

    assert len(configs) == 3
    assert all(cfg.transport == "http" for cfg in configs)
    assert {cfg.name: cfg.url for cfg in configs} == {
        "a": "https://a.example.com/mcp",
        "b": "https://b.example.com/sse",
        "c": "https://c.example.com/http",
    }


def test_jsonc_comments_urls_and_trailing_commas(tmp_path: Path) -> None:
    raw = """{
  // Line comment with fake /* block */
  "servers": {
    "remote": {
      "url": "https://example.com/mcp", // preserve // inside URL
      "headers": {
        "X-Note": "escaped quote \\" // still a string /* not comment */",
        "X-Path": "C:\\\\tools\\\\",
      }, /* block comment
            spanning lines */
    },
  },
  "inputs": [
    "one", // trailing comment before closing bracket
    /* another comment */
  ],
}
"""
    parsed = parse_jsonc(raw)
    assert parsed["servers"]["remote"]["url"] == "https://example.com/mcp"
    assert parsed["servers"]["remote"]["headers"]["X-Note"] == (
        'escaped quote " // still a string /* not comment */'
    )
    assert parsed["servers"]["remote"]["headers"]["X-Path"] == "C:\\tools\\"
    assert parsed["inputs"] == ["one"]

    vscode_path = tmp_path / ".vscode" / "mcp.json"
    vscode_path.parent.mkdir(parents=True)
    vscode_path.write_text(raw, encoding="utf-8")

    configs, errors = discover_mcp_configs(home=tmp_path / "home", cwd=tmp_path)
    assert errors == []
    assert len(configs) == 1
    assert configs[0].client == "vscode"
    assert configs[0].transport == "http"
    assert configs[0].url == "https://example.com/mcp"


def test_parse_jsonc_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        parse_jsonc('{"a": 1 /* unterminated')
    with pytest.raises(ValueError):
        parse_jsonc("[1, , ]")
    with pytest.raises(ValueError):
        parse_jsonc("[,]")
    with pytest.raises(ValueError):
        parse_jsonc("{,}")


def test_malformed_config_records_target_error_and_continues(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    raw_token = "ghp_" + "aB3dE6gH9jK1mN4pQ7sT0vW3yZ6cF9iL2oP5"

    bad_cursor = cwd / ".cursor" / "mcp.json"
    bad_cursor.parent.mkdir(parents=True)
    bad_cursor.write_text(
        f'{{"mcpServers": {{"github": {{"env": {{"GITHUB_TOKEN": "{raw_token}"}}',
        encoding="utf-8",
    )
    _write_json(
        cwd / ".gemini" / "settings.json",
        {"mcpServers": {"valid": {"command": "npx", "args": ["ok"]}}},
    )

    configs, errors = discover_mcp_configs(home=home, cwd=cwd)

    assert len(configs) == 1
    assert configs[0].key == "gemini-cli:valid"
    assert len(errors) == 1
    assert errors[0].target_kind == "config"
    assert errors[0].path == bad_cursor
    assert raw_token not in errors[0].message


def test_malformed_entry_redacts_token_in_error_message(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    raw_token = "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gF9eD8c"

    _write_json(
        cwd / ".cursor" / "mcp.json",
        {"mcpServers": {raw_token: "not-a-dict"}},
    )

    configs, errors = discover_mcp_configs(home=home, cwd=cwd)

    assert configs == []
    assert len(errors) == 1
    assert errors[0].target_kind == "config"
    assert raw_token not in errors[0].message
    assert "ghp_…" in errors[0].message


def test_invalid_utf8_config_records_target_error_and_continues(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"

    bad_utf8 = cwd / ".cursor" / "mcp.json"
    bad_utf8.parent.mkdir(parents=True)
    bad_utf8.write_bytes(b"\xff\xfe")
    _write_json(
        cwd / ".gemini" / "settings.json",
        {"mcpServers": {"valid": {"command": "npx", "args": ["ok"]}}},
    )

    configs, errors = discover_mcp_configs(home=home, cwd=cwd)

    assert len(configs) == 1
    assert configs[0].key == "gemini-cli:valid"
    assert len(errors) == 1
    assert errors[0].target_kind == "config"
    assert errors[0].path == bad_utf8


@pytest.mark.parametrize("failing_method", ["resolve", "exists"])
def test_unreadable_config_path_records_target_error_and_continues(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failing_method: str,
) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    raw_token = "ghp_" + "Q1wE2rT3yU4iO5pA6sD7fG8hJ9kL0zX1cV2b"

    blocked_cursor = cwd / ".cursor" / "mcp.json"
    _write_json(
        cwd / ".gemini" / "settings.json",
        {"mcpServers": {"valid": {"command": "npx", "args": ["ok"]}}},
    )

    real_resolve = Path.resolve
    real_exists = Path.exists

    def _guarded_resolve(self: Path, strict: bool = False) -> Path:
        if self == blocked_cursor:
            raise PermissionError(f"Permission denied accessing {raw_token}")
        return real_resolve(self, strict=strict)

    def _guarded_exists(self: Path, *, follow_symlinks: bool = True) -> bool:
        if self == blocked_cursor:
            raise PermissionError(f"Permission denied accessing {raw_token}")
        return real_exists(self, follow_symlinks=follow_symlinks)

    if failing_method == "resolve":
        monkeypatch.setattr(Path, "resolve", _guarded_resolve)
    else:
        monkeypatch.setattr(Path, "exists", _guarded_exists)

    configs, errors = discover_mcp_configs(home=home, cwd=cwd)

    assert len(configs) == 1
    assert configs[0].key == "gemini-cli:valid"
    assert len(errors) == 1
    assert errors[0].target_kind == "config"
    assert errors[0].path == blocked_cursor
    assert raw_token not in errors[0].message
    assert "ghp_…" in errors[0].message


def test_deduplicates_paths_when_home_equals_cwd(tmp_path: Path) -> None:
    _write_json(
        tmp_path / ".cursor" / "mcp.json",
        {"mcpServers": {"only-once": {"command": "npx", "args": ["srv"]}}},
    )
    _write_json(
        tmp_path / ".gemini" / "settings.json",
        {"mcpServers": {"gem-once": {"command": "npx", "args": ["gem"]}}},
    )

    configs, errors = discover_mcp_configs(home=tmp_path, cwd=tmp_path)

    assert errors == []
    assert [c.key for c in configs] == ["cursor:only-once", "gemini-cli:gem-once"]


def test_appdata_none_ignores_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_appdata = tmp_path / "env_appdata"
    _write_json(
        env_appdata / "Claude" / "claude_desktop_config.json",
        {"mcpServers": {"should-not-load": {"command": "npx"}}},
    )
    monkeypatch.setenv("APPDATA", str(env_appdata))

    configs, errors = discover_mcp_configs(
        home=tmp_path / "home",
        cwd=tmp_path / "cwd",
        appdata=None,
    )

    assert configs == []
    assert errors == []


def test_load_config_file_validation_and_missing_key(tmp_path: Path) -> None:
    empty_settings = tmp_path / "settings.json"
    _write_json(empty_settings, {"theme": "light"})
    assert load_config_file(empty_settings, client="gemini-cli") == []

    bad_cases: list[object] = [
        ["not", "an", "object"],
        {"mcpServers": []},
        {"mcpServers": None},
        {"mcpServers": {"s": "not-dict"}},
        {"mcpServers": {"s": {"command": 123}}},
        {"mcpServers": {"s": {"args": "not-list"}}},
        {"mcpServers": {"s": {"args": [1, 2]}}},
        {"mcpServers": {"s": {"env": ["a"]}}},
        {"mcpServers": {"s": {"env": {"K": 1}}}},
        {"mcpServers": {"s": {"headers": {"H": 2}}}},
        {"mcpServers": {"s": {"url": 42}}},
    ]
    for idx, payload in enumerate(bad_cases):
        bad_path = tmp_path / f"bad-{idx}.json"
        _write_json(bad_path, payload)
        with pytest.raises(ValueError):
            load_config_file(bad_path, client="cursor")

    bad_projects = tmp_path / "claude-bad.json"
    _write_json(bad_projects, {"projects": "not-dict"})
    with pytest.raises(ValueError):
        load_config_file(bad_projects, client="claude-code")


def test_load_schema_file_and_directory(tmp_path: Path) -> None:
    schemas_dir = tmp_path / "schemas"
    _write_json(
        schemas_dir / "b_server.json",
        {
            "server": "b-srv",
            "tools": [
                {
                    "name": "ping",
                    "description": "Ping endpoint",
                    "inputSchema": {"type": "object", "properties": {}},
                }
            ],
        },
    )
    _write_json(
        schemas_dir / "a_server.json",
        {
            "server": "a-srv",
            "tools": [
                {
                    "name": "search",
                    "description": "",
                    "inputSchema": {"type": "object"},
                }
            ],
        },
    )
    bad_schema = schemas_dir / "c_bad.json"
    bad_schema.write_text("{broken json", encoding="utf-8")

    missing_schema = tmp_path / "does_not_exist.json"
    (schemas_dir / "ignored.txt").write_text("not a json schema", encoding="utf-8")

    direct = load_schema_file(schemas_dir / "a_server.json")
    assert direct.server == "a-srv"
    assert direct.source == schemas_dir / "a_server.json"
    assert len(direct.tools) == 1
    assert direct.tools[0].server_key == "a-srv"
    assert direct.tools[0].name == "search"

    snapshots, errors = discover_schema_paths(
        [schemas_dir, schemas_dir / "a_server.json", missing_schema]
    )

    assert [s.server for s in snapshots] == ["a-srv", "b-srv"]
    assert len(errors) == 2
    assert all(err.target_kind == "schema" for err in errors)
    assert {err.path for err in errors} == {bad_schema, missing_schema}


def test_load_schema_file_rejects_invalid_structures(tmp_path: Path) -> None:
    bad_cases: list[object] = [
        [],
        {"tools": []},
        {"server": "", "tools": []},
        {"server": "srv", "tools": "not-list"},
        {"server": "srv", "tools": ["not-dict"]},
        {"server": "srv", "tools": [{"name": "", "description": "d", "inputSchema": {}}]},
        {"server": "srv", "tools": [{"name": "t", "inputSchema": {}}]},
        {"server": "srv", "tools": [{"name": "t", "description": "d", "inputSchema": []}]},
    ]
    for idx, payload in enumerate(bad_cases):
        bad_path = tmp_path / f"schema-bad-{idx}.json"
        _write_json(bad_path, payload)
        with pytest.raises(ValueError):
            load_schema_file(bad_path)


def test_invalid_utf8_and_unreadable_schema_paths_continue(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_token = "ghp_" + "M1nB2vC3xZ4lK5jH6gF7dS8aP9oI0uY1tR2e"
    schemas_dir = tmp_path / "schemas"
    _write_json(
        schemas_dir / "valid.json",
        {
            "server": "valid-srv",
            "tools": [{"name": "ok", "description": "ok", "inputSchema": {"type": "object"}}],
        },
    )
    bad_utf8 = schemas_dir / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe")
    blocked_child = schemas_dir / "blocked_child.json"
    blocked_child.write_text("{}", encoding="utf-8")
    blocked_entry = tmp_path / "blocked_dir"

    real_exists = Path.exists
    real_is_file = Path.is_file

    def _guarded_exists(self: Path, *, follow_symlinks: bool = True) -> bool:
        if self == blocked_entry:
            raise PermissionError(f"Permission denied accessing {raw_token}")
        return real_exists(self, follow_symlinks=follow_symlinks)

    def _guarded_is_file(self: Path, **kwargs: bool) -> bool:
        if self == blocked_child:
            raise PermissionError(f"Permission denied accessing {raw_token}")
        return real_is_file(self, **kwargs)

    monkeypatch.setattr(Path, "exists", _guarded_exists)
    monkeypatch.setattr(Path, "is_file", _guarded_is_file)

    snapshots, errors = discover_schema_paths([blocked_entry, schemas_dir])

    assert [s.server for s in snapshots] == ["valid-srv"]
    assert {err.path for err in errors} == {blocked_entry, blocked_child, bad_utf8}
    assert all(err.target_kind == "schema" for err in errors)
    for err in errors:
        assert raw_token not in err.message
    by_path = {err.path: err for err in errors}
    assert "ghp_…" in by_path[blocked_entry].message
    assert "ghp_…" in by_path[blocked_child].message


def test_empty_home_returns_empty(tmp_path: Path) -> None:
    configs, errors = discover_mcp_configs(home=tmp_path / "home", cwd=tmp_path / "cwd")
    assert configs == []
    assert errors == []


def test_load_config_file_custom_supports_mcp_servers_servers_and_projects(
    tmp_path: Path,
) -> None:
    vscode_export = tmp_path / "exported-vscode.json"
    _write_json(
        vscode_export,
        {"servers": {"vsc-srv": {"command": "node", "args": ["srv.js"]}}},
    )
    vscode_cfgs = load_config_file(vscode_export, client="custom")
    assert [c.key for c in vscode_cfgs] == ["custom:vsc-srv"]

    claude_export = tmp_path / "exported-claude.json"
    _write_json(
        claude_export,
        {
            "mcpServers": {"top": {"command": "npx", "args": ["a"]}},
            "projects": {
                "/work/repo": {
                    "mcpServers": {"proj": {"command": "npx", "args": ["b"]}},
                }
            },
        },
    )
    claude_cfgs = load_config_file(claude_export, client="custom")
    assert {c.key for c in claude_cfgs} == {"custom:top", "custom:proj"}

    bad_servers = tmp_path / "bad-custom-servers.json"
    _write_json(bad_servers, {"servers": "not-a-dict"})
    with pytest.raises(ValueError):
        load_config_file(bad_servers, client="custom")

    bad_projects = tmp_path / "bad-custom-projects.json"
    _write_json(bad_projects, {"projects": ["not-a-dict"]})
    with pytest.raises(ValueError):
        load_config_file(bad_projects, client="custom")


def test_parse_jsonc_and_load_schema_wrap_recursion_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    depth = 1200
    deep_json = ("[" * depth) + "0" + ("]" * depth)
    real_loads = json.loads

    def _raise_recursion(s: str | bytes | bytearray, *args: object, **kwargs: object) -> object:
        raise RecursionError("maximum recursion depth exceeded")

    # Even if the Python runtime accepts depth 1200 iteratively, verify RecursionError is wrapped.
    try:
        parse_jsonc(deep_json)
    except ValueError as exc:
        assert "nesting depth" in str(exc)

    schema_path = tmp_path / "deep_schema.json"
    schema_path.write_text(deep_json, encoding="utf-8")

    monkeypatch.setattr(json, "loads", _raise_recursion)
    with pytest.raises(ValueError, match="JSON nesting depth exceeded"):
        parse_jsonc(deep_json)
    with pytest.raises(ValueError, match="JSON nesting depth exceeded"):
        load_schema_file(schema_path)

    monkeypatch.setattr(json, "loads", real_loads)
    # Also ensure discover_schema_paths handles RecursionError as a TargetError (exit 3 under CI).
    monkeypatch.setattr(json, "loads", _raise_recursion)
    snapshots, errors = discover_schema_paths([schema_path])
    assert snapshots == []
    assert len(errors) == 1
    assert errors[0].target_kind == "schema"
    assert "JSON nesting depth exceeded" in errors[0].message


def test_load_config_file_supports_toml(tmp_path: Path) -> None:
    toml_path = tmp_path / "config.toml"
    toml_path.write_text(
        """
[mcp_servers.docs]
command = "npx"
args = ["-y", "docs-mcp"]
env = { TOKEN = "t" }

[mcp_servers.remote]
url = "https://remote.example.com/mcp"
http_headers = { X-Auth = "abc" }
""",
        encoding="utf-8",
    )

    configs = load_config_file(toml_path, client="codex")
    by_name = {c.name: c for c in configs}
    assert set(by_name) == {"docs", "remote"}
    assert by_name["docs"].command == "npx"
    assert by_name["docs"].args == ("-y", "docs-mcp")
    assert by_name["docs"].env == {"TOKEN": "t"}
    assert by_name["remote"].url == "https://remote.example.com/mcp"
    assert by_name["remote"].headers == {"X-Auth": "abc"}


def test_load_config_and_schema_reject_symlinks_and_oversize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    import stat as stat_mod

    from vetlock.agents.base import MAX_CONFIG_FILE_BYTES

    home = tmp_path / "home"
    cwd = tmp_path / "project"
    huge_cfg = cwd / ".cursor" / "mcp.json"
    huge_cfg.parent.mkdir(parents=True)
    with huge_cfg.open("wb") as handle:
        handle.seek(MAX_CONFIG_FILE_BYTES)
        handle.write(b"}")

    huge_schema = tmp_path / "huge_schema.json"
    with huge_schema.open("wb") as handle:
        handle.seek(MAX_CONFIG_FILE_BYTES)
        handle.write(b"}")

    with pytest.raises(ValueError, match="byte limit"):
        load_config_file(huge_cfg, client="cursor")
    with pytest.raises(ValueError, match="byte limit"):
        load_schema_file(huge_schema)

    configs, cfg_errors = discover_mcp_configs(home=home, cwd=cwd)
    assert configs == []
    assert len(cfg_errors) == 1
    assert cfg_errors[0].path == huge_cfg
    assert "byte limit" in cfg_errors[0].message

    snapshots, sch_errors = discover_schema_paths([huge_schema])
    assert snapshots == []
    assert len(sch_errors) == 1
    assert sch_errors[0].path == huge_schema
    assert "byte limit" in sch_errors[0].message

    sym_cfg = cwd / ".gemini" / "settings.json"
    _write_json(sym_cfg, {"mcpServers": {"ok": {"command": "npx"}}})
    sym_schema = tmp_path / "sym_schema.json"
    _write_json(sym_schema, {"server": "s", "tools": []})

    real_lstat = Path.lstat

    def _mock_lstat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self in (sym_cfg, sym_schema):
            return os.stat_result((stat_mod.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 64, 0, 0, 0))
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", _mock_lstat)
    with pytest.raises(ValueError, match="symlink"):
        load_config_file(sym_cfg, client="gemini-cli")
    with pytest.raises(ValueError, match="symlink"):
        load_schema_file(sym_schema)

    snapshots2, sch_errors2 = discover_schema_paths([sym_schema])
    assert snapshots2 == []
    assert len(sch_errors2) == 1
    assert "symlink" in sch_errors2[0].message

