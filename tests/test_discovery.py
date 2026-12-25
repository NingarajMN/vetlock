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


def test_empty_home_returns_empty(tmp_path: Path) -> None:
    configs, errors = discover_mcp_configs(home=tmp_path / "home", cwd=tmp_path / "cwd")
    assert configs == []
    assert errors == []
