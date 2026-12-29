from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from vetlock.agents import (
    DEFAULT_DISCOVERERS,
    AgentDiscoverer,
    AntigravityDiscoverer,
    ClaudeCodeDiscoverer,
    CodexDiscoverer,
    CursorDiscoverer,
    OpenCodeDiscoverer,
    VSCodeDiscoverer,
    WindsurfDiscoverer,
    discover_all_agents,
    escapes_root,
    is_own_home,
    is_safe_regular_file,
    iter_ancestor_dirs,
)
from vetlock.agents.base import MAX_CONFIG_FILE_BYTES
from vetlock.models import ServerConfig, TargetError


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _fake_lstat_symlink(size: int = 128) -> os.stat_result:
    return os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, size, 0, 0, 0))


def _fake_lstat_fifo() -> os.stat_result:
    return os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))


def test_agent_discoverer_requires_non_empty_name() -> None:
    with pytest.raises(TypeError, match="name"):

        class MissingName(AgentDiscoverer):
            def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
                return [], []

    with pytest.raises(TypeError, match="name"):

        class EmptyName(AgentDiscoverer):
            name = "   "

            def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
                return [], []

    class AbstractHelper(AgentDiscoverer, abstract=True):
        pass

    class ConcreteHelper(AbstractHelper):
        name = "concrete-helper"

        def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
            return [], []

    instance = ConcreteHelper()
    assert instance.name == "concrete-helper"
    assert instance.discover_skill_dirs() == []


def test_is_own_home_and_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert is_own_home(Path.home()) is True
    assert is_own_home(tmp_path / "other-home") is False

    real_resolve = Path.resolve

    def _boom(self: Path, strict: bool = False) -> Path:
        raise OSError("resolve failed")

    monkeypatch.setattr(Path, "resolve", _boom)
    assert is_own_home(tmp_path) is False
    monkeypatch.setattr(Path, "resolve", real_resolve)

    def _home_runtime_error() -> Path:
        raise RuntimeError("no home")

    monkeypatch.setattr(Path, "home", _home_runtime_error)
    assert is_own_home(tmp_path / "other-home") is False


def test_is_safe_regular_file_rejects_symlinks_non_regular_and_oversize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good = tmp_path / "good.json"
    good.write_text("{}", encoding="utf-8")
    assert is_safe_regular_file(good) is True
    assert is_safe_regular_file(tmp_path / "missing.json") is False
    assert is_safe_regular_file(tmp_path) is False

    oversize = tmp_path / "huge.json"
    with oversize.open("wb") as handle:
        handle.seek(MAX_CONFIG_FILE_BYTES)
        handle.write(b"x")
    assert is_safe_regular_file(oversize) is False
    assert is_safe_regular_file(good, max_bytes=1) is False

    # Symlink rejection (real symlink when permitted, plus lstat mock for restricted Windows).
    link_target = tmp_path / "target.json"
    link_target.write_text("{}", encoding="utf-8")
    link_path = tmp_path / "link.json"
    try:
        link_path.symlink_to(link_target)
        assert is_safe_regular_file(link_path) is False
    except (OSError, NotImplementedError):
        pass

    real_lstat = Path.lstat

    def _mock_lstat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self == good:
            return _fake_lstat_symlink()
        if self == link_target:
            return _fake_lstat_fifo()
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", _mock_lstat)
    assert is_safe_regular_file(good) is False
    assert is_safe_regular_file(link_target) is False


def test_escapes_root_posix_and_windows() -> None:
    assert escapes_root("skills") is False
    assert escapes_root("./skills/sub") is False
    assert escapes_root("a/b/c") is False

    assert escapes_root("../secret") is True
    assert escapes_root("a/../../b") is True
    assert escapes_root("a\\..\\b") is True
    assert escapes_root("/etc/passwd") is True
    assert escapes_root("\\Windows\\System32") is True
    assert escapes_root("C:relative") is True
    assert escapes_root("C:\\Users\\test") is True
    assert escapes_root("//server/share") is True
    assert escapes_root("bad\x00path") is True


def test_iter_ancestor_dirs_deduplicates(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    ancestors = iter_ancestor_dirs(nested)
    assert ancestors[0] == nested
    assert ancestors[1] == tmp_path / "a"
    assert ancestors[2] == tmp_path
    assert len(ancestors) == len(set(ancestors))


def test_codex_discoverer_parses_toml(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    home_toml = home / ".codex" / "config.toml"
    home_toml.parent.mkdir(parents=True)
    home_toml.write_text(
        """
model = "o3"

[mcp_servers.context7]
command = "npx"
args = ["-y", "@upstash/context7-mcp"]
env = { API_KEY = "tok_123" }

[mcp_servers.remote_api]
url = "https://mcp.example.com/sse"
http_headers = { Authorization = "Bearer abc1234567890" }
""",
        encoding="utf-8",
    )

    cwd_toml = cwd / ".codex" / "config.toml"
    cwd_toml.parent.mkdir(parents=True)
    cwd_toml.write_text(
        """
[mcp_servers.local_tool]
command = "uvx"
args = ["mcp-server-git"]
""",
        encoding="utf-8",
    )

    result = CodexDiscoverer(home=home, cwd=cwd).discover()
    assert result.client == "codex"
    assert result.errors == ()
    by_name = {c.name: c for c in result.configs}
    assert set(by_name) == {"context7", "remote_api", "local_tool"}
    assert by_name["context7"].command == "npx"
    assert by_name["context7"].args == ("-y", "@upstash/context7-mcp")
    assert by_name["context7"].env == {"API_KEY": "tok_123"}
    assert by_name["remote_api"].transport == "http"
    assert by_name["remote_api"].url == "https://mcp.example.com/sse"
    assert by_name["remote_api"].headers == {"Authorization": "Bearer abc1234567890"}


def test_opencode_discoverer_json_and_jsonc(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    cwd.mkdir(parents=True)

    (cwd / "opencode.json").write_text(
        json.dumps(
            {
                "mcp": {
                    "local-fs": {
                        "type": "local",
                        "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem"],
                        "environment": {"MODE": "ro"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (cwd / "opencode.jsonc").write_text(
        """{
  // JSONC comment
  "mcp": {
    "remote-oc": {
      "type": "remote",
      "url": "https://opencode.example.com/mcp",
      "headers": { "X-Env": "dev", },
    },
  },
}""",
        encoding="utf-8",
    )
    _write_json(
        home / ".config" / "opencode" / "opencode.json",
        {"mcpServers": {"global-oc": {"command": "node", "args": ["oc.js"]}}},
    )

    result = OpenCodeDiscoverer(home=home, cwd=cwd).discover()
    assert result.client == "opencode"
    assert result.errors == ()
    by_name = {c.name: c for c in result.configs}
    assert set(by_name) == {"local-fs", "remote-oc", "global-oc"}
    assert by_name["local-fs"].command == "npx"
    assert by_name["local-fs"].args == ("-y", "@modelcontextprotocol/server-filesystem")
    assert by_name["local-fs"].env == {"MODE": "ro"}
    assert by_name["remote-oc"].url == "https://opencode.example.com/mcp"
    assert by_name["global-oc"].command == "node"


def test_antigravity_and_vscode_global_discoverers(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"

    _write_json(
        home / ".gemini" / "antigravity" / "mcp_config.json",
        {"mcpServers": {"agy-srv": {"command": "python", "args": ["-m", "agy"]}}},
    )
    agy_skills = home / ".gemini" / "antigravity" / "skills"
    agy_skills.mkdir(parents=True)

    agy_res = AntigravityDiscoverer(home=home, cwd=cwd).discover()
    assert agy_res.errors == ()
    assert [c.key for c in agy_res.configs] == ["antigravity:agy-srv"]
    assert agy_res.skill_dirs == (agy_skills,)

    _write_json(
        cwd / ".vscode" / "mcp.json",
        {"servers": {"ws-vsc": {"command": "node", "args": ["ws.js"]}}},
    )
    _write_json(
        home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json",
        {"servers": {"win-vsc": {"command": "node", "args": ["win.js"]}}},
    )
    _write_json(
        home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
        {"servers": {"mac-vsc": {"command": "node", "args": ["mac.js"]}}},
    )
    _write_json(
        home / ".config" / "Code" / "User" / "mcp.json",
        {"servers": {"lin-vsc": {"command": "node", "args": ["lin.js"]}}},
    )

    vsc_res = VSCodeDiscoverer(home=home, cwd=cwd).discover()
    assert vsc_res.errors == ()
    assert {c.name for c in vsc_res.configs} == {"ws-vsc", "win-vsc", "mac-vsc", "lin-vsc"}


def test_claude_code_plugin_manifest_inline_mcp_and_escape_checked_skills(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    plugin_root = home / ".claude" / "plugins" / "my-plugin"
    safe_skills = plugin_root / "skills" / "safe"
    safe_skills.mkdir(parents=True)
    outside_dir = tmp_path / "outside-skills"
    outside_dir.mkdir(parents=True)

    _write_json(
        plugin_root / ".claude-plugin" / "plugin.json",
        {
            "name": "my-plugin",
            "mcpServers": {
                "plugin-inline": {
                    "command": "node",
                    "args": ["plugin.js"],
                    "env": {"SECRET": "val"},
                }
            },
            "skills": [
                "./skills/safe",
                "../../outside-skills",
                "/etc/skills",
                "C:\\Windows\\System32",
                "a\\..\\..\\escape",
            ],
        },
    )

    # Also verifyCursor plugin manifest works identically
    cursor_plugin = cwd / "plugins" / "cur-plug"
    cursor_safe_skills = cursor_plugin / "custom-skills"
    cursor_safe_skills.mkdir(parents=True)
    _write_json(
        cursor_plugin / ".cursor-plugin" / "plugin.json",
        {
            "mcpServers": {"cur-inline": {"url": "https://cur.example.com/mcp"}},
            "skills": ["custom-skills", "../escaped"],
        },
    )

    cc_res = ClaudeCodeDiscoverer(home=home, cwd=cwd).discover()
    assert cc_res.errors == ()
    assert [c.key for c in cc_res.configs] == ["claude-code:plugin-inline"]
    assert cc_res.skill_dirs == (safe_skills,)

    cur_res = CursorDiscoverer(home=home, cwd=cwd).discover()
    assert cur_res.errors == ()
    assert [c.key for c in cur_res.configs] == ["cursor:cur-inline"]
    assert cur_res.skill_dirs == (cursor_safe_skills,)


def test_discover_all_agents_partial_failure_isolation(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    raw_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    _write_json(
        home / ".gemini" / "antigravity" / "mcp_config.json",
        {"mcpServers": {"ok-srv": {"command": "npx", "args": ["ok"]}}},
    )
    ok_skills = home / ".gemini" / "antigravity" / "skills"
    ok_skills.mkdir(parents=True)

    class BrokenConfigDiscoverer(AgentDiscoverer):
        name = "broken-cfg"

        def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
            raise RuntimeError(f"boom {raw_token}")

        def discover_skill_dirs(self) -> list[Path]:
            return [ok_skills]

    class BrokenSkillDiscoverer(AgentDiscoverer):
        name = "broken-skill"

        def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
            return [
                ServerConfig(
                    client="broken-skill",
                    name="kept-srv",
                    source=cwd / "cfg.json",
                    command="node",
                )
            ], []

        def discover_skill_dirs(self) -> list[Path]:
            raise ValueError(f"skill boom {raw_token}")

    configs, skill_dirs, errors = discover_all_agents(
        home=home,
        cwd=cwd,
        discoverers=(*DEFAULT_DISCOVERERS, BrokenConfigDiscoverer, BrokenSkillDiscoverer),
    )

    assert {c.key for c in configs} == {"antigravity:ok-srv", "broken-skill:kept-srv"}
    assert skill_dirs == [ok_skills]
    assert len(errors) == 2
    assert {e.target_kind for e in errors} == {"config", "skill"}
    for err in errors:
        assert raw_token not in err.message
        assert "ghp_…" in err.message


def test_windsurf_project_and_home_configs(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cwd = tmp_path / "project"
    _write_json(
        home / ".codeium" / "windsurf" / "mcp_config.json",
        {"mcpServers": {"ws-home": {"command": "npx", "args": ["a"]}}},
    )
    _write_json(
        cwd / ".windsurf" / "mcp_config.json",
        {"mcpServers": {"ws-proj": {"command": "npx", "args": ["b"]}}},
    )

    res = WindsurfDiscoverer(home=home, cwd=cwd).discover()
    assert res.errors == ()
    assert {c.name for c in res.configs} == {"ws-home", "ws-proj"}
