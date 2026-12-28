from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import Any, ClassVar

from vetlock.agents.base import (
    MAX_CONFIG_FILE_BYTES,
    MAX_PLUGIN_WALK_DEPTH,
    AgentDiscoverer,
    escapes_root,
    is_own_home,
    is_safe_dir,
    is_safe_regular_file,
)
from vetlock.agents.vscode_extensions import extract_extension_mcp_servers
from vetlock.discovery import (
    _assert_safe_regular_file,
    _parse_server_mapping,
    load_config_file,
    parse_jsonc,
)
from vetlock.models import ServerConfig, TargetError
from vetlock.redaction import redact_text

__all__ = [
    "DEFAULT_DISCOVERERS",
    "AntigravityDiscoverer",
    "ClaudeCodeDiscoverer",
    "ClaudeDesktopDiscoverer",
    "CodexDiscoverer",
    "CursorDiscoverer",
    "GeminiCLIDiscoverer",
    "OpenCodeDiscoverer",
    "VSCodeDiscoverer",
    "WindsurfDiscoverer",
    "discover_all_agents",
]

_IGNORED_WALK_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".worktrees"}
)


def _load_candidate_configs(
    client: str,
    paths: Sequence[Path],
) -> tuple[list[ServerConfig], list[TargetError]]:
    """Load unique existing or symlinked candidate config paths, recording TargetErrors."""
    configs: list[ServerConfig] = []
    errors: list[TargetError] = []
    seen: set[Path] = set()

    for path in paths:
        try:
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            if not path.exists() and not path.is_symlink():
                continue
            configs.extend(load_config_file(path, client=client))
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="config",
                    path=path,
                    message=redact_text(str(exc)),
                )
            )

    return configs, errors


def _filter_safe_dirs(paths: Sequence[Path]) -> list[Path]:
    """Return existing non-symlink directories deduplicated by resolved path."""
    result: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        if not is_safe_dir(path):
            continue
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved not in seen:
            seen.add(resolved)
            result.append(path)
    return result


def _discover_extension_servers(
    extension_roots: Sequence[Path],
    *,
    client: str,
) -> list[ServerConfig]:
    """Scan installed extension subdirectories under each root for static MCP definitions."""
    configs: list[ServerConfig] = []
    seen_dirs: set[Path] = set()

    for root in extension_roots:
        if not is_safe_dir(root):
            continue
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if not is_safe_dir(entry):
                continue
            try:
                resolved = entry.resolve()
            except OSError:
                continue
            if resolved in seen_dirs:
                continue
            seen_dirs.add(resolved)
            configs.extend(extract_extension_mcp_servers(entry, client=client))

    return configs


def _find_plugin_manifests(
    roots: Sequence[Path],
    manifest_rel: tuple[str, str],
    *,
    max_depth: int = MAX_PLUGIN_WALK_DEPTH,
) -> list[Path]:
    """Walk roots up to max_depth (skipping symlinks/ignored dirs) for plugin manifest files."""
    manifests: list[Path] = []
    seen: set[Path] = set()
    rel_dir, rel_file = manifest_rel

    for root in roots:
        if not is_safe_dir(root):
            continue
        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            current, depth = stack.pop()
            manifest_dir = current / rel_dir
            if is_safe_dir(manifest_dir):
                candidate = manifest_dir / rel_file
                try:
                    if candidate.exists() or candidate.is_symlink():
                        resolved = candidate.resolve()
                        if resolved not in seen:
                            seen.add(resolved)
                            manifests.append(candidate)
                except OSError:
                    pass

            if depth >= max_depth:
                continue

            try:
                entries = sorted(current.iterdir(), key=lambda p: p.name)
            except OSError:
                continue

            subdirs: list[Path] = []
            for entry in entries:
                if entry.name in _IGNORED_WALK_DIRS or entry.name == rel_dir:
                    continue
                try:
                    st = entry.lstat()
                except OSError:
                    continue
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode):
                    subdirs.append(entry)

            for subdir in reversed(subdirs):
                stack.append((subdir, depth + 1))

    return manifests


def _resolve_within_root(root: Path, rel_path: str) -> Path | None:
    """Resolve rel_path relative to root, returning None if it escapes root."""
    if not rel_path or escapes_root(rel_path):
        return None
    candidate = root / rel_path
    try:
        root_resolved = root.resolve()
        candidate_resolved = candidate.resolve()
    except OSError:
        return None
    if not candidate_resolved.is_relative_to(root_resolved):
        return None
    return candidate


def _load_plugin_manifest_data(manifest_path: Path) -> dict[str, Any]:
    """Validate and parse a plugin manifest JSON file."""
    _assert_safe_regular_file(manifest_path, "plugin manifest")
    raw = manifest_path.read_text(encoding="utf-8-sig")
    data: Any = parse_jsonc(raw)
    if not isinstance(data, dict):
        raise ValueError(
            f"Expected JSON object in plugin manifest {manifest_path.name}, "
            f"got {type(data).__name__}"
        )
    return data


def _collect_plugin_configs(
    manifests: Sequence[Path],
    *,
    client: str,
) -> tuple[list[ServerConfig], list[TargetError]]:
    """Extract inline and relative-path mcpServers from discovered plugin manifests."""
    configs: list[ServerConfig] = []
    errors: list[TargetError] = []

    for manifest_path in manifests:
        plugin_root = manifest_path.parent.parent
        try:
            data = _load_plugin_manifest_data(manifest_path)
            raw_mcp = data.get("mcpServers")
            if raw_mcp is None:
                continue
            if isinstance(raw_mcp, dict):
                configs.extend(
                    _parse_server_mapping(
                        client,
                        raw_mcp,
                        manifest_path,
                        "mcpServers",
                    )
                )
            elif isinstance(raw_mcp, str):
                target = _resolve_within_root(plugin_root, raw_mcp)
                if target is None:
                    raise ValueError(
                        f"Plugin mcpServers path escapes plugin root: {redact_text(raw_mcp)}"
                    )
                if target.exists() or target.is_symlink():
                    configs.extend(load_config_file(target, client=client))
            elif isinstance(raw_mcp, list):
                for item in raw_mcp:
                    if not isinstance(item, str):
                        raise ValueError("Plugin 'mcpServers' list entries must be strings")
                    target = _resolve_within_root(plugin_root, item)
                    if target is None:
                        raise ValueError(
                            f"Plugin mcpServers path escapes plugin root: {redact_text(item)}"
                        )
                    if target.exists() or target.is_symlink():
                        configs.extend(load_config_file(target, client=client))
            else:
                raise ValueError(
                    f"Plugin 'mcpServers' must be an object, string, or list in "
                    f"{manifest_path.name}"
                )
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="config",
                    path=manifest_path,
                    message=redact_text(str(exc)),
                )
            )

    return configs, errors


def _collect_plugin_skill_dirs(manifests: Sequence[Path]) -> list[Path]:
    """Extract escape-checked, non-symlink skill directories from plugin manifests."""
    skill_dirs: list[Path] = []

    for manifest_path in manifests:
        if not is_safe_regular_file(manifest_path, max_bytes=MAX_CONFIG_FILE_BYTES):
            continue
        try:
            data = _load_plugin_manifest_data(manifest_path)
        except (OSError, ValueError):
            continue

        plugin_root = manifest_path.parent.parent
        raw_skills = data.get("skills")
        if raw_skills is None:
            default_skills = plugin_root / "skills"
            if is_safe_dir(default_skills):
                skill_dirs.append(default_skills)
            continue

        rel_entries: list[str] = []
        if isinstance(raw_skills, str):
            rel_entries.append(raw_skills)
        elif isinstance(raw_skills, list):
            rel_entries.extend(item for item in raw_skills if isinstance(item, str))

        for rel in rel_entries:
            candidate = _resolve_within_root(plugin_root, rel)
            if candidate is not None and is_safe_dir(candidate):
                skill_dirs.append(candidate)

    return skill_dirs


class ClaudeDesktopDiscoverer(AgentDiscoverer):
    """Discover Claude Desktop MCP configurations across Windows, macOS, and Linux."""

    name: ClassVar[str] = "claude-desktop"

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        candidates: list[Path] = [
            self.home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
            self.home
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json",
            self.home / ".config" / "Claude" / "claude_desktop_config.json",
        ]
        if is_own_home(self.home):
            appdata = os.environ.get("APPDATA")
            if appdata:
                candidates.insert(0, Path(appdata) / "Claude" / "claude_desktop_config.json")
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                candidates.append(Path(xdg_config) / "Claude" / "claude_desktop_config.json")
        return _load_candidate_configs(self.name, candidates)


class ClaudeCodeDiscoverer(AgentDiscoverer):
    """Discover Claude Code configs, project scopes, and .claude-plugin manifests."""

    name: ClassVar[str] = "claude-code"

    def _plugin_manifests(self) -> list[Path]:
        return _find_plugin_manifests(
            [self.cwd, self.home / ".claude" / "plugins"],
            (".claude-plugin", "plugin.json"),
        )

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        candidates = [
            self.home / ".claude.json",
            self.cwd / ".mcp.json",
        ]
        configs, errors = _load_candidate_configs(self.name, candidates)
        plugin_configs, plugin_errors = _collect_plugin_configs(
            self._plugin_manifests(),
            client=self.name,
        )
        return [*configs, *plugin_configs], [*errors, *plugin_errors]

    def discover_skill_dirs(self) -> list[Path]:
        candidates = [
            self.cwd / ".claude" / "skills",
            self.home / ".claude" / "skills",
            *_collect_plugin_skill_dirs(self._plugin_manifests()),
        ]
        return _filter_safe_dirs(candidates)


class CursorDiscoverer(AgentDiscoverer):
    """Discover Cursor MCP configs, .cursor-plugin manifests, and Cursor extensions."""

    name: ClassVar[str] = "cursor"

    def _plugin_manifests(self) -> list[Path]:
        return _find_plugin_manifests(
            [self.cwd, self.home / ".cursor" / "plugins"],
            (".cursor-plugin", "plugin.json"),
        )

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        candidates = [
            self.home / ".cursor" / "mcp.json",
            self.cwd / ".cursor" / "mcp.json",
        ]
        configs, errors = _load_candidate_configs(self.name, candidates)
        plugin_configs, plugin_errors = _collect_plugin_configs(
            self._plugin_manifests(),
            client=self.name,
        )
        ext_configs = _discover_extension_servers(
            [self.home / ".cursor" / "extensions"],
            client=self.name,
        )
        return [*configs, *plugin_configs, *ext_configs], [*errors, *plugin_errors]

    def discover_skill_dirs(self) -> list[Path]:
        candidates = [
            self.cwd / ".cursor" / "skills",
            self.home / ".cursor" / "skills",
            *_collect_plugin_skill_dirs(self._plugin_manifests()),
        ]
        return _filter_safe_dirs(candidates)


class VSCodeDiscoverer(AgentDiscoverer):
    """Discover workspace, global user, and extension-contributed VS Code MCP servers."""

    name: ClassVar[str] = "vscode"

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        candidates: list[Path] = [
            self.cwd / ".vscode" / "mcp.json",
            self.home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json",
            self.home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
            self.home / ".config" / "Code" / "User" / "mcp.json",
        ]
        if is_own_home(self.home):
            appdata = os.environ.get("APPDATA")
            if appdata:
                candidates.append(Path(appdata) / "Code" / "User" / "mcp.json")
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                candidates.append(Path(xdg_config) / "Code" / "User" / "mcp.json")

        configs, errors = _load_candidate_configs(self.name, candidates)
        ext_configs = _discover_extension_servers(
            [self.home / ".vscode" / "extensions"],
            client=self.name,
        )
        return [*configs, *ext_configs], errors


class WindsurfDiscoverer(AgentDiscoverer):
    """Discover Windsurf global/project MCP configs and extension definitions."""

    name: ClassVar[str] = "windsurf"

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        candidates = [
            self.home / ".codeium" / "windsurf" / "mcp_config.json",
            self.cwd / ".windsurf" / "mcp_config.json",
        ]
        configs, errors = _load_candidate_configs(self.name, candidates)
        ext_configs = _discover_extension_servers(
            [
                self.home / ".windsurf" / "extensions",
                self.home / ".codeium" / "windsurf" / "extensions",
            ],
            client=self.name,
        )
        return [*configs, *ext_configs], errors


class GeminiCLIDiscoverer(AgentDiscoverer):
    """Discover Gemini CLI global and workspace MCP settings."""

    name: ClassVar[str] = "gemini-cli"

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        return _load_candidate_configs(
            self.name,
            [
                self.home / ".gemini" / "settings.json",
                self.cwd / ".gemini" / "settings.json",
            ],
        )

    def discover_skill_dirs(self) -> list[Path]:
        return _filter_safe_dirs(
            [
                self.cwd / ".gemini" / "skills",
                self.home / ".gemini" / "skills",
            ]
        )


class CodexDiscoverer(AgentDiscoverer):
    """Discover OpenAI Codex CLI TOML MCP configurations."""

    name: ClassVar[str] = "codex"

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        return _load_candidate_configs(
            self.name,
            [
                self.home / ".codex" / "config.toml",
                self.cwd / ".codex" / "config.toml",
            ],
        )

    def discover_skill_dirs(self) -> list[Path]:
        return _filter_safe_dirs(
            [
                self.cwd / ".codex" / "skills",
                self.home / ".codex" / "skills",
            ]
        )


class OpenCodeDiscoverer(AgentDiscoverer):
    """Discover OpenCode project and user MCP configurations (JSON and JSONC)."""

    name: ClassVar[str] = "opencode"

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        candidates: list[Path] = [
            self.cwd / "opencode.json",
            self.cwd / "opencode.jsonc",
            self.home / ".config" / "opencode" / "opencode.json",
            self.home / ".config" / "opencode" / "opencode.jsonc",
        ]
        if is_own_home(self.home):
            xdg_config = os.environ.get("XDG_CONFIG_HOME")
            if xdg_config:
                candidates.append(Path(xdg_config) / "opencode" / "opencode.json")
                candidates.append(Path(xdg_config) / "opencode" / "opencode.jsonc")
        return _load_candidate_configs(self.name, candidates)


class AntigravityDiscoverer(AgentDiscoverer):
    """Discover Google Antigravity MCP server configuration and skills."""

    name: ClassVar[str] = "antigravity"

    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        return _load_candidate_configs(
            self.name,
            [self.home / ".gemini" / "antigravity" / "mcp_config.json"],
        )

    def discover_skill_dirs(self) -> list[Path]:
        return _filter_safe_dirs([self.home / ".gemini" / "antigravity" / "skills"])


DEFAULT_DISCOVERERS: tuple[type[AgentDiscoverer], ...] = (
    ClaudeDesktopDiscoverer,
    ClaudeCodeDiscoverer,
    CursorDiscoverer,
    VSCodeDiscoverer,
    WindsurfDiscoverer,
    GeminiCLIDiscoverer,
    CodexDiscoverer,
    OpenCodeDiscoverer,
    AntigravityDiscoverer,
)


def _resolve_path_safe(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path


def discover_all_agents(
    *,
    home: Path | None = None,
    cwd: Path | None = None,
    discoverers: Sequence[type[AgentDiscoverer]] = DEFAULT_DISCOVERERS,
) -> tuple[list[ServerConfig], list[Path], list[TargetError]]:
    """Run all registered AgentDiscoverers and return deduplicated configs, skill dirs, errors."""
    configs: list[ServerConfig] = []
    skill_dirs: list[Path] = []
    errors: list[TargetError] = []

    seen_configs: set[tuple[str, str, Path, str | None]] = set()
    seen_skill_dirs: set[Path] = set()

    for discoverer_cls in discoverers:
        try:
            discoverer = discoverer_cls(home=home, cwd=cwd)
            result = discoverer.discover()
        except Exception as exc:
            errors.append(
                TargetError(
                    target_kind="config",
                    path=cwd if cwd is not None else Path.cwd(),
                    message=redact_text(
                        f"{getattr(discoverer_cls, 'name', discoverer_cls.__name__)} "
                        f"discovery failed: {exc}"
                    ),
                )
            )
            continue

        for cfg in result.configs:
            dedup_key = (
                cfg.client,
                cfg.name,
                _resolve_path_safe(cfg.source),
                cfg.scope,
            )
            if dedup_key not in seen_configs:
                seen_configs.add(dedup_key)
                configs.append(cfg)

        for skill_dir in result.skill_dirs:
            resolved_dir = _resolve_path_safe(skill_dir)
            if resolved_dir not in seen_skill_dirs:
                seen_skill_dirs.add(resolved_dir)
                skill_dirs.append(skill_dir)

        errors.extend(result.errors)

    return configs, skill_dirs, errors
