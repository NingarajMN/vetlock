from __future__ import annotations

import json
import stat
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from vetlock.models import SchemaSnapshot, ServerConfig, TargetError, ToolDef
from vetlock.redaction import redact_text

__all__ = [
    "discover_mcp_configs",
    "discover_schema_paths",
    "load_config_file",
    "load_schema_file",
    "parse_jsonc",
]

_HTTP_URL_FIELDS: tuple[str, ...] = ("url", "serverUrl", "httpUrl")
_WHITESPACE: frozenset[str] = frozenset((" ", "\t", "\r", "\n"))
_CLIENT_SERVER_KEYS: dict[str, str] = {
    "vscode": "servers",
}


def _strip_jsonc_comments(text: str) -> str:
    """Strip // and /* */ comments outside string literals while preserving newlines."""
    out: list[str] = []
    in_string = False
    i = 0
    length = len(text)

    while i < length:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < length and text[i + 1] == "/":
            i += 2
            while i < length and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < length and text[i + 1] == "*":
            i += 2
            closed = False
            while i + 1 < length:
                if text[i] == "*" and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                raise ValueError("Unterminated block comment in JSONC")
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _strip_trailing_commas(text: str) -> str:
    """Remove trailing commas immediately preceding '}' or ']' outside string literals."""
    out: list[str] = []
    in_string = False
    last_non_ws: str | None = None
    i = 0
    length = len(text)

    while i < length:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
                last_non_ws = '"'
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        if ch == "," and last_non_ws not in (None, "{", "[", ","):
            j = i + 1
            while j < length and text[j] in _WHITESPACE:
                j += 1
            if j < length and text[j] in ("}", "]"):
                i += 1
                continue

        out.append(ch)
        if ch not in _WHITESPACE:
            last_non_ws = ch
        i += 1

    return "".join(out)


def parse_jsonc(text: str) -> Any:
    """Parse JSON or JSONC (line/block comments and trailing commas) without regexes."""
    without_comments = _strip_jsonc_comments(text)
    cleaned = _strip_trailing_commas(without_comments)
    try:
        return json.loads(cleaned)
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc


def _parse_str_map(raw: object, field_name: str, server_name: str) -> dict[str, str]:
    safe_name = redact_text(server_name)
    if not isinstance(raw, dict):
        raise ValueError(f"Server {safe_name!r} field {field_name!r} must be a JSON object")
    result: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError(
                f"Server {safe_name!r} field {field_name!r} must map strings to strings"
            )
        result[key] = value
    return result


def _parse_args(raw: object, server_name: str) -> tuple[str, ...]:
    safe_name = redact_text(server_name)
    if not isinstance(raw, list):
        raise ValueError(f"Server {safe_name!r} field 'args' must be a list")
    args: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"Server {safe_name!r} field 'args' entries must be strings")
        args.append(item)
    return tuple(args)


def _assert_safe_regular_file(path: Path, kind_label: str) -> None:
    """Ensure path is a non-symlink regular file within MAX_CONFIG_FILE_BYTES."""
    from vetlock.agents.base import MAX_CONFIG_FILE_BYTES, is_safe_regular_file

    if is_safe_regular_file(path, max_bytes=MAX_CONFIG_FILE_BYTES):
        return
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink {kind_label} file: {path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular {kind_label} file: {path.name}")
    if st.st_size > MAX_CONFIG_FILE_BYTES:
        raise ValueError(
            f"{kind_label.capitalize()} file {path.name} exceeds "
            f"{MAX_CONFIG_FILE_BYTES} byte limit"
        )
    raise ValueError(f"Unsafe {kind_label} file: {path.name}")


def _parse_server_entry(
    client: str,
    name: object,
    entry: object,
    source: Path,
    *,
    scope: str | None = None,
) -> ServerConfig:
    if not isinstance(name, str) or not name:
        raise ValueError("Server name must be a non-empty string")
    safe_name = redact_text(name)
    if not isinstance(entry, dict):
        raise ValueError(f"Server {safe_name!r} entry must be a JSON object")

    command: str | None = None
    args: tuple[str, ...] = ()
    if "command" in entry and entry["command"] is not None:
        raw_command = entry["command"]
        if isinstance(raw_command, list) and client in ("opencode", "custom"):
            parsed_cmd = _parse_args(raw_command, name)
            if not parsed_cmd:
                raise ValueError(f"Server {safe_name!r} field 'command' list must not be empty")
            command = parsed_cmd[0]
            args = parsed_cmd[1:]
        elif isinstance(raw_command, str):
            command = raw_command
        else:
            raise ValueError(f"Server {safe_name!r} field 'command' must be a string")

    if "args" in entry and entry["args"] is not None:
        parsed_args = _parse_args(entry["args"], name)
        args = (*args, *parsed_args) if args else parsed_args

    env: dict[str, str] = {}
    if "env" in entry and entry["env"] is not None:
        env = _parse_str_map(entry["env"], "env", name)
    elif (
        client in ("opencode", "custom")
        and "environment" in entry
        and entry["environment"] is not None
    ):
        env = _parse_str_map(entry["environment"], "environment", name)

    headers: dict[str, str] = {}
    if "http_headers" in entry and entry["http_headers"] is not None:
        headers.update(_parse_str_map(entry["http_headers"], "http_headers", name))
    if "headers" in entry and entry["headers"] is not None:
        headers.update(_parse_str_map(entry["headers"], "headers", name))

    url: str | None = None
    for field_name in _HTTP_URL_FIELDS:
        if field_name in entry and entry[field_name] is not None:
            raw_url = entry[field_name]
            if not isinstance(raw_url, str):
                raise ValueError(f"Server {safe_name!r} field {field_name!r} must be a string")
            if url is None and raw_url:
                url = raw_url

    return ServerConfig(
        client=client,
        name=name,
        source=source,
        command=command,
        args=args,
        env=env,
        url=url,
        headers=headers,
        scope=scope,
    )


def _parse_server_mapping(
    client: str,
    raw_servers: object,
    source: Path,
    label: str,
    *,
    scope: str | None = None,
) -> list[ServerConfig]:
    if not isinstance(raw_servers, dict):
        raise ValueError(f"Expected {label!r} to be a JSON object in {source.name}")
    return [
        _parse_server_entry(client, name, entry, source, scope=scope)
        for name, entry in raw_servers.items()
    ]


def load_config_file(path: Path, client: str) -> list[ServerConfig]:
    """Load and normalize MCP server definitions from a client configuration file."""
    _assert_safe_regular_file(path, "config")
    raw = path.read_text(encoding="utf-8-sig")

    if path.suffix.lower() == ".toml":
        data: Any = tomllib.loads(raw)
        if not isinstance(data, dict):
            raise ValueError(f"Expected TOML table in {path.name}, got {type(data).__name__}")
        configs: list[ServerConfig] = []
        if "mcp_servers" in data:
            configs.extend(_parse_server_mapping(client, data["mcp_servers"], path, "mcp_servers"))
        if client == "custom":
            if "mcpServers" in data:
                configs.extend(
                    _parse_server_mapping(client, data["mcpServers"], path, "mcpServers")
                )
            if "servers" in data:
                configs.extend(_parse_server_mapping(client, data["servers"], path, "servers"))
        return configs

    data = parse_jsonc(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path.name}, got {type(data).__name__}")

    configs = []
    server_key = _CLIENT_SERVER_KEYS.get(client, "mcpServers")
    if server_key in data:
        configs.extend(_parse_server_mapping(client, data[server_key], path, server_key))

    if client in ("opencode", "custom") and "mcp" in data:
        configs.extend(_parse_server_mapping(client, data["mcp"], path, "mcp"))

    if client == "custom" and "servers" in data:
        configs.extend(_parse_server_mapping(client, data["servers"], path, "servers"))

    if client in ("claude-code", "custom") and "projects" in data:
        projects = data["projects"]
        if not isinstance(projects, dict):
            raise ValueError(f"Expected 'projects' to be a JSON object in {path.name}")
        for proj_dir, proj_cfg in projects.items():
            if not isinstance(proj_cfg, dict):
                safe_dir = redact_text(str(proj_dir))
                raise ValueError(
                    f"Expected project entry {safe_dir!r} to be a JSON object in {path.name}"
                )
            if "mcpServers" in proj_cfg:
                proj_scope = str(proj_dir)
                configs.extend(
                    _parse_server_mapping(
                        client,
                        proj_cfg["mcpServers"],
                        path,
                        f"projects[{redact_text(proj_scope)}].mcpServers",
                        scope=proj_scope,
                    )
                )

    return configs


def _candidate_config_paths(
    home: Path,
    cwd: Path,
    appdata: Path | None,
) -> list[tuple[str, Path]]:
    candidates: list[tuple[str, Path]] = []
    if appdata is not None:
        candidates.append(("claude-desktop", appdata / "Claude" / "claude_desktop_config.json"))
    candidates.extend(
        [
            (
                "claude-desktop",
                home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            ),
            ("claude-desktop", home / ".config" / "Claude" / "claude_desktop_config.json"),
            ("claude-code", home / ".claude.json"),
            ("claude-code", cwd / ".mcp.json"),
            ("cursor", home / ".cursor" / "mcp.json"),
            ("cursor", cwd / ".cursor" / "mcp.json"),
            ("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
            ("gemini-cli", home / ".gemini" / "settings.json"),
            ("gemini-cli", cwd / ".gemini" / "settings.json"),
            ("vscode", cwd / ".vscode" / "mcp.json"),
        ]
    )
    return candidates


def discover_mcp_configs(
    home: Path,
    cwd: Path,
    appdata: Path | None = None,
) -> tuple[list[ServerConfig], list[TargetError]]:
    """Discover and parse known MCP client config files without executing commands."""
    configs: list[ServerConfig] = []
    errors: list[TargetError] = []
    seen: set[Path] = set()

    for client, path in _candidate_config_paths(home=home, cwd=cwd, appdata=appdata):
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


def load_schema_file(path: Path) -> SchemaSnapshot:
    """Load an offline MCP tool schema snapshot JSON file."""
    _assert_safe_regular_file(path, "schema")
    raw = path.read_text(encoding="utf-8-sig")
    try:
        data: Any = json.loads(raw)
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in schema {path.name}, got {type(data).__name__}")

    server = data.get("server")
    if not isinstance(server, str) or not server.strip():
        raise ValueError(f"Schema {path.name} must contain a non-empty string 'server'")

    tools_raw = data.get("tools")
    if not isinstance(tools_raw, list):
        raise ValueError(f"Schema {path.name} must contain a list 'tools'")

    tools: list[ToolDef] = []
    for idx, item in enumerate(tools_raw):
        if not isinstance(item, dict):
            raise ValueError(f"Schema {path.name} tool at index {idx} must be a JSON object")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(
                f"Schema {path.name} tool at index {idx} must contain a non-empty string 'name'"
            )
        if "description" not in item or not isinstance(item["description"], str):
            raise ValueError(
                f"Schema {path.name} tool {redact_text(name)!r} must contain string 'description'"
            )
        if "inputSchema" not in item or not isinstance(item["inputSchema"], dict):
            raise ValueError(
                f"Schema {path.name} tool {redact_text(name)!r} must contain object 'inputSchema'"
            )
        tools.append(
            ToolDef(
                server_key=server,
                name=name,
                description=item["description"],
                input_schema=item["inputSchema"],
                source=path,
            )
        )

    return SchemaSnapshot(server=server, source=path, tools=tuple(tools))


def discover_schema_paths(paths: Sequence[Path]) -> tuple[list[SchemaSnapshot], list[TargetError]]:
    """Load offline MCP tool schema snapshots from files or directories of *.json."""
    candidate_files: dict[Path, Path] = {}
    missing_seen: set[Path] = set()
    errors: list[TargetError] = []

    for entry in paths:
        try:
            if not entry.exists():
                resolved = entry.resolve()
                if resolved not in missing_seen:
                    missing_seen.add(resolved)
                    errors.append(
                        TargetError(
                            target_kind="schema",
                            path=entry,
                            message=redact_text(f"Schema path does not exist: {entry}"),
                        )
                    )
                continue
            if entry.is_dir():
                for child in sorted(entry.glob("*.json")):
                    try:
                        if child.is_file():
                            candidate_files.setdefault(child.resolve(), child)
                    except (OSError, ValueError) as exc:
                        errors.append(
                            TargetError(
                                target_kind="schema",
                                path=child,
                                message=redact_text(str(exc)),
                            )
                        )
            else:
                candidate_files.setdefault(entry.resolve(), entry)
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="schema",
                    path=entry,
                    message=redact_text(str(exc)),
                )
            )

    snapshots: list[SchemaSnapshot] = []
    for resolved_key in sorted(candidate_files):
        file_path = candidate_files[resolved_key]
        try:
            snapshots.append(load_schema_file(file_path))
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="schema",
                    path=file_path,
                    message=redact_text(str(exc)),
                )
            )

    return snapshots, errors
