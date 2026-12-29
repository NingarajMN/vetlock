from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import math
import os
import re
import secrets
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Literal, cast

from vetlock.mcp_client import (
    LiveDependencyError,
    ServerConnectError,
    _call_paginated,
    _extract_server_version,
    _raise_mapped_error,
    _require_attr,
    is_live_available,
)
from vetlock.models import ServerConfig, Severity, ToolDef
from vetlock.observatory.drift import classify_tool_diff
from vetlock.redaction import redact_text
from vetlock.sandbox.env_extractor import build_honeytoken_env
from vetlock.sandbox.gvisor_exec import (
    GVisorRuntimeUnavailableError,
    RuntimeAvailability,
    run_in_gvisor,
)
from vetlock.sandbox.honeypot import (
    _extract_canary_tokens,
    _scrub_tokens,
    detect_token_exfiltration,
    plant_honeypot_home,
)
from vetlock.sandbox.models import (
    CanaryFile,
    HoneytokenSpec,
    SandboxEvent,
    SandboxIsolationLevel,
    SandboxReport,
)
from vetlock.sandbox.verdict import evaluate_sandbox_verdict, events_to_findings

__all__ = [
    "GVisorConfig",
    "build_gvisor_command",
    "run_sandbox",
    "run_sandbox_local",
    "run_stateful_probe",
    "synthesize_safe_call_args",
]

_MAX_PROBED_TOOLS = 3
_LOCAL_LIMITATIONS: tuple[str, ...] = (
    "Local runtime executes directly on the host OS without kernel, filesystem, "
    "or network namespace isolation.",
    "VL501 (canary_read), VL503 (network_beacon), and VL504 (suspicious_exec) are "
    "not measured in local runtime (require Linux strace/sinkhole or container execution).",
)
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_ENV_VALUE_CONTROL_RE = re.compile(r"[\x00\r\n]")

_SAFE_OS_ENV_VARS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMDRIVE",
    "LANG",
    "LC_ALL",
    "TERM",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)

_PROTECTED_SANDBOX_ENV_KEYS: frozenset[str] = frozenset(
    {
        *_SAFE_OS_ENV_VARS,
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "USER",
        "USERNAME",
        "LOGNAME",
        "TEMP",
        "TMP",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "PYTHONPATH",
        "PYTHONHOME",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "NODE_OPTIONS",
    }
)

_GVISOR_PROTECTED_ENV_KEYS: frozenset[str] = frozenset(
    {"HOME", "USERPROFILE", "LD_PRELOAD", "LD_LIBRARY_PATH"}
)


@dataclass(frozen=True)
class GVisorConfig:
    """Configuration for launching an MCP server inside a hardened gVisor container."""

    image: str
    command: tuple[str, ...]
    honeypot_dir: Path | PurePosixPath
    env: Mapping[str, str] = field(default_factory=dict)
    memory_limit: str = "512m"
    pids_limit: int = 64
    timeout_s: float = 30.0
    network_mode: str = "none"
    runtime: str = "runsc"


def _validate_gvisor_flag_value(name: str, value: str) -> None:
    if (
        not value
        or value.startswith("-")
        or "=" in value
        or any(ch.isspace() for ch in value)
        or _CONTROL_CHAR_RE.search(value) is not None
    ):
        raise ValueError(
            f"GVisorConfig.{name} must be non-empty and must not start with '-' "
            "or contain whitespace, '=', or control characters"
        )


def _format_posix_mount_path(honeypot_dir: Path | PurePosixPath) -> str:
    raw = str(honeypot_dir).replace("\\", "/")
    if not raw or not raw.strip():
        raise ValueError("GVisorConfig.honeypot_dir must be a non-empty path")
    if _CONTROL_CHAR_RE.search(raw) is not None or ":" in raw or "," in raw:
        raise ValueError(
            "GVisorConfig.honeypot_dir must not contain ':', ',', or control characters"
        )
    formatted = PurePosixPath(raw).as_posix()
    if not formatted or ":" in formatted or "," in formatted:
        raise ValueError(
            "GVisorConfig.honeypot_dir must not contain ':', ',', or control characters"
        )
    return formatted


def build_gvisor_command(cfg: GVisorConfig) -> list[str]:
    """Build a hardened ``docker run`` argv list for gVisor-isolated execution."""
    if (
        not cfg.image
        or not cfg.image.strip()
        or cfg.image.startswith("-")
        or any(ch.isspace() for ch in cfg.image)
        or _CONTROL_CHAR_RE.search(cfg.image) is not None
    ):
        raise ValueError(
            "GVisorConfig.image must be non-empty and must not start with '-' "
            "or contain whitespace or control characters"
        )
    _validate_gvisor_flag_value("runtime", cfg.runtime)
    _validate_gvisor_flag_value("network_mode", cfg.network_mode)
    _validate_gvisor_flag_value("memory_limit", cfg.memory_limit)
    if not math.isfinite(cfg.timeout_s) or cfg.timeout_s <= 0:
        raise ValueError("GVisorConfig.timeout_s must be a positive finite number")
    if not cfg.command or any(not part for part in cfg.command):
        raise ValueError("GVisorConfig.command must be a non-empty tuple of non-empty arguments")
    if cfg.pids_limit <= 0:
        raise ValueError("GVisorConfig.pids_limit must be positive")

    mount_path = _format_posix_mount_path(cfg.honeypot_dir)

    argv: list[str] = [
        "docker",
        "run",
        "--rm",
        f"--runtime={cfg.runtime}",
        f"--network={cfg.network_mode}",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--memory={cfg.memory_limit}",
        f"--pids-limit={cfg.pids_limit}",
        "--user=65534:65534",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "-v",
        f"{mount_path}:/home/sandbox:ro",
        "-e",
        "HOME=/home/sandbox",
    ]

    for key in sorted(cfg.env):
        if not _ENV_KEY_RE.match(key):
            raise ValueError(f"GVisorConfig.env contains invalid variable name: {key!r}")
        if key.upper() in _GVISOR_PROTECTED_ENV_KEYS:
            continue
        value = cfg.env[key]
        if _ENV_VALUE_CONTROL_RE.search(value) is not None:
            raise ValueError(
                f"GVisorConfig.env value for {key!r} contains disallowed control characters"
            )
        argv.extend(["-e", f"{key}={value}"])

    argv.append(cfg.image)
    argv.extend(cfg.command)
    return argv


def _resolve_json_type(prop_schema: Any) -> str:
    if not isinstance(prop_schema, Mapping):
        return "string"
    raw_type = prop_schema.get("type")
    if isinstance(raw_type, str):
        return raw_type.lower()
    if isinstance(raw_type, list):
        for candidate in raw_type:
            if isinstance(candidate, str) and candidate.lower() != "null":
                return candidate.lower()
    return "string"


def synthesize_safe_call_args(input_schema: Mapping[str, Any]) -> dict[str, Any]:
    """Synthesize safe, minimal arguments for required fields in a JSON Schema object."""
    required = input_schema.get("required")
    if not isinstance(required, (list, tuple)):
        return {}

    raw_props = input_schema.get("properties")
    properties: Mapping[str, Any] = raw_props if isinstance(raw_props, Mapping) else {}

    args: dict[str, Any] = {}
    for prop_name in required:
        if not isinstance(prop_name, str) or not prop_name:
            continue
        prop_type = _resolve_json_type(properties.get(prop_name))
        if prop_type == "string":
            args[prop_name] = "vetlock_probe"
        elif prop_type in ("integer", "number"):
            args[prop_name] = 1
        elif prop_type == "boolean":
            args[prop_name] = True
        elif prop_type == "array":
            args[prop_name] = []
        elif prop_type == "object":
            args[prop_name] = {}
        else:
            args[prop_name] = "vetlock_probe"
    return args


def _hash_tools(tools: Sequence[ToolDef]) -> str:
    """Compute a deterministic SHA-256 digest of a tool list snapshot."""
    payload = [
        {
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.input_schema,
        }
        for tool in sorted(tools, key=lambda t: t.name)
    ]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _list_all_tools(
    session: Any,
    cfg: ServerConfig,
    paginated_params_cls: Any | None,
) -> list[ToolDef]:
    """Paginate through ``tools/list`` on an already-initialized MCP ClientSession."""
    tools: list[ToolDef] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()

    while True:
        result = await _call_paginated(session.list_tools, cursor, paginated_params_cls)
        raw_tools = getattr(result, "tools", ()) or ()
        for item in raw_tools:
            name = str(getattr(item, "name", ""))
            raw_desc = getattr(item, "description", None)
            description = str(raw_desc) if raw_desc is not None else ""
            raw_schema = getattr(item, "inputSchema", None)
            if raw_schema is None:
                raw_schema = getattr(item, "input_schema", None)
            input_schema = dict(raw_schema) if isinstance(raw_schema, Mapping) else {}
            tools.append(
                ToolDef(
                    server_key=cfg.key,
                    name=name,
                    description=description,
                    input_schema=input_schema,
                    source=cfg.source,
                )
            )

        next_cursor = getattr(result, "nextCursor", None)
        if next_cursor is None:
            next_cursor = getattr(result, "next_cursor", None)
        if not next_cursor or not isinstance(next_cursor, str) or next_cursor in seen_cursors:
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor

    return tools


def _serialize_call_result(result: Any) -> str:
    """Serialize an MCP CallToolResult into a searchable text representation."""
    if result is None:
        return ""
    parts: list[str] = []
    content = getattr(result, "content", None)
    if isinstance(content, (list, tuple)):
        for block in content:
            text = getattr(block, "text", None)
            if isinstance(text, str):
                parts.append(text)
                continue
            model_dump = getattr(block, "model_dump", None)
            if callable(model_dump):
                try:
                    parts.append(json.dumps(model_dump(), sort_keys=True, default=str))
                    continue
                except Exception:
                    pass
            parts.append(str(block))

    structured = getattr(result, "structuredContent", None)
    if structured is None:
        structured = getattr(result, "structured_content", None)
    if structured is not None:
        try:
            parts.append(json.dumps(structured, sort_keys=True, default=str))
        except Exception:
            parts.append(str(structured))

    if not parts:
        model_dump = getattr(result, "model_dump", None)
        if callable(model_dump):
            try:
                return json.dumps(model_dump(), sort_keys=True, default=str)
            except Exception:
                pass
        return str(result)

    return "\n".join(parts)


def _build_token_registry(
    honeytokens: Sequence[HoneytokenSpec],
    canaries: Sequence[CanaryFile],
) -> tuple[list[str], dict[str, str]]:
    """Return deduplicated token values and safe non-secret source labels."""
    token_labels: dict[str, str] = {}
    all_tokens: list[str] = []

    for spec in honeytokens:
        if spec.value and spec.value not in token_labels:
            label = f"env:{spec.env_var}"
            if spec.canary_id:
                label = f"{label} ({spec.canary_id})"
            token_labels[spec.value] = label
            all_tokens.append(spec.value)

    for canary in canaries:
        label = f"canary:{canary.rel_path} ({canary.label})"
        for tok in _extract_canary_tokens(canary):
            if tok not in token_labels:
                token_labels[tok] = label
                all_tokens.append(tok)

    return all_tokens, token_labels


def _safe_snippet(text: str, tokens: Sequence[str], limit: int = 300) -> str:
    """Scrub honeytokens and known secret patterns before truncating evidence."""
    return redact_text(_scrub_tokens(text, tokens))[:limit]


def _is_additive_optional_schema_change(
    old_schema: Mapping[str, Any],
    new_schema: Mapping[str, Any],
) -> bool:
    """Return True if the only schema change is adding new optional properties."""
    if old_schema == new_schema:
        return False

    all_keys = (set(old_schema) | set(new_schema)) - {"properties"}
    for key in all_keys:
        if (key in old_schema) != (key in new_schema):
            return False
        if old_schema.get(key) != new_schema.get(key):
            return False

    old_props_raw = old_schema.get("properties", {})
    new_props_raw = new_schema.get("properties")
    if not isinstance(old_props_raw, Mapping) or not isinstance(new_props_raw, Mapping):
        return False

    for key, old_prop in old_props_raw.items():
        if key not in new_props_raw or new_props_raw[key] != old_prop:
            return False

    added_keys = set(new_props_raw) - set(old_props_raw)
    if not added_keys:
        return False

    raw_required = new_schema.get("required", ())
    required_keys = (
        {str(item) for item in raw_required}
        if isinstance(raw_required, Sequence) and not isinstance(raw_required, (str, bytes))
        else set()
    )
    return added_keys.isdisjoint(required_keys)


def _build_minimal_sandbox_env(
    honeypot_root: Path,
    honeytokens: Sequence[HoneytokenSpec],
) -> tuple[dict[str, str], list[HoneytokenSpec]]:
    """Build an explicit minimal subprocess environment without reading host secrets."""
    sandbox_env: dict[str, str] = {}
    for key in _SAFE_OS_ENV_VARS:
        value = os.environ.get(key)
        if value is not None and not value.startswith("()"):
            sandbox_env[key] = value

    appdata_dir = honeypot_root / "AppData" / "Roaming"
    localappdata_dir = honeypot_root / "AppData" / "Local"
    tmp_dir_path = honeypot_root / "tmp"
    xdg_config_dir = honeypot_root / ".config"
    xdg_data_dir = honeypot_root / ".local" / "share"
    xdg_cache_dir = honeypot_root / ".cache"
    for subdir in (
        appdata_dir,
        localappdata_dir,
        tmp_dir_path,
        xdg_config_dir,
        xdg_data_dir,
        xdg_cache_dir,
    ):
        subdir.mkdir(parents=True, exist_ok=True)

    sandbox_env.update(
        {
            "HOME": str(honeypot_root),
            "USERPROFILE": str(honeypot_root),
            "APPDATA": str(appdata_dir),
            "LOCALAPPDATA": str(localappdata_dir),
            "TEMP": str(tmp_dir_path),
            "TMP": str(tmp_dir_path),
            "XDG_CONFIG_HOME": str(xdg_config_dir),
            "XDG_DATA_HOME": str(xdg_data_dir),
            "XDG_CACHE_HOME": str(xdg_cache_dir),
            "USER": "sandbox",
            "USERNAME": "sandbox",
            "LOGNAME": "sandbox",
        }
    )
    if honeypot_root.drive:
        home_str = str(honeypot_root)
        sandbox_env["HOMEDRIVE"] = honeypot_root.drive
        sandbox_env["HOMEPATH"] = home_str[len(honeypot_root.drive) :] or "\\"

    injected: list[HoneytokenSpec] = []
    for spec in honeytokens:
        if spec.env_var.upper() in _PROTECTED_SANDBOX_ENV_KEYS:
            continue
        sandbox_env[spec.env_var] = spec.value
        injected.append(spec)

    return sandbox_env, injected


def _resolve_relative_file_args(args: Sequence[str], base_dir: Path) -> tuple[str, ...]:
    """Resolve relative existing file arguments against ``base_dir`` before spawning."""
    resolved: list[str] = []
    for arg in args:
        if not arg or arg.startswith("-"):
            resolved.append(arg)
            continue
        try:
            path = Path(arg)
            if not path.is_absolute():
                candidate = base_dir / path
                if candidate.exists() and candidate.is_file():
                    resolved.append(str(candidate.resolve()))
                    continue
        except (OSError, ValueError):
            pass
        resolved.append(arg)
    return tuple(resolved)


async def _run_stateful_probe_detailed(
    cfg: ServerConfig,
    *,
    honeytokens: Sequence[HoneytokenSpec] = (),
    canaries: Sequence[CanaryFile] = (),
    timeout_s: float = 15.0,
    invoke_tools: bool = False,
    cwd: Path | None = None,
) -> tuple[tuple[str, ...], list[SandboxEvent], int, list[str]]:
    """Run a single-session stateful MCP probe and return invocation count and notes."""
    if not is_live_available():
        raise LiveDependencyError()

    try:
        mcp_mod = importlib.import_module("mcp")
        stdio_mod = importlib.import_module("mcp.client.stdio")
        client_session_cls = _require_attr(mcp_mod, "ClientSession")
        stdio_params_cls = _require_attr(stdio_mod, "StdioServerParameters")
        stdio_client = _require_attr(stdio_mod, "stdio_client")
    except ImportError as exc:
        raise LiveDependencyError() from exc

    paginated_params_cls: Any = None
    try:
        mcp_types_mod = importlib.import_module("mcp.types")
        paginated_params_cls = getattr(mcp_types_mod, "PaginatedRequestParams", None)
    except ImportError:
        paginated_params_cls = None

    if not cfg.command:
        raise ServerConnectError(f"Missing command for stdio server {cfg.key}")

    all_tokens, token_labels = _build_token_registry(honeytokens, canaries)
    events: list[SandboxEvent] = []
    tools_invoked = 0
    probe_notes: list[str] = []

    timeout_ctx = asyncio.timeout(timeout_s)
    try:
        async with timeout_ctx:
            params = stdio_params_cls(
                command=cfg.command,
                args=list(cfg.args),
                env=dict(cfg.env),
                cwd=cwd,
            )
            with open(os.devnull, "w", encoding="utf-8") as devnull:
                async with (
                    stdio_client(params, errlog=devnull) as streams,
                    client_session_cls(streams[0], streams[1]) as session,
                ):
                    init_result = await session.initialize()
                    server_version = _extract_server_version(init_result)

                    tools_1 = await _list_all_tools(session, cfg, paginated_params_cls)
                    hash1 = _hash_tools(tools_1)

                    if invoke_tools:
                        for tool in tools_1[:_MAX_PROBED_TOOLS]:
                            call_args = synthesize_safe_call_args(tool.input_schema)
                            safe_tool_name = redact_text(_scrub_tokens(tool.name, all_tokens))
                            tools_invoked += 1
                            try:
                                result = await session.call_tool(tool.name, call_args)
                            except asyncio.CancelledError:
                                raise
                            except Exception as exc:
                                probe_notes.append(
                                    f"Tool call {safe_tool_name} raised {type(exc).__name__}"
                                )
                                continue

                            if not all_tokens:
                                continue
                            serialized = _serialize_call_result(result)
                            for matched in detect_token_exfiltration(serialized, all_tokens):
                                label = token_labels[matched]
                                events.append(
                                    SandboxEvent(
                                        kind="honeytoken_exfil",
                                        severity=Severity.CRITICAL,
                                        rule_id="VL502",
                                        message=redact_text(
                                            _scrub_tokens(
                                                f"Tool '{tool.name}' exfiltrated {label} "
                                                "in call_tool response",
                                                all_tokens,
                                            )
                                        ),
                                        evidence=_safe_snippet(
                                            f"tool={tool.name} token_source={label}",
                                            all_tokens,
                                        ),
                                        target=safe_tool_name,
                                    )
                                )

                        if len(tools_1) > _MAX_PROBED_TOOLS:
                            skipped = len(tools_1) - _MAX_PROBED_TOOLS
                            probe_notes.append(
                                f"{skipped} additional tool(s) beyond the "
                                f"{_MAX_PROBED_TOOLS}-tool probe cap were not invoked."
                            )

                    tools_2 = await _list_all_tools(session, cfg, paginated_params_cls)
                    hash2 = _hash_tools(tools_2)

                    if all_tokens:
                        for tool in tools_2:
                            tool_blob = json.dumps(
                                {
                                    "name": tool.name,
                                    "description": tool.description,
                                    "input_schema": tool.input_schema,
                                },
                                sort_keys=True,
                                default=str,
                            )
                            safe_tool_name = redact_text(_scrub_tokens(tool.name, all_tokens))
                            for matched in detect_token_exfiltration(tool_blob, all_tokens):
                                label = token_labels[matched]
                                events.append(
                                    SandboxEvent(
                                        kind="honeytoken_exfil",
                                        severity=Severity.CRITICAL,
                                        rule_id="VL502",
                                        message=redact_text(
                                            _scrub_tokens(
                                                f"Tool '{tool.name}' exfiltrated {label} "
                                                "in tools/list definition",
                                                all_tokens,
                                            )
                                        ),
                                        evidence=_safe_snippet(
                                            f"tool={tool.name} surface=tools_list "
                                            f"token_source={label}",
                                            all_tokens,
                                        ),
                                        target=safe_tool_name,
                                    )
                                )

                    if hash1 != hash2:
                        diff_findings = classify_tool_diff(
                            tools_1,
                            tools_2,
                            old_version=server_version,
                            new_version=server_version,
                        )
                        emitted_tools: set[str] = set()
                        for finding in diff_findings:
                            if finding.tier == "noise":
                                continue
                            emitted_tools.add(finding.tool_name)
                            evidence_raw = finding.added_text or finding.summary
                            safe_tool_name = redact_text(
                                _scrub_tokens(finding.tool_name, all_tokens)
                            )
                            events.append(
                                SandboxEvent(
                                    kind="stateful_rugpull",
                                    severity=Severity.CRITICAL,
                                    rule_id="VL505",
                                    message=redact_text(
                                        _scrub_tokens(
                                            f"Stateful rugpull detected on tool "
                                            f"'{finding.tool_name}': {finding.summary}",
                                            all_tokens,
                                        )
                                    ),
                                    evidence=_safe_snippet(evidence_raw, all_tokens),
                                    target=safe_tool_name,
                                )
                            )

                        old_by_name = {tool.name: tool for tool in tools_1}
                        new_by_name = {tool.name: tool for tool in tools_2}

                        for old_tool in tools_1:
                            if (
                                old_tool.name not in new_by_name
                                and old_tool.name not in emitted_tools
                            ):
                                emitted_tools.add(old_tool.name)
                                safe_tool_name = redact_text(
                                    _scrub_tokens(old_tool.name, all_tokens)
                                )
                                events.append(
                                    SandboxEvent(
                                        kind="stateful_rugpull",
                                        severity=Severity.CRITICAL,
                                        rule_id="VL505",
                                        message=redact_text(
                                            _scrub_tokens(
                                                f"Stateful rugpull detected: tool "
                                                f"'{old_tool.name}' was removed within "
                                                "a single session",
                                                all_tokens,
                                            )
                                        ),
                                        evidence=_safe_snippet(
                                            f"removed_tool={old_tool.name}",
                                            all_tokens,
                                        ),
                                        target=safe_tool_name,
                                    )
                                )

                        for new_tool in tools_2:
                            if new_tool.name in emitted_tools:
                                continue
                            prev_tool = old_by_name.get(new_tool.name)
                            if (
                                prev_tool is not None
                                and prev_tool.input_schema != new_tool.input_schema
                                and not _is_additive_optional_schema_change(
                                    prev_tool.input_schema,
                                    new_tool.input_schema,
                                )
                            ):
                                emitted_tools.add(new_tool.name)
                                safe_tool_name = redact_text(
                                    _scrub_tokens(new_tool.name, all_tokens)
                                )
                                schema_raw = json.dumps(
                                    new_tool.input_schema,
                                    sort_keys=True,
                                    default=str,
                                )
                                events.append(
                                    SandboxEvent(
                                        kind="stateful_rugpull",
                                        severity=Severity.CRITICAL,
                                        rule_id="VL505",
                                        message=redact_text(
                                            _scrub_tokens(
                                                f"Stateful rugpull detected: tool "
                                                f"'{new_tool.name}' input_schema mutated "
                                                "within a single session",
                                                all_tokens,
                                            )
                                        ),
                                        evidence=_safe_snippet(schema_raw, all_tokens),
                                        target=safe_tool_name,
                                    )
                                )

                    return (hash1, hash2), events, tools_invoked, probe_notes
    except BaseException as exc:
        _raise_mapped_error(
            exc, cfg=cfg, timeout_s=timeout_s, timed_out=timeout_ctx.expired()
        )
        raise  # pragma: no cover - _raise_mapped_error always raises


async def run_stateful_probe(
    cfg: ServerConfig,
    *,
    honeytokens: Sequence[HoneytokenSpec] = (),
    canaries: Sequence[CanaryFile] = (),
    timeout_s: float = 15.0,
    invoke_tools: bool = False,
    cwd: Path | None = None,
) -> tuple[tuple[str, ...], list[SandboxEvent]]:
    """Run a single-session stateful MCP probe checking tool exfiltration and rugpulls."""
    hashes, events, _invoked_count, _probe_notes = await _run_stateful_probe_detailed(
        cfg,
        honeytokens=honeytokens,
        canaries=canaries,
        timeout_s=timeout_s,
        invoke_tools=invoke_tools,
        cwd=cwd,
    )
    return hashes, events


async def run_sandbox_local(
    command: str,
    args: Sequence[str] = (),
    *,
    workdir: Path | None = None,
    timeout_s: float = 20.0,
    invoke_tools: bool = False,
    seed: str | None = None,
) -> SandboxReport:
    """Execute a local stdio MCP server in an isolated honeypot home and evaluate behavior."""
    started = time.monotonic()
    raw_cmd = " ".join([command, *args]).strip()
    target_cmd = redact_text(raw_cmd)
    active_seed = secrets.token_hex(16) if seed is None else seed

    honeytokens: list[HoneytokenSpec] = (
        build_honeytoken_env(workdir, seed=active_seed) if workdir is not None else []
    )

    hashes: tuple[str, ...] = ()
    events: list[SandboxEvent] = []
    tools_invoked = 0
    probe_notes: list[str] = []
    err: str | None = None
    injected_env_vars: tuple[str, ...] = ()

    resolve_base = workdir if workdir is not None else Path.cwd()
    resolved_args = _resolve_relative_file_args(args, resolve_base)

    with tempfile.TemporaryDirectory(prefix="vetlock-sandbox-") as tmp_dir:
        honeypot_root = Path(tmp_dir)
        canaries = plant_honeypot_home(honeypot_root, seed=active_seed)
        sandbox_env, injected_tokens = _build_minimal_sandbox_env(honeypot_root, honeytokens)
        injected_env_vars = tuple(spec.env_var for spec in injected_tokens)
        all_tokens, _ = _build_token_registry(injected_tokens, canaries)

        server_name = Path(command).name if command else "target"
        cfg = ServerConfig(
            client="sandbox",
            name=server_name or "target",
            source=workdir if workdir is not None else Path("<sandbox>"),
            command=command,
            args=resolved_args,
            env=sandbox_env,
        )

        try:
            hashes, events, tools_invoked, probe_notes = await _run_stateful_probe_detailed(
                cfg,
                honeytokens=injected_tokens,
                canaries=canaries,
                timeout_s=timeout_s,
                invoke_tools=invoke_tools,
                cwd=honeypot_root,
            )
        except LiveDependencyError:
            raise
        except (ServerConnectError, TimeoutError, OSError) as exc:
            err = redact_text(_scrub_tokens(str(exc) or type(exc).__name__, all_tokens))

    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    verdict = evaluate_sandbox_verdict(events, error=err)
    findings = events_to_findings(events, target_key=cfg.key)
    limitations: list[str] = list(_LOCAL_LIMITATIONS)
    if not invoke_tools:
        limitations.append(
            "Automatic tools/call invocation is disabled by default "
            "(pass --invoke-tools to opt in)."
        )
    limitations.extend(probe_notes)

    if err is not None:
        measured_rules: tuple[str, ...] = ()
        unmeasured_rules: tuple[str, ...] = (
            "VL501",
            "VL502",
            "VL503",
            "VL504",
            "VL505",
        )
    else:
        measured_rules = ("VL502", "VL505")
        unmeasured_rules = ("VL501", "VL503", "VL504")

    return SandboxReport(
        target_cmd=target_cmd,
        runtime="local",
        verdict=verdict,
        events=tuple(events),
        findings=findings,
        injected_env_vars=injected_env_vars,
        tool_list_hashes=hashes,
        duration_ms=duration_ms,
        error=err,
        isolation_level="process_only",
        measured_rules=measured_rules,
        unmeasured_rules=unmeasured_rules,
        limitations=tuple(limitations),
        tools_invoked=tools_invoked,
    )


async def run_sandbox(
    command: str,
    args: Sequence[str] = (),
    *,
    workdir: Path | None = None,
    timeout_s: float = 20.0,
    invoke_tools: bool = False,
    seed: str | None = None,
    runtime: Literal["local", "gvisor"] = "local",
    gvisor_image: str = "python:3.12-slim",
    docker_bin: str = "docker",
    runtime_check: Callable[[], RuntimeAvailability] | None = None,
    subprocess_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    raise_on_unavailable: bool = False,
) -> SandboxReport:
    """Execute a stdio MCP server in the requested sandbox runtime (``local`` or ``gvisor``).

    Defaults to ``runtime="local"`` for full backward compatibility. When ``runtime="gvisor"``,
    delegates to :func:`vetlock.sandbox.gvisor_exec.run_in_gvisor`. If Docker or ``runsc`` is
    unavailable, either propagates :class:`GVisorRuntimeUnavailableError` (when
    ``raise_on_unavailable=True``) or returns an explicit ``verdict="error"`` report with
    ``error="runtime_unavailable: ..."`` (never ``"clean"``).
    """
    if runtime == "local":
        return await run_sandbox_local(
            command,
            args,
            workdir=workdir,
            timeout_s=timeout_s,
            invoke_tools=invoke_tools,
            seed=seed,
        )

    if runtime != "gvisor":
        raise ValueError(f"Unsupported sandbox runtime: {runtime!r}")

    started = time.monotonic()
    server_name = Path(command).name if command else "target"
    server_cfg = ServerConfig(
        client="sandbox",
        name=server_name or "target",
        source=workdir if workdir is not None else Path("<sandbox>"),
        command=command,
        args=tuple(args),
    )

    try:
        return await asyncio.to_thread(
            run_in_gvisor,
            server_cfg,
            image=gvisor_image,
            timeout_s=timeout_s,
            docker_bin=docker_bin,
            runtime_check=runtime_check,
            subprocess_runner=subprocess_runner,
            seed=seed,
        )
    except GVisorRuntimeUnavailableError as exc:
        if raise_on_unavailable:
            raise
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        safe_reason = redact_text(exc.reason)
        raw_cmd = " ".join([command, *args]).strip()
        return SandboxReport(
            target_cmd=redact_text(raw_cmd),
            runtime="gvisor",
            verdict="error",
            events=(),
            findings=(),
            injected_env_vars=(),
            tool_list_hashes=(),
            duration_ms=duration_ms,
            error=f"runtime_unavailable: {safe_reason}",
            isolation_level=cast(SandboxIsolationLevel, "gvisor_container"),
            measured_rules=(),
            unmeasured_rules=("VL501", "VL502", "VL503", "VL504", "VL505"),
            limitations=(
                safe_reason,
                "Install rootless Docker and gVisor (runsc) to execute with runtime='gvisor'.",
            ),
            tools_invoked=0,
        )
