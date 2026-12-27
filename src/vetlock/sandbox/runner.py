from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vetlock.mcp_client import (
    LiveDependencyError,
    ServerConnectError,
    _build_stdio_env,
    _extract_server_version,
    _list_tools_page,
    _raise_mapped_error,
    _require_attr,
    is_live_available,
)
from vetlock.models import ServerConfig, Severity, ToolDef
from vetlock.observatory.drift import classify_tool_diff
from vetlock.redaction import redact_text
from vetlock.sandbox.env_extractor import build_honeytoken_env
from vetlock.sandbox.honeypot import detect_token_exfiltration, plant_honeypot_home
from vetlock.sandbox.models import CanaryFile, HoneytokenSpec, SandboxEvent, SandboxReport
from vetlock.sandbox.verdict import evaluate_sandbox_verdict, events_to_findings

__all__ = [
    "GVisorConfig",
    "build_gvisor_command",
    "run_sandbox_local",
    "run_stateful_probe",
    "synthesize_safe_call_args",
]

_MAX_PROBED_TOOLS = 3


@dataclass(frozen=True)
class GVisorConfig:
    """Configuration for launching an MCP server inside a hardened gVisor container."""

    image: str
    command: tuple[str, ...]
    honeypot_dir: Path
    env: Mapping[str, str] = field(default_factory=dict)
    memory_limit: str = "512m"
    pids_limit: int = 64
    timeout_s: float = 30.0
    network_mode: str = "none"
    runtime: str = "runsc"


def build_gvisor_command(cfg: GVisorConfig) -> list[str]:
    """Build a hardened ``docker run`` argv list for gVisor-isolated execution."""
    if not cfg.image or not cfg.image.strip():
        raise ValueError("GVisorConfig.image must be a non-empty string")
    if not cfg.command or any(not part for part in cfg.command):
        raise ValueError("GVisorConfig.command must be a non-empty tuple of non-empty arguments")
    if cfg.pids_limit <= 0:
        raise ValueError("GVisorConfig.pids_limit must be positive")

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
        f"{cfg.honeypot_dir}:/home/sandbox:ro",
        "-e",
        "HOME=/home/sandbox",
    ]

    for key in sorted(cfg.env):
        if key == "HOME":
            continue
        argv.extend(["-e", f"{key}={cfg.env[key]}"])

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
        result = await _list_tools_page(session, cursor, paginated_params_cls)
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
        if canary.canary_token and canary.canary_token not in token_labels:
            token_labels[canary.canary_token] = f"canary:{canary.rel_path} ({canary.label})"
            all_tokens.append(canary.canary_token)

    return all_tokens, token_labels


async def run_stateful_probe(
    cfg: ServerConfig,
    *,
    honeytokens: Sequence[HoneytokenSpec] = (),
    canaries: Sequence[CanaryFile] = (),
    timeout_s: float = 15.0,
    invoke_tools: bool = True,
) -> tuple[tuple[str, ...], list[SandboxEvent]]:
    """Run a single-session stateful MCP probe checking tool exfiltration and rugpulls."""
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

    timeout_ctx = asyncio.timeout(timeout_s)
    try:
        async with timeout_ctx:
            params = stdio_params_cls(
                command=cfg.command,
                args=list(cfg.args),
                env=_build_stdio_env(stdio_mod, cfg.env),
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
                            try:
                                result = await session.call_tool(tool.name, call_args)
                            except asyncio.CancelledError:
                                raise
                            except Exception:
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
                                            f"Tool '{tool.name}' exfiltrated {label} "
                                            "in call_tool response"
                                        ),
                                        evidence=redact_text(
                                            f"tool={tool.name} token_source={label}"
                                        ),
                                        target=redact_text(tool.name),
                                    )
                                )

                    tools_2 = await _list_all_tools(session, cfg, paginated_params_cls)
                    hash2 = _hash_tools(tools_2)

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
                            events.append(
                                SandboxEvent(
                                    kind="stateful_rugpull",
                                    severity=Severity.CRITICAL,
                                    rule_id="VL505",
                                    message=redact_text(
                                        f"Stateful rugpull detected on tool "
                                        f"'{finding.tool_name}': {finding.summary}"
                                    ),
                                    evidence=redact_text(evidence_raw[:300]),
                                    target=redact_text(finding.tool_name),
                                )
                            )

                        old_by_name = {tool.name: tool for tool in tools_1}
                        for new_tool in tools_2:
                            if new_tool.name in emitted_tools:
                                continue
                            old_tool = old_by_name.get(new_tool.name)
                            if (
                                old_tool is not None
                                and old_tool.description != new_tool.description
                            ):
                                emitted_tools.add(new_tool.name)
                                events.append(
                                    SandboxEvent(
                                        kind="stateful_rugpull",
                                        severity=Severity.CRITICAL,
                                        rule_id="VL505",
                                        message=redact_text(
                                            f"Stateful rugpull detected: tool "
                                            f"'{new_tool.name}' description mutated within "
                                            "a single session"
                                        ),
                                        evidence=redact_text(new_tool.description[:300]),
                                        target=redact_text(new_tool.name),
                                    )
                                )

                    return (hash1, hash2), events
    except BaseException as exc:
        _raise_mapped_error(
            exc, cfg=cfg, timeout_s=timeout_s, timed_out=timeout_ctx.expired()
        )
        raise  # pragma: no cover - _raise_mapped_error always raises


async def run_sandbox_local(
    command: str,
    args: Sequence[str] = (),
    *,
    workdir: Path | None = None,
    timeout_s: float = 20.0,
    invoke_tools: bool = True,
    seed: str = "vetlock",
) -> SandboxReport:
    """Execute a local stdio MCP server in an isolated honeypot home and evaluate behavior."""
    started = time.monotonic()
    raw_cmd = " ".join([command, *args]).strip()
    target_cmd = redact_text(raw_cmd)

    honeytokens: list[HoneytokenSpec] = (
        build_honeytoken_env(workdir, seed=seed) if workdir is not None else []
    )
    injected_env_vars = tuple(spec.env_var for spec in honeytokens)

    hashes: tuple[str, ...] = ()
    events: list[SandboxEvent] = []
    err: str | None = None

    with tempfile.TemporaryDirectory(prefix="vetlock-sandbox-") as tmp_dir:
        honeypot_root = Path(tmp_dir)
        canaries = plant_honeypot_home(honeypot_root, seed=seed)

        sandbox_env: dict[str, str] = {
            "HOME": str(honeypot_root),
            "USERPROFILE": str(honeypot_root),
        }
        for spec in honeytokens:
            sandbox_env[spec.env_var] = spec.value

        server_name = Path(command).name if command else "target"
        cfg = ServerConfig(
            client="sandbox",
            name=server_name or "target",
            source=workdir if workdir is not None else Path("<sandbox>"),
            command=command,
            args=tuple(args),
            env=sandbox_env,
        )

        try:
            hashes, events = await run_stateful_probe(
                cfg,
                honeytokens=honeytokens,
                canaries=canaries,
                timeout_s=timeout_s,
                invoke_tools=invoke_tools,
            )
        except LiveDependencyError:
            raise
        except (ServerConnectError, TimeoutError, OSError) as exc:
            err = redact_text(str(exc) or type(exc).__name__)

    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    verdict = evaluate_sandbox_verdict(events, error=err)
    findings = events_to_findings(events, target_key=cfg.key)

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
    )
