from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import os
import sys
from collections.abc import Mapping
from types import ModuleType
from typing import Any

from vetlock.models import ServerConfig, ToolDef
from vetlock.redaction import redact_text

__all__ = [
    "LiveDependencyError",
    "ServerConnectError",
    "fetch_tools",
    "fetch_tools_with_info",
    "is_live_available",
]

_DEFAULT_LIVE_ERROR_MSG = (
    "Live MCP inspection requires the [live] extra: pip install vetlock[live]"
)
_SAFE_FALLBACK_ENV_VARS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PATHEXT",
    "WINDIR",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TERM",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)


def _build_stdio_env(stdio_mod: ModuleType, extra_env: Mapping[str, str]) -> dict[str, str]:
    """Build a minimal safe stdio subprocess environment merged with explicit cfg.env."""
    get_default_env = getattr(stdio_mod, "get_default_environment", None)
    if callable(get_default_env):
        raw_base = get_default_env()
        base_env = dict(raw_base) if isinstance(raw_base, Mapping) else {}
    else:
        base_env = {}
        for key in _SAFE_FALLBACK_ENV_VARS:
            value = os.environ.get(key)
            if value is not None and not value.startswith("()"):
                base_env[key] = value
    return {**base_env, **extra_env}


class LiveDependencyError(RuntimeError):
    """Raised when live MCP inspection is requested without the [live] extra."""

    def __init__(self, message: str = _DEFAULT_LIVE_ERROR_MSG) -> None:
        super().__init__(message)


class ServerConnectError(Exception):
    """Raised when connecting to or querying a live MCP server fails."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))


def is_live_available() -> bool:
    """Return True when the optional ``mcp`` package can be imported."""
    if "mcp" in sys.modules:
        return sys.modules["mcp"] is not None
    try:
        return importlib.util.find_spec("mcp") is not None
    except (ImportError, ValueError):
        return False


def _require_attr(module: ModuleType, attr: str) -> Any:
    """Fetch a required attribute from a dynamically imported module."""
    try:
        return getattr(module, attr)
    except AttributeError as exc:
        raise ImportError(f"cannot import name {attr!r} from {module.__name__!r}") from exc


def _import_http_client_cls() -> Any:
    """Import ``AsyncClient`` from ``httpx`` or ``httpx2`` (used by mcp 2.x)."""
    for mod_name in ("httpx", "httpx2"):
        try:
            http_mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        async_client_cls = getattr(http_mod, "AsyncClient", None)
        if async_client_cls is not None:
            return async_client_cls
    raise LiveDependencyError()


def _iter_leaf_exceptions(exc: BaseException) -> list[BaseException]:
    """Flatten nested BaseExceptionGroup instances into leaf exceptions in order."""
    leaves: list[BaseException] = []
    stack: list[BaseException] = [exc]
    while stack:
        current = stack.pop()
        if isinstance(current, BaseExceptionGroup):
            stack.extend(reversed(current.exceptions))
        else:
            leaves.append(current)
    return leaves


async def _list_tools_page(
    session: Any,
    cursor: str | None,
    paginated_params_cls: Any | None,
) -> Any:
    """Invoke ``session.list_tools`` across both mcp 1.x (cursor=) and mcp 2.x (params=)."""
    try:
        sig = inspect.signature(session.list_tools)
    except (TypeError, ValueError):
        sig = None

    if sig is not None and "params" in sig.parameters and "cursor" not in sig.parameters:
        if cursor is None:
            return await session.list_tools(params=None)
        if paginated_params_cls is not None:
            return await session.list_tools(params=paginated_params_cls(cursor=cursor))
        return await session.list_tools(params={"cursor": cursor})

    return await session.list_tools(cursor=cursor)


def _extract_server_version(init_result: Any) -> str | None:
    """Extract a non-empty advertised serverInfo.version string from InitializeResult."""
    raw_version = getattr(getattr(init_result, "serverInfo", None), "version", None)
    if isinstance(raw_version, str) and raw_version.strip():
        return raw_version
    return None


async def _collect_tools(
    session: Any,
    cfg: ServerConfig,
    paginated_params_cls: Any | None = None,
) -> tuple[list[ToolDef], str | None]:
    """Initialize an MCP ClientSession and paginate through ``tools/list``."""
    init_result = await session.initialize()
    server_version = _extract_server_version(init_result)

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

    return tools, server_version


def _target_description(cfg: ServerConfig) -> str:
    """Return a non-empty command or URL string describing the target endpoint."""
    raw = cfg.url if cfg.transport == "http" else cfg.command
    return raw or "<unconfigured>"


def _raise_mapped_error(
    exc: BaseException,
    *,
    cfg: ServerConfig,
    timeout_s: float,
    timed_out: bool,
) -> None:
    """Unwrap BaseExceptionGroup and translate transport/timeout failures."""
    target_desc = _target_description(cfg)
    if isinstance(exc, (KeyboardInterrupt, SystemExit)):
        raise exc
    if isinstance(exc, TimeoutError) or timed_out:
        raise ServerConnectError(
            f"Failed to connect to {cfg.key} ({target_desc}): timeout after {timeout_s:g}s"
        ) from exc
    if isinstance(exc, (LiveDependencyError, ServerConnectError, asyncio.CancelledError)):
        raise exc

    if isinstance(exc, BaseExceptionGroup):
        leaves = _iter_leaf_exceptions(exc)
        for leaf in leaves:
            if isinstance(leaf, (KeyboardInterrupt, SystemExit)):
                raise leaf
        if any(isinstance(leaf, TimeoutError) for leaf in leaves):
            raise ServerConnectError(
                f"Failed to connect to {cfg.key} ({target_desc}): timeout after {timeout_s:g}s"
            ) from exc
        for leaf in leaves:
            if isinstance(leaf, LiveDependencyError):
                raise leaf from exc
        for leaf in leaves:
            if isinstance(leaf, ServerConnectError):
                raise leaf from exc
        non_cancel = [leaf for leaf in leaves if not isinstance(leaf, asyncio.CancelledError)]
        if not non_cancel:
            raise leaves[0] if leaves else exc
        first = non_cancel[0]
        detail = str(first) or type(first).__name__
        raise ServerConnectError(
            f"Failed to connect to {cfg.key} ({target_desc}): {detail}"
        ) from exc

    detail = str(exc) or type(exc).__name__
    raise ServerConnectError(
        f"Failed to connect to {cfg.key} ({target_desc}): {detail}"
    ) from exc


async def fetch_tools_with_info(
    cfg: ServerConfig,
    timeout_s: float = 15.0,
) -> tuple[list[ToolDef], str | None]:
    """Connect to an MCP server and return ``(tools, serverInfo.version)``."""
    if not is_live_available():
        raise LiveDependencyError()

    try:
        mcp_mod = importlib.import_module("mcp")
        stdio_mod = importlib.import_module("mcp.client.stdio")
        streamable_http_mod = importlib.import_module("mcp.client.streamable_http")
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

    transport = cfg.transport
    streamable_http_client: Any = None
    streamablehttp_client: Any = None
    create_mcp_http_client: Any = None
    async_client_cls: Any = None

    if transport == "http":
        if not cfg.url:
            raise ServerConnectError(f"Missing URL for HTTP server {cfg.key}")
        streamable_http_client = getattr(streamable_http_mod, "streamable_http_client", None)
        if streamable_http_client is not None:
            create_mcp_http_client = getattr(streamable_http_mod, "create_mcp_http_client", None)
            if create_mcp_http_client is None:
                async_client_cls = _import_http_client_cls()
        else:
            streamablehttp_client = getattr(streamable_http_mod, "streamablehttp_client", None)
            if streamablehttp_client is None:
                raise ServerConnectError(
                    f"Unsupported mcp.client.streamable_http API for {cfg.key}"
                )
    else:
        if not cfg.command:
            raise ServerConnectError(f"Missing command for stdio server {cfg.key}")

    timeout_ctx = asyncio.timeout(timeout_s)
    try:
        async with timeout_ctx:
            if transport == "http":
                headers = dict(cfg.headers) if cfg.headers else None
                if streamable_http_client is not None:
                    http_client_cm = (
                        create_mcp_http_client(headers=headers)
                        if create_mcp_http_client is not None
                        else async_client_cls(headers=headers)
                    )
                    async with (
                        http_client_cm as http_client,
                        streamable_http_client(cfg.url, http_client=http_client) as streams,
                    ):
                        read_stream, write_stream = streams[0], streams[1]
                        async with client_session_cls(read_stream, write_stream) as session:
                            return await _collect_tools(
                                session, cfg, paginated_params_cls
                            )
                else:
                    async with streamablehttp_client(cfg.url, headers=headers) as streams:
                        read_stream, write_stream = streams[0], streams[1]
                        async with client_session_cls(read_stream, write_stream) as session:
                            return await _collect_tools(
                                session, cfg, paginated_params_cls
                            )

            params = stdio_params_cls(
                command=cfg.command,
                args=list(cfg.args),
                env=_build_stdio_env(stdio_mod, cfg.env),
            )
            with open(os.devnull, "w", encoding="utf-8") as devnull:
                async with stdio_client(params, errlog=devnull) as streams:
                    read_stream, write_stream = streams[0], streams[1]
                    async with client_session_cls(read_stream, write_stream) as session:
                        return await _collect_tools(session, cfg, paginated_params_cls)
    except BaseException as exc:
        _raise_mapped_error(
            exc, cfg=cfg, timeout_s=timeout_s, timed_out=timeout_ctx.expired()
        )
        raise  # pragma: no cover - _raise_mapped_error always raises


async def fetch_tools(cfg: ServerConfig, timeout_s: float = 15.0) -> list[ToolDef]:
    """Explicitly connect to a configured MCP server and return its advertised tools."""
    tools, _ = await fetch_tools_with_info(cfg, timeout_s=timeout_s)
    return tools
