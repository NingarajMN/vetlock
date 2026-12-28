from __future__ import annotations

import asyncio
import contextlib
import importlib
import importlib.util
import inspect
import os
import sys
import tempfile
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

from vetlock.models import PromptDef, ResourceDef, ServerConfig, ServerInspection, ToolDef
from vetlock.net_security import (
    DestinationBlockedError,
    DnsResolver,
    NetworkPolicy,
    make_httpx_ssrf_hook,
    validate_destination_url,
)
from vetlock.redaction import redact_text

__all__ = [
    "MAX_LIST_ITEMS",
    "MAX_LIST_PAGES",
    "LiveDependencyError",
    "ServerConnectError",
    "fetch_tools",
    "fetch_tools_with_info",
    "inspect_server",
    "is_live_available",
]

MAX_LIST_PAGES = 50
MAX_LIST_ITEMS = 2000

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
_BLOCKED_STDIO_ENV_VARS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "PYTHONBREAKPOINT",
        "NODE_OPTIONS",
        "NODE_PATH",
        "RUBYOPT",
        "RUBYLIB",
        "PERL5OPT",
        "PERL5LIB",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "CORECLR_PROFILER",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NPM_CONFIG_REGISTRY",
        "PIP_INDEX_URL",
        "UV_INDEX_URL",
        "NPM_CONFIG_SCRIPT_SHELL",
        "NPM_CONFIG_NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "WINDIR",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
    }
)
_BLOCKED_STDIO_ENV_PREFIXES: tuple[str, ...] = ("LD_", "DYLD_")


def _is_blocked_stdio_env(key: str) -> bool:
    upper = key.upper()
    return upper in _BLOCKED_STDIO_ENV_VARS or upper.startswith(_BLOCKED_STDIO_ENV_PREFIXES)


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
    safe_extra = {
        key: value
        for key, value in extra_env.items()
        if not _is_blocked_stdio_env(key) and not value.startswith("()")
    }
    return {**base_env, **safe_extra}


def _resolve_existing_file(raw: str, base_dirs: Sequence[Path]) -> str:
    """Resolve raw against base_dirs when it points to an existing relative file."""
    if not raw or raw.startswith("-"):
        return raw
    try:
        candidate = Path(raw)
        if candidate.is_absolute():
            return raw
        for base in base_dirs:
            resolved = base / candidate
            if resolved.is_file():
                return str(resolved.resolve())
    except (OSError, ValueError):
        return raw
    return raw


def _resolve_stdio_paths(cfg: ServerConfig) -> tuple[str, list[str]]:
    """Resolve relative script/binary paths before spawning in an isolated temp cwd."""
    if not cfg.command:
        raise ServerConnectError(f"Missing command for stdio server {cfg.key}")
    source_parent = cfg.source.parent
    cwd_path = Path.cwd()
    base_dirs = [source_parent]
    if cwd_path != source_parent:
        base_dirs.append(cwd_path)

    command = cfg.command
    if "/" in command or "\\" in command:
        command = _resolve_existing_file(command, base_dirs)
    args = [_resolve_existing_file(arg, base_dirs) for arg in cfg.args]
    return command, args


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


def _to_plain_dict(value: Any) -> dict[str, Any] | None:
    """Convert a Mapping or Pydantic-like model into a plain dict, or return None."""
    if value is None:
        return None
    if isinstance(value, Mapping):
        return dict(value)
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(exclude_none=True)
        if isinstance(dumped, Mapping):
            return dict(dumped)
    return None


def _is_method_not_found(exc: BaseException) -> bool:
    """Return True if exc indicates an optional MCP method is unsupported."""
    if isinstance(exc, BaseExceptionGroup):
        leaves = [
            leaf
            for leaf in _iter_leaf_exceptions(exc)
            if not isinstance(leaf, asyncio.CancelledError)
        ]
        return bool(leaves) and all(_is_method_not_found(leaf) for leaf in leaves)
    code = getattr(exc, "code", None)
    if code is None:
        code = getattr(getattr(exc, "error", None), "code", None)
    if code == -32601:
        return True
    msg = str(exc).lower()
    return "-32601" in msg or "method not found" in msg or "not implemented" in msg


async def _call_paginated(
    method: Any,
    cursor: str | None,
    paginated_params_cls: Any | None,
) -> Any:
    """Invoke an MCP list_* method across mcp 1.x (cursor=) and mcp 2.x (params=)."""
    try:
        sig = inspect.signature(method)
    except (TypeError, ValueError):
        sig = None

    if sig is not None:
        params = sig.parameters
        has_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
        if "params" in params and "cursor" not in params:
            if cursor is None:
                return await method(params=None)
            if paginated_params_cls is not None:
                return await method(params=paginated_params_cls(cursor=cursor))
            return await method(params={"cursor": cursor})
        if "cursor" not in params and not has_var_kw:
            if cursor is None:
                return await method()
            return await method(cursor)

    return await method(cursor=cursor)


async def _paginate_list(
    session: Any,
    method_name: str,
    items_attrs: tuple[str, ...],
    paginated_params_cls: Any | None,
    *,
    label: str,
    partial_errors: list[str],
) -> list[Any]:
    """Paginate through an MCP list_* RPC with page, item, and repeat-cursor guards."""
    method = getattr(session, method_name)
    collected: list[Any] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    pages = 0

    while True:
        pages += 1
        result = await _call_paginated(method, cursor, paginated_params_cls)
        raw_items: Any = None
        for attr in items_attrs:
            candidate = getattr(result, attr, None)
            if candidate is not None:
                raw_items = candidate
                break
        hit_item_cap = False
        for item in raw_items or ():
            if len(collected) >= MAX_LIST_ITEMS:
                partial_errors.append(
                    redact_text(f"{label} truncated after {MAX_LIST_ITEMS} items")
                )
                hit_item_cap = True
                break
            collected.append(item)
        if hit_item_cap:
            break

        next_cursor = getattr(result, "nextCursor", None)
        if next_cursor is None:
            next_cursor = getattr(result, "next_cursor", None)
        if not next_cursor or not isinstance(next_cursor, str):
            break
        if next_cursor in seen_cursors:
            partial_errors.append(
                redact_text(f"{label} stopped on repeated pagination cursor")
            )
            break
        if pages >= MAX_LIST_PAGES:
            partial_errors.append(
                redact_text(f"{label} truncated after {MAX_LIST_PAGES} pages")
            )
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor

    return collected


def _extract_server_version(init_result: Any) -> str | None:
    """Extract a non-empty advertised serverInfo.version string from InitializeResult."""
    raw_version = getattr(getattr(init_result, "serverInfo", None), "version", None)
    if isinstance(raw_version, str) and raw_version.strip():
        return raw_version
    return None


def _extract_init_metadata(
    init_result: Any,
) -> tuple[str | None, str | None, str | None, dict[str, Any]]:
    """Extract (server_version, instructions, protocol_version, capabilities)."""
    server_version = _extract_server_version(init_result)
    raw_instructions = getattr(init_result, "instructions", None)
    instructions = (
        raw_instructions
        if isinstance(raw_instructions, str) and raw_instructions.strip()
        else None
    )
    raw_protocol = getattr(init_result, "protocolVersion", None)
    if raw_protocol is None:
        raw_protocol = getattr(init_result, "protocol_version", None)
    protocol_version = (
        raw_protocol if isinstance(raw_protocol, str) and raw_protocol.strip() else None
    )
    capabilities = _to_plain_dict(getattr(init_result, "capabilities", None)) or {}
    return server_version, instructions, protocol_version, capabilities


def _parse_tool(item: Any, cfg: ServerConfig) -> ToolDef:
    """Convert an MCP Tool object into a VetLock ToolDef."""
    name = str(getattr(item, "name", ""))
    raw_desc = getattr(item, "description", None)
    description = str(raw_desc) if raw_desc is not None else ""
    raw_schema = getattr(item, "inputSchema", None)
    if raw_schema is None:
        raw_schema = getattr(item, "input_schema", None)
    input_schema = dict(raw_schema) if isinstance(raw_schema, Mapping) else {}

    raw_title = getattr(item, "title", None)
    title = raw_title if isinstance(raw_title, str) and raw_title else None

    raw_output_schema = getattr(item, "outputSchema", None)
    if raw_output_schema is None:
        raw_output_schema = getattr(item, "output_schema", None)
    output_schema = (
        dict(raw_output_schema) if isinstance(raw_output_schema, Mapping) else None
    )

    annotations = _to_plain_dict(getattr(item, "annotations", None))

    return ToolDef(
        server_key=cfg.key,
        name=name,
        description=description,
        input_schema=input_schema,
        source=cfg.source,
        title=title,
        output_schema=output_schema,
        annotations=annotations,
    )


def _parse_prompt(item: Any, cfg: ServerConfig) -> PromptDef:
    """Convert an MCP Prompt object into a VetLock PromptDef."""
    name = str(getattr(item, "name", ""))
    raw_desc = getattr(item, "description", None)
    description = str(raw_desc) if raw_desc is not None else ""
    raw_args = getattr(item, "arguments", None) or ()
    arguments: list[dict[str, Any]] = []
    for arg in raw_args:
        dumped = _to_plain_dict(arg)
        if dumped is not None:
            arguments.append(dumped)
    return PromptDef(
        server_key=cfg.key,
        name=name,
        description=description,
        arguments=tuple(arguments),
        source=cfg.source,
    )


def _parse_resource(item: Any, cfg: ServerConfig, *, is_template: bool) -> ResourceDef:
    """Convert an MCP Resource or ResourceTemplate object into a VetLock ResourceDef."""
    raw_uri = getattr(item, "uriTemplate" if is_template else "uri", None)
    if raw_uri is None and is_template:
        raw_uri = getattr(item, "uri_template", None)
    if raw_uri is None:
        raw_uri = getattr(item, "uri", None)
    uri = str(raw_uri) if raw_uri is not None else ""
    name = str(getattr(item, "name", ""))
    raw_desc = getattr(item, "description", None)
    description = str(raw_desc) if raw_desc is not None else ""
    raw_mime = getattr(item, "mimeType", None)
    if raw_mime is None:
        raw_mime = getattr(item, "mime_type", None)
    mime_type = raw_mime if isinstance(raw_mime, str) and raw_mime else None
    return ResourceDef(
        server_key=cfg.key,
        uri=uri,
        name=name,
        description=description,
        mime_type=mime_type,
        is_template=is_template,
        source=cfg.source,
    )


async def _collect_optional_primitive(
    session: Any,
    method_name: str,
    items_attrs: tuple[str, ...],
    paginated_params_cls: Any | None,
    *,
    label: str,
    partial_errors: list[str],
) -> list[Any]:
    """Query an optional MCP primitive, isolating errors and ignoring Method Not Found."""
    if not callable(getattr(session, method_name, None)):
        return []
    try:
        return await _paginate_list(
            session,
            method_name,
            items_attrs,
            paginated_params_cls,
            label=label,
            partial_errors=partial_errors,
        )
    except (KeyboardInterrupt, SystemExit, asyncio.CancelledError, TimeoutError):
        raise
    except Exception as exc:
        if not _is_method_not_found(exc):
            detail = str(exc) or type(exc).__name__
            partial_errors.append(redact_text(f"{label} failed: {detail}"))
        return []


async def _collect_tools(
    session: Any,
    cfg: ServerConfig,
    paginated_params_cls: Any | None = None,
) -> tuple[list[ToolDef], str | None]:
    """Initialize an MCP ClientSession and paginate through ``tools/list``."""
    init_result = await session.initialize()
    server_version = _extract_server_version(init_result)
    partial_errors: list[str] = []
    raw_tools = await _paginate_list(
        session,
        "list_tools",
        ("tools",),
        paginated_params_cls,
        label="tools/list",
        partial_errors=partial_errors,
    )
    tools = [_parse_tool(item, cfg) for item in raw_tools]
    return tools, server_version


async def _collect_inspection(
    session: Any,
    cfg: ServerConfig,
    paginated_params_cls: Any | None = None,
) -> ServerInspection:
    """Initialize an MCP ClientSession and collect tools, prompts, resources, and metadata."""
    init_result = await session.initialize()
    server_version, instructions, protocol_version, capabilities = _extract_init_metadata(
        init_result
    )
    partial_errors: list[str] = []

    raw_tools = await _paginate_list(
        session,
        "list_tools",
        ("tools",),
        paginated_params_cls,
        label="tools/list",
        partial_errors=partial_errors,
    )
    tools = tuple(_parse_tool(item, cfg) for item in raw_tools)

    should_query_prompts = (
        cfg.transport != "http" or not capabilities or capabilities.get("prompts") is not None
    )
    should_query_resources = (
        cfg.transport != "http" or not capabilities or capabilities.get("resources") is not None
    )

    prompts: list[PromptDef] = []
    if should_query_prompts:
        raw_prompts = await _collect_optional_primitive(
            session,
            "list_prompts",
            ("prompts",),
            paginated_params_cls,
            label="prompts/list",
            partial_errors=partial_errors,
        )
        prompts = [_parse_prompt(item, cfg) for item in raw_prompts]

    resources: list[ResourceDef] = []
    if should_query_resources:
        raw_resources = await _collect_optional_primitive(
            session,
            "list_resources",
            ("resources",),
            paginated_params_cls,
            label="resources/list",
            partial_errors=partial_errors,
        )
        resources.extend(_parse_resource(item, cfg, is_template=False) for item in raw_resources)

        raw_templates = await _collect_optional_primitive(
            session,
            "list_resource_templates",
            ("resourceTemplates", "resource_templates"),
            paginated_params_cls,
            label="resources/templates/list",
            partial_errors=partial_errors,
        )
        resources.extend(_parse_resource(item, cfg, is_template=True) for item in raw_templates)

    return ServerInspection(
        server_key=cfg.key,
        tools=tools,
        prompts=tuple(prompts),
        resources=tuple(resources),
        instructions=instructions,
        server_version=server_version,
        protocol_version=protocol_version,
        capabilities=capabilities,
        partial_errors=tuple(partial_errors),
    )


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


def _build_http_client_kwargs(
    factory: Any,
    headers: dict[str, str] | None,
    ssrf_hook: Callable[[Any], Awaitable[None]],
) -> dict[str, Any]:
    """Build kwargs for httpx.AsyncClient / create_mcp_http_client without unsupported params."""
    kwargs: dict[str, Any] = {"headers": headers}
    try:
        params = inspect.signature(factory).parameters
    except (TypeError, ValueError):
        return kwargs
    has_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    if has_var_kw or "follow_redirects" in params:
        kwargs["follow_redirects"] = False
    if has_var_kw or "event_hooks" in params:
        kwargs["event_hooks"] = {"request": [ssrf_hook]}
    return kwargs


def _harden_http_client(
    http_client: Any,
    ssrf_hook: Callable[[Any], Awaitable[None]],
    cfg: ServerConfig,
) -> None:
    """Enforce follow_redirects=False and SSRF request hook on an HTTP client, fail closed."""
    error_msg = f"Failed to enforce HTTP SSRF/redirect hardening for {cfg.key}"
    try:
        if getattr(http_client, "follow_redirects", None) is not False and hasattr(
            http_client, "follow_redirects"
        ):
            http_client.follow_redirects = False
        existing_hooks = getattr(http_client, "event_hooks", None)
        if isinstance(existing_hooks, Mapping):
            request_hooks = list(existing_hooks.get("request", ()))
            if ssrf_hook not in request_hooks:
                request_hooks.append(ssrf_hook)
                http_client.event_hooks = {**existing_hooks, "request": request_hooks}
    except (AttributeError, TypeError) as exc:
        raise ServerConnectError(error_msg) from exc

    hooks_after = getattr(http_client, "event_hooks", None)
    request_hooks_after = (
        hooks_after.get("request", ()) if isinstance(hooks_after, Mapping) else ()
    )
    if (
        getattr(http_client, "follow_redirects", True) is not False
        or not isinstance(request_hooks_after, Sequence)
        or isinstance(request_hooks_after, (str, bytes))
        or ssrf_hook not in request_hooks_after
    ):
        raise ServerConnectError(error_msg)


async def _run_with_session[T](
    cfg: ServerConfig,
    timeout_s: float,
    *,
    network_policy: NetworkPolicy,
    allow_http: bool,
    resolver: DnsResolver | None,
    cwd: Path | None,
    collector: Callable[[Any, ServerConfig, Any | None], Awaitable[T]],
) -> T:
    """Open a hardened HTTP or stdio MCP ClientSession and run ``collector``."""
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
    raw_url: str | None = None

    if transport == "http":
        if not cfg.url:
            raise ServerConnectError(f"Missing URL for HTTP server {cfg.key}")
        raw_url = cfg.url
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
                if not raw_url:
                    raise ServerConnectError(f"Missing URL for HTTP server {cfg.key}")
                try:
                    validated_dest = await asyncio.to_thread(
                        validate_destination_url,
                        raw_url,
                        policy=network_policy,
                        allow_http=allow_http,
                        resolve_dns=True,
                        resolver=resolver,
                    )
                except DestinationBlockedError as exc:
                    raise ServerConnectError(f"Blocked HTTP server {cfg.key}: {exc}") from exc
                target_url = validated_dest.url
                request_headers = dict(cfg.headers) if cfg.headers else None
                ssrf_hook = make_httpx_ssrf_hook(
                    policy=network_policy,
                    allow_http=allow_http,
                    resolver=resolver,
                )
                if streamable_http_client is not None:
                    if create_mcp_http_client is not None:
                        client_kwargs = _build_http_client_kwargs(
                            create_mcp_http_client, request_headers, ssrf_hook
                        )
                        http_client_cm = create_mcp_http_client(**client_kwargs)
                    else:
                        http_client_cm = async_client_cls(
                            headers=request_headers,
                            follow_redirects=False,
                            event_hooks={"request": [ssrf_hook]},
                        )
                    async with http_client_cm as http_client:
                        _harden_http_client(http_client, ssrf_hook, cfg)
                        async with streamable_http_client(
                            target_url, http_client=http_client
                        ) as streams:
                            read_stream, write_stream = streams[0], streams[1]
                            async with client_session_cls(read_stream, write_stream) as session:
                                return await collector(session, cfg, paginated_params_cls)
                else:
                    legacy_params: Mapping[str, inspect.Parameter]
                    try:
                        legacy_params = inspect.signature(streamablehttp_client).parameters
                    except (TypeError, ValueError):
                        legacy_params = {}
                    if "httpx_client_factory" not in legacy_params:
                        raise ServerConnectError(
                            "Refusing unhardened streamablehttp_client fallback for "
                            f"{cfg.key} (cannot disable redirects or attach SSRF hook)"
                        )
                    if async_client_cls is None:
                        async_client_cls = _import_http_client_cls()

                    def _httpx_client_factory(
                        headers: dict[str, str] | None = None,
                        timeout: Any = None,
                        auth: Any = None,
                    ) -> Any:
                        factory_headers = (
                            dict(headers) if headers is not None else request_headers
                        )
                        factory_kwargs: dict[str, Any] = {
                            "headers": factory_headers,
                            "follow_redirects": False,
                            "event_hooks": {"request": [ssrf_hook]},
                        }
                        if timeout is not None:
                            factory_kwargs["timeout"] = timeout
                        if auth is not None:
                            factory_kwargs["auth"] = auth
                        client = async_client_cls(**factory_kwargs)
                        _harden_http_client(client, ssrf_hook, cfg)
                        return client

                    async with streamablehttp_client(
                        target_url,
                        headers=request_headers,
                        httpx_client_factory=_httpx_client_factory,
                    ) as streams:
                        read_stream, write_stream = streams[0], streams[1]
                        async with client_session_cls(read_stream, write_stream) as session:
                            return await collector(session, cfg, paginated_params_cls)

            with contextlib.ExitStack() as stack:
                if cwd is None:
                    tmp_cwd = stack.enter_context(
                        tempfile.TemporaryDirectory(
                            prefix="vetlock-mcp-cwd-",
                            ignore_cleanup_errors=True,
                        )
                    )
                    effective_cwd: Path | str = tmp_cwd
                    command, args = _resolve_stdio_paths(cfg)
                else:
                    if not cfg.command:
                        raise ServerConnectError(f"Missing command for stdio server {cfg.key}")
                    effective_cwd = cwd
                    command = cfg.command
                    args = list(cfg.args)
                params = stdio_params_cls(
                    command=command,
                    args=args,
                    env=_build_stdio_env(stdio_mod, cfg.env),
                    cwd=effective_cwd,
                )
                devnull = stack.enter_context(open(os.devnull, "w", encoding="utf-8"))
                async with stdio_client(params, errlog=devnull) as streams:
                    read_stream, write_stream = streams[0], streams[1]
                    async with client_session_cls(read_stream, write_stream) as session:
                        return await collector(session, cfg, paginated_params_cls)
    except BaseException as exc:
        _raise_mapped_error(
            exc, cfg=cfg, timeout_s=timeout_s, timed_out=timeout_ctx.expired()
        )
        raise  # pragma: no cover - _raise_mapped_error always raises


async def inspect_server(
    cfg: ServerConfig,
    timeout_s: float = 15.0,
    *,
    network_policy: NetworkPolicy = "local_approved",
    allow_http: bool = True,
    resolver: DnsResolver | None = None,
    cwd: Path | None = None,
) -> ServerInspection:
    """Connect to an MCP server and collect tools, prompts, resources, and init metadata."""
    return await _run_with_session(
        cfg,
        timeout_s,
        network_policy=network_policy,
        allow_http=allow_http,
        resolver=resolver,
        cwd=cwd,
        collector=_collect_inspection,
    )


async def fetch_tools_with_info(
    cfg: ServerConfig,
    timeout_s: float = 15.0,
    *,
    network_policy: NetworkPolicy = "local_approved",
    allow_http: bool = True,
    resolver: DnsResolver | None = None,
    cwd: Path | None = None,
) -> tuple[list[ToolDef], str | None]:
    """Connect to an MCP server and return ``(tools, serverInfo.version)``."""
    return await _run_with_session(
        cfg,
        timeout_s,
        network_policy=network_policy,
        allow_http=allow_http,
        resolver=resolver,
        cwd=cwd,
        collector=_collect_tools,
    )


async def fetch_tools(
    cfg: ServerConfig,
    timeout_s: float = 15.0,
    *,
    network_policy: NetworkPolicy = "local_approved",
    allow_http: bool = True,
    resolver: DnsResolver | None = None,
    cwd: Path | None = None,
) -> list[ToolDef]:
    """Explicitly connect to a configured MCP server and return its advertised tools."""
    tools, _ = await fetch_tools_with_info(
        cfg,
        timeout_s=timeout_s,
        network_policy=network_policy,
        allow_http=allow_http,
        resolver=resolver,
        cwd=cwd,
    )
    return tools
