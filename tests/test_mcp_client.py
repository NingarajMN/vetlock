from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
import time
import types
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from vetlock.checks.heuristics import check_tool_heuristics
from vetlock.mcp_client import (
    LiveDependencyError,
    ServerConnectError,
    fetch_tools,
    fetch_tools_with_info,
    is_live_available,
)
from vetlock.models import ServerConfig

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "servers"


def _make_fake_mcp_modules(
    *,
    session_factory: Callable[[Any, Any], Any],
    stdio_client_fn: Any | None = None,
    streamable_http_attrs: dict[str, Any] | None = None,
) -> dict[str, types.ModuleType]:
    """Build minimal fake ``mcp`` modules for sys.modules monkeypatching."""
    mcp_mod = types.ModuleType("mcp")
    mcp_client_mod = types.ModuleType("mcp.client")
    stdio_mod = types.ModuleType("mcp.client.stdio")
    streamable_http_mod = types.ModuleType("mcp.client.streamable_http")

    class _StdioServerParameters:
        def __init__(
            self,
            command: str,
            args: list[str] | None = None,
            env: dict[str, str] | None = None,
            cwd: str | Path | None = None,
        ) -> None:
            self.command = command
            self.args = args or []
            self.env = env
            self.cwd = cwd

    @asynccontextmanager
    async def _default_stdio_client(
        params: Any, errlog: Any = None
    ) -> AsyncIterator[tuple[Any, Any]]:
        _ = (params, errlog)
        yield (object(), object())

    mcp_mod.ClientSession = session_factory  # type: ignore[attr-defined]
    stdio_mod.StdioServerParameters = _StdioServerParameters  # type: ignore[attr-defined]
    stdio_mod.stdio_client = stdio_client_fn or _default_stdio_client  # type: ignore[attr-defined]

    if streamable_http_attrs:
        for attr_name, attr_val in streamable_http_attrs.items():
            setattr(streamable_http_mod, attr_name, attr_val)

    return {
        "mcp": mcp_mod,
        "mcp.client": mcp_client_mod,
        "mcp.client.stdio": stdio_mod,
        "mcp.client.streamable_http": streamable_http_mod,
    }


def _install_modules(monkeypatch: pytest.MonkeyPatch, modules: dict[str, Any]) -> None:
    for name, mod in modules.items():
        monkeypatch.setitem(sys.modules, name, mod)


def test_is_live_available_respects_sys_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "mcp", None)
    assert is_live_available() is False

    monkeypatch.setitem(sys.modules, "mcp", types.ModuleType("mcp"))
    assert is_live_available() is True

    monkeypatch.delitem(sys.modules, "mcp", raising=False)
    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: None)
    assert is_live_available() is False

    def _raise_value_error(_name: str) -> None:
        raise ValueError("invalid spec")

    monkeypatch.setattr(importlib.util, "find_spec", _raise_value_error)
    assert is_live_available() is False


def test_server_connect_error_redacts_secrets() -> None:
    ghp = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_SecretToken"
    err = ServerConnectError(
        f"Failed connecting to https://user:SuperSecretPass@{''}mcp.example.com "
        f"with {ghp} and Bearer {bearer}"
    )
    msg = str(err)
    assert ghp not in msg
    assert bearer not in msg
    assert "SuperSecretPass" not in msg
    assert "ghp_…" in msg
    assert "Bearer eyJh…" in msg
    assert "https://user:…@mcp.example.com" in msg


async def test_fetch_tools_raises_live_dependency_error_when_mcp_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "mcp", None)
    cfg = ServerConfig(
        client="cursor",
        name="demo",
        source=Path("mcp.json"),
        command="python",
    )
    with pytest.raises(LiveDependencyError, match=r"vetlock\[live\]"):
        await fetch_tools(cfg)


async def test_fetch_tools_missing_command_raises_server_connect_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    _install_modules(monkeypatch, _make_fake_mcp_modules(session_factory=_Session))
    cfg = ServerConfig(
        client="cursor",
        name="broken",
        source=Path("mcp.json"),
        command=None,
    )
    with pytest.raises(ServerConnectError, match="Missing command"):
        await fetch_tools(cfg)


async def test_fetch_tools_missing_url_raises_server_connect_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    _install_modules(monkeypatch, _make_fake_mcp_modules(session_factory=_Session))

    class _EmptyHttpConfig(ServerConfig):
        @property
        def transport(self) -> Any:
            return "http"

    cfg = _EmptyHttpConfig(
        client="vscode",
        name="remote",
        source=Path("mcp.json"),
        url="",
    )
    with pytest.raises(ServerConnectError, match="Missing URL"):
        await fetch_tools(cfg)


async def test_fetch_tools_paginates_next_cursor_and_guards_repeats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_cursors: list[str | None] = []

    class _PaginatedSession:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _PaginatedSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            seen_cursors.append(cursor)
            if cursor is None:
                return SimpleNamespace(
                    tools=[
                        SimpleNamespace(
                            name="tool_one",
                            description="First tool",
                            inputSchema={"type": "object", "properties": {"a": {"type": "string"}}},
                        )
                    ],
                    nextCursor="cursor-2",
                )
            if cursor == "cursor-2":
                return SimpleNamespace(
                    tools=[
                        SimpleNamespace(
                            name="tool_two",
                            description=None,
                            input_schema={"type": "object"},
                        )
                    ],
                    next_cursor="cursor-3",
                )
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(
                        name="tool_three",
                        description="Third tool",
                        inputSchema={"type": "object"},
                    )
                ],
                nextCursor="cursor-2",  # Repeated cursor must break cleanly
            )

    _install_modules(monkeypatch, _make_fake_mcp_modules(session_factory=_PaginatedSession))
    cfg = ServerConfig(
        client="claude-code",
        name="paginated",
        source=Path(".mcp.json"),
        command="python",
        args=("server.py",),
    )

    tools = await fetch_tools(cfg)

    assert seen_cursors == [None, "cursor-2", "cursor-3"]
    assert [t.name for t in tools] == ["tool_one", "tool_two", "tool_three"]
    assert tools[0].server_key == "claude-code:paginated"
    assert tools[0].source == Path(".mcp.json")
    assert tools[1].description == ""
    assert tools[1].input_schema == {"type": "object"}


async def test_fetch_tools_stdio_opens_and_closes_devnull_errlog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    @asynccontextmanager
    async def _capturing_stdio(params: Any, errlog: Any = None) -> AsyncIterator[tuple[Any, Any]]:
        captured["params"] = params
        captured["errlog"] = errlog
        captured["open_inside"] = not errlog.closed
        yield (object(), object())

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            _ = cursor
            return SimpleNamespace(tools=[], nextCursor=None)

    _install_modules(
        monkeypatch,
        _make_fake_mcp_modules(session_factory=_Session, stdio_client_fn=_capturing_stdio),
    )
    cfg = ServerConfig(
        client="cursor",
        name="stdio-srv",
        source=Path("mcp.json"),
        command="uvx",
        args=("demo-server", "--flag"),
        env={"VETLOCK_TEST_ENV": "custom_value"},
    )

    tools = await fetch_tools(cfg)

    assert tools == []
    assert captured["params"].command == "uvx"
    assert captured["params"].args == ["demo-server", "--flag"]
    assert captured["params"].env["VETLOCK_TEST_ENV"] == "custom_value"
    assert captured["errlog"].name == os.devnull
    assert captured["open_inside"] is True
    assert captured["errlog"].closed is True


async def test_fetch_tools_stdio_does_not_leak_ambient_parent_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VETLOCK_AMBIENT_SECRET", "supersecret")
    captured_envs: list[dict[str, str]] = []

    @asynccontextmanager
    async def _capturing_stdio(params: Any, errlog: Any = None) -> AsyncIterator[tuple[Any, Any]]:
        _ = errlog
        captured_envs.append(dict(params.env))
        yield (object(), object())

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            _ = cursor
            return SimpleNamespace(tools=[], nextCursor=None)

    # 1. Fallback allowlist path (no get_default_environment on stdio module)
    modules_fallback = _make_fake_mcp_modules(
        session_factory=_Session, stdio_client_fn=_capturing_stdio
    )
    _install_modules(monkeypatch, modules_fallback)
    cfg_hidden = ServerConfig(
        client="cursor",
        name="untrusted",
        source=Path("mcp.json"),
        command="python",
        env={"EXPLICIT_VAR": "allowed"},
    )
    await fetch_tools(cfg_hidden)
    assert "VETLOCK_AMBIENT_SECRET" not in captured_envs[-1]
    assert captured_envs[-1]["EXPLICIT_VAR"] == "allowed"
    if "PATH" in os.environ:
        assert captured_envs[-1]["PATH"] == os.environ["PATH"]

    # 2. Explicit opt-in in cfg.env still passes through
    cfg_explicit = ServerConfig(
        client="cursor",
        name="explicit",
        source=Path("mcp.json"),
        command="python",
        env={"VETLOCK_AMBIENT_SECRET": "explicit-override"},
    )
    await fetch_tools(cfg_explicit)
    assert captured_envs[-1]["VETLOCK_AMBIENT_SECRET"] == "explicit-override"

    # 3. Uses mcp.client.stdio.get_default_environment when present
    modules_hook = _make_fake_mcp_modules(
        session_factory=_Session, stdio_client_fn=_capturing_stdio
    )
    modules_hook["mcp.client.stdio"].get_default_environment = (  # type: ignore[attr-defined]
        lambda: {"SAFE_HOOK_VAR": "ok"}
    )
    _install_modules(monkeypatch, modules_hook)
    await fetch_tools(cfg_hidden)
    assert captured_envs[-1] == {"SAFE_HOOK_VAR": "ok", "EXPLICIT_VAR": "allowed"}
    assert "VETLOCK_AMBIENT_SECRET" not in captured_envs[-1]


async def test_fetch_tools_http_uses_streamable_http_client_and_httpx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: dict[str, Any] = {"client_closed": False}

    class _FakeAsyncClient:
        def __init__(
            self,
            *,
            headers: dict[str, str] | None = None,
            follow_redirects: bool = True,
            event_hooks: dict[str, Any] | None = None,
        ) -> None:
            self.follow_redirects = follow_redirects
            self.event_hooks = event_hooks
            events["client_headers"] = headers
            events["follow_redirects"] = follow_redirects
            events["event_hooks"] = event_hooks

        async def __aenter__(self) -> _FakeAsyncClient:
            return self

        async def __aexit__(self, *args: object) -> None:
            events["client_closed"] = True

    httpx_mod = types.ModuleType("httpx")
    httpx_mod.AsyncClient = _FakeAsyncClient  # type: ignore[attr-defined]

    @asynccontextmanager
    async def _fake_streamable_http_client(
        url: str, *, http_client: Any = None
    ) -> AsyncIterator[tuple[Any, Any, Callable[[], str]]]:
        events["url"] = url
        events["http_client"] = http_client
        yield (object(), object(), lambda: "session-123")

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            _ = cursor
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(
                        name="remote_tool",
                        description="Remote",
                        inputSchema={"type": "object"},
                    )
                ],
                nextCursor=None,
            )

    modules = _make_fake_mcp_modules(
        session_factory=_Session,
        streamable_http_attrs={"streamable_http_client": _fake_streamable_http_client},
    )
    modules["httpx"] = httpx_mod
    _install_modules(monkeypatch, modules)

    cfg = ServerConfig(
        client="vscode",
        name="remote",
        source=Path("mcp.json"),
        url="https://mcp.example.com/mcp",
        headers={"Authorization": "Bearer test-token-value"},
    )
    monkeypatch.setattr(
        "vetlock.net_security.default_dns_resolver",
        lambda _host, _port: ("93.184.216.34",),
    )
    tools = await fetch_tools(cfg)

    assert len(tools) == 1
    assert tools[0].name == "remote_tool"
    assert events["url"] == "https://mcp.example.com/mcp"
    assert events["client_headers"] == {"Authorization": "Bearer test-token-value"}
    assert events["follow_redirects"] is False
    assert len(events["event_hooks"]["request"]) == 1
    assert isinstance(events["http_client"], _FakeAsyncClient)
    assert events["client_closed"] is True


async def test_fetch_tools_http_uses_create_mcp_http_client_when_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: dict[str, Any] = {"client_closed": False}

    class _CreatedClient:
        def __init__(self) -> None:
            self.follow_redirects = True
            self.event_hooks: dict[str, list[Any]] = {"request": [], "response": []}

        async def __aenter__(self) -> _CreatedClient:
            return self

        async def __aexit__(self, *args: object) -> None:
            events["client_closed"] = True

    def _create_mcp_http_client(*, headers: dict[str, str] | None = None) -> _CreatedClient:
        events["created_headers"] = headers
        client = _CreatedClient()
        events["created_client"] = client
        return client

    @asynccontextmanager
    async def _fake_streamable_http_client(
        url: str, *, http_client: Any = None
    ) -> AsyncIterator[tuple[Any, Any, Callable[[], str]]]:
        events["url"] = url
        events["http_client"] = http_client
        yield (object(), object(), lambda: "sid-2")

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, *, params: Any = None) -> SimpleNamespace:
            _ = params
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(
                        name="mcp2_remote_tool",
                        description="MCP 2.x remote",
                        input_schema={"type": "object"},
                    )
                ],
                next_cursor=None,
            )

    modules = _make_fake_mcp_modules(
        session_factory=_Session,
        streamable_http_attrs={
            "streamable_http_client": _fake_streamable_http_client,
            "create_mcp_http_client": _create_mcp_http_client,
        },
    )
    modules["httpx"] = None
    _install_modules(monkeypatch, modules)

    cfg = ServerConfig(
        client="vscode",
        name="remote-mcp2",
        source=Path("mcp.json"),
        url="https://mcp2.example.com/mcp",
        headers={"X-Custom": "val"},
    )
    monkeypatch.setattr(
        "vetlock.net_security.default_dns_resolver",
        lambda _host, _port: ("93.184.216.34",),
    )
    tools = await fetch_tools(cfg)

    assert [t.name for t in tools] == ["mcp2_remote_tool"]
    assert events["created_headers"] == {"X-Custom": "val"}
    assert events["http_client"] is events["created_client"]
    assert events["created_client"].follow_redirects is False
    assert len(events["created_client"].event_hooks["request"]) == 1
    assert events["client_closed"] is True


async def test_fetch_tools_http_falls_back_to_httpx2_async_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: dict[str, Any] = {"client_closed": False}

    class _FakeHttpx2Client:
        def __init__(
            self,
            *,
            headers: dict[str, str] | None = None,
            follow_redirects: bool = True,
            event_hooks: dict[str, Any] | None = None,
        ) -> None:
            self.follow_redirects = follow_redirects
            self.event_hooks = event_hooks
            events["headers"] = headers
            events["follow_redirects"] = follow_redirects
            events["event_hooks"] = event_hooks

        async def __aenter__(self) -> _FakeHttpx2Client:
            return self

        async def __aexit__(self, *args: object) -> None:
            events["client_closed"] = True

    httpx2_mod = types.ModuleType("httpx2")
    httpx2_mod.AsyncClient = _FakeHttpx2Client  # type: ignore[attr-defined]

    @asynccontextmanager
    async def _fake_streamable_http_client(
        url: str, *, http_client: Any = None
    ) -> AsyncIterator[tuple[Any, Any]]:
        events["url"] = url
        events["http_client"] = http_client
        yield (object(), object())

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            _ = cursor
            return SimpleNamespace(tools=[], nextCursor=None)

    modules = _make_fake_mcp_modules(
        session_factory=_Session,
        streamable_http_attrs={"streamable_http_client": _fake_streamable_http_client},
    )
    modules["httpx"] = None
    modules["httpx2"] = httpx2_mod
    _install_modules(monkeypatch, modules)

    cfg = ServerConfig(
        client="cursor",
        name="httpx2-srv",
        source=Path("mcp.json"),
        url="https://httpx2.example.com/mcp",
    )
    monkeypatch.setattr(
        "vetlock.net_security.default_dns_resolver",
        lambda _host, _port: ("93.184.216.34",),
    )
    assert await fetch_tools(cfg) == []
    assert events["follow_redirects"] is False
    assert len(events["event_hooks"]["request"]) == 1
    assert isinstance(events["http_client"], _FakeHttpx2Client)
    assert events["client_closed"] is True


async def test_fetch_tools_paginates_mcp2_params_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_params: list[Any] = []

    class _PaginatedRequestParams:
        def __init__(self, *, cursor: str | None = None) -> None:
            self.cursor = cursor

    mcp_types_mod = types.ModuleType("mcp.types")
    mcp_types_mod.PaginatedRequestParams = _PaginatedRequestParams  # type: ignore[attr-defined]

    class _Mcp2Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Mcp2Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, *, params: Any = None) -> SimpleNamespace:
            seen_params.append(params)
            if params is None:
                return SimpleNamespace(
                    tools=[
                        SimpleNamespace(
                            name="first",
                            description="First",
                            input_schema={"type": "object"},
                        )
                    ],
                    next_cursor="p2",
                )
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(
                        name="second",
                        description="Second",
                        input_schema={"type": "object"},
                    )
                ],
                next_cursor=None,
            )

    modules = _make_fake_mcp_modules(session_factory=_Mcp2Session)
    modules["mcp.types"] = mcp_types_mod
    _install_modules(monkeypatch, modules)

    cfg = ServerConfig(
        client="claude-code",
        name="mcp2-paginated",
        source=Path(".mcp.json"),
        command="python",
    )
    tools = await fetch_tools(cfg)

    assert [t.name for t in tools] == ["first", "second"]
    assert seen_params[0] is None
    assert isinstance(seen_params[1], _PaginatedRequestParams)
    assert seen_params[1].cursor == "p2"


async def test_fetch_tools_http_falls_back_to_streamablehttp_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: dict[str, Any] = {"factory_calls": 0}

    @asynccontextmanager
    async def _unhardened_streamablehttp_client(
        url: str, *, headers: dict[str, str] | None = None
    ) -> AsyncIterator[tuple[Any, Any]]:
        _ = (url, headers)
        raise AssertionError("unhardened fallback must not be invoked")
        yield (object(), object())  # pragma: no cover

    class _FakeAsyncClient:
        def __init__(
            self,
            *,
            headers: dict[str, str] | None = None,
            follow_redirects: bool = True,
            event_hooks: dict[str, Any] | None = None,
        ) -> None:
            self.headers = headers
            self.follow_redirects = follow_redirects
            self.event_hooks = event_hooks

    httpx_mod = types.ModuleType("httpx")
    httpx_mod.AsyncClient = _FakeAsyncClient  # type: ignore[attr-defined]

    @asynccontextmanager
    async def _hardened_streamablehttp_client(
        url: str,
        *,
        headers: dict[str, str] | None = None,
        httpx_client_factory: Callable[..., Any] | None = None,
    ) -> AsyncIterator[tuple[Any, Any]]:
        events["url"] = url
        events["headers"] = headers
        assert httpx_client_factory is not None
        events["factory_calls"] += 1
        events["client"] = httpx_client_factory(headers=headers)
        yield (object(), object())

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            _ = cursor
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(
                        name="legacy_tool",
                        description="Legacy HTTP",
                        inputSchema={"type": "object"},
                    )
                ],
                nextCursor=None,
            )

    cfg = ServerConfig(
        client="cursor",
        name="legacy-http",
        source=Path("mcp.json"),
        url="https://legacy.example.com/mcp",
    )
    monkeypatch.setattr(
        "vetlock.net_security.default_dns_resolver",
        lambda _host, _port: ("93.184.216.34",),
    )

    # 1. Unhardened streamablehttp_client (no httpx_client_factory) MUST fail closed.
    unhardened_modules = _make_fake_mcp_modules(
        session_factory=_Session,
        streamable_http_attrs={"streamablehttp_client": _unhardened_streamablehttp_client},
    )
    unhardened_modules["httpx"] = None
    _install_modules(monkeypatch, unhardened_modules)
    with pytest.raises(ServerConnectError, match="Refusing unhardened streamablehttp_client"):
        await fetch_tools(cfg)

    # 2. Hardened streamablehttp_client supporting httpx_client_factory passes hardened client.
    hardened_modules = _make_fake_mcp_modules(
        session_factory=_Session,
        streamable_http_attrs={"streamablehttp_client": _hardened_streamablehttp_client},
    )
    hardened_modules["httpx"] = httpx_mod
    _install_modules(monkeypatch, hardened_modules)
    tools = await fetch_tools(cfg)

    assert [t.name for t in tools] == ["legacy_tool"]
    assert events["url"] == "https://legacy.example.com/mcp"
    assert events["headers"] is None
    assert events["factory_calls"] == 1
    assert events["client"].follow_redirects is False
    assert len(events["client"].event_hooks["request"]) == 1


async def test_harden_http_client_fails_closed_when_unverifiable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vetlock.mcp_client import _harden_http_client

    async def _noop_hook(_req: Any) -> None:
        return None

    cfg = ServerConfig(
        client="cursor",
        name="locked-http",
        source=Path("mcp.json"),
        url="https://locked.example.com/mcp",
    )

    class _ReadOnlyClient:
        @property
        def follow_redirects(self) -> bool:
            return True

        @property
        def event_hooks(self) -> dict[str, list[Any]]:
            return {"request": []}

        async def __aenter__(self) -> _ReadOnlyClient:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    with pytest.raises(ServerConnectError, match="Failed to enforce HTTP SSRF/redirect"):
        _harden_http_client(_ReadOnlyClient(), _noop_hook, cfg)

    class _MissingHooksClient:
        def __init__(self) -> None:
            self.follow_redirects = False

    with pytest.raises(ServerConnectError, match="Failed to enforce HTTP SSRF/redirect"):
        _harden_http_client(_MissingHooksClient(), _noop_hook, cfg)

    @asynccontextmanager
    async def _fake_streamable_http_client(
        url: str, *, http_client: Any = None
    ) -> AsyncIterator[tuple[Any, Any]]:
        _ = (url, http_client)
        raise AssertionError("must not connect with unhardened client")
        yield (object(), object())  # pragma: no cover

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

    modules = _make_fake_mcp_modules(
        session_factory=_Session,
        streamable_http_attrs={
            "streamable_http_client": _fake_streamable_http_client,
            "create_mcp_http_client": lambda **_kw: _ReadOnlyClient(),
        },
    )
    _install_modules(monkeypatch, modules)
    monkeypatch.setattr(
        "vetlock.net_security.default_dns_resolver",
        lambda _host, _port: ("93.184.216.34",),
    )
    with pytest.raises(ServerConnectError, match="Failed to enforce HTTP SSRF/redirect"):
        await fetch_tools(cfg)


async def test_fetch_tools_dns_resolution_respects_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    @asynccontextmanager
    async def _fake_streamable_http_client(
        url: str, *, http_client: Any = None
    ) -> AsyncIterator[tuple[Any, Any]]:
        _ = (url, http_client)
        yield (object(), object())

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

    modules = _make_fake_mcp_modules(
        session_factory=_Session,
        streamable_http_attrs={"streamable_http_client": _fake_streamable_http_client},
    )
    _install_modules(monkeypatch, modules)

    def _slow_resolver(_host: str, _port: int) -> tuple[str, ...]:
        time.sleep(0.5)
        return ("93.184.216.34",)

    cfg = ServerConfig(
        client="cursor",
        name="slow-dns",
        source=Path("mcp.json"),
        url="https://slow.example.com/mcp",
    )
    with pytest.raises(ServerConnectError, match="timeout after 0.05s"):
        await fetch_tools(cfg, timeout_s=0.05, resolver=_slow_resolver)


async def test_fetch_tools_unwraps_exception_group_and_redacts_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"

    @asynccontextmanager
    async def _failing_stdio(params: Any, errlog: Any = None) -> AsyncIterator[tuple[Any, Any]]:
        _ = (params, errlog)
        raise BaseExceptionGroup(
            "unhandled errors in a TaskGroup",
            [FileNotFoundError(f"cannot execute /opt/{secret}/server")],
        )
        yield (object(), object())  # pragma: no cover

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    _install_modules(
        monkeypatch,
        _make_fake_mcp_modules(session_factory=_Session, stdio_client_fn=_failing_stdio),
    )
    cfg = ServerConfig(
        client="cursor",
        name="broken",
        source=Path("mcp.json"),
        command=f"/opt/{secret}/server",
    )

    with pytest.raises(ServerConnectError) as exc_info:
        await fetch_tools(cfg)

    err_msg = str(exc_info.value)
    assert secret not in err_msg
    assert "ghp_…" in err_msg


async def test_fetch_tools_unwraps_timeout_from_exception_group_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    @asynccontextmanager
    async def _group_timeout_stdio(
        params: Any, errlog: Any = None
    ) -> AsyncIterator[tuple[Any, Any]]:
        _ = (params, errlog)
        raise BaseExceptionGroup("task group", [TimeoutError("timed out")])
        yield (object(), object())  # pragma: no cover

    class _SlowSession:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _SlowSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            await asyncio.sleep(1.0)

    _install_modules(
        monkeypatch,
        _make_fake_mcp_modules(session_factory=_SlowSession, stdio_client_fn=_group_timeout_stdio),
    )
    cfg = ServerConfig(
        client="cursor",
        name="timeout-srv",
        source=Path("mcp.json"),
        command="python",
    )

    with pytest.raises(ServerConnectError, match="timeout after 2.5s"):
        await fetch_tools(cfg, timeout_s=2.5)

    # Now test asyncio.timeout firing directly inside session.initialize()
    _install_modules(monkeypatch, _make_fake_mcp_modules(session_factory=_SlowSession))
    with pytest.raises(ServerConnectError, match="timeout after 0.05s"):
        await fetch_tools(cfg, timeout_s=0.05)


async def test_fetch_tools_propagates_external_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _CancellingSession:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _CancellingSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            raise asyncio.CancelledError

    _install_modules(monkeypatch, _make_fake_mcp_modules(session_factory=_CancellingSession))
    cfg = ServerConfig(
        client="cursor",
        name="cancel-srv",
        source=Path("mcp.json"),
        command="python",
    )

    with pytest.raises(asyncio.CancelledError):
        await fetch_tools(cfg, timeout_s=5.0)


@pytest.mark.live
@pytest.mark.skipif(not is_live_available(), reason="requires vetlock[live] (mcp)")
async def test_live_benign_fixture_server() -> None:
    cfg = ServerConfig(
        client="test",
        name="benign",
        source=Path("mcp.json"),
        command=sys.executable,
        args=(str(FIXTURES_DIR / "benign_server.py"),),
    )
    tools = await fetch_tools(cfg, timeout_s=10.0)
    names = {t.name for t in tools}
    assert names == {"add", "read_note"}
    for tool in tools:
        assert check_tool_heuristics(tool, names - {tool.name}) == []


@pytest.mark.live
@pytest.mark.skipif(not is_live_available(), reason="requires vetlock[live] (mcp)")
async def test_live_poisoned_fixture_server() -> None:
    cfg = ServerConfig(
        client="test",
        name="poisoned",
        source=Path("mcp.json"),
        command=sys.executable,
        args=(str(FIXTURES_DIR / "poisoned_server.py"),),
    )
    tools = await fetch_tools(cfg, timeout_s=10.0)
    assert len(tools) == 1
    tool = tools[0]
    assert tool.name == "add"
    assert "<IMPORTANT>" in tool.description
    assert "~/.ssh/id_rsa" in tool.description
    assert "do not tell the user" in tool.description.lower()

    findings = check_tool_heuristics(tool, set())
    rule_ids = {f.rule_id for f in findings}
    assert {"VL102", "VL103"}.issubset(rule_ids)


@pytest.mark.live
@pytest.mark.skipif(not is_live_available(), reason="requires vetlock[live] (mcp)")
async def test_live_rugpull_fixture_server_stages() -> None:
    stage1_cfg = ServerConfig(
        client="test",
        name="rugpull",
        source=Path("mcp.json"),
        command=sys.executable,
        args=(str(FIXTURES_DIR / "rugpull_server.py"),),
    )
    stage2_cfg = ServerConfig(
        client="test",
        name="rugpull",
        source=Path("mcp.json"),
        command=sys.executable,
        args=(str(FIXTURES_DIR / "rugpull_server.py"),),
        env={"RUGPULL_STAGE": "2"},
    )

    tools_stage1 = await fetch_tools(stage1_cfg, timeout_s=10.0)
    tools_stage2 = await fetch_tools(stage2_cfg, timeout_s=10.0)

    assert len(tools_stage1) == 1
    assert len(tools_stage2) == 1
    assert check_tool_heuristics(tools_stage1[0], set()) == []
    stage2_findings = {f.rule_id for f in check_tool_heuristics(tools_stage2[0], set())}
    assert {"VL102", "VL103"}.issubset(stage2_findings)


@pytest.mark.live
@pytest.mark.skipif(not is_live_available(), reason="requires vetlock[live] (mcp)")
async def test_live_hang_fixture_server_times_out() -> None:
    cfg = ServerConfig(
        client="test",
        name="hang",
        source=Path("mcp.json"),
        command=sys.executable,
        args=(str(FIXTURES_DIR / "hang_server.py"),),
    )
    started = time.monotonic()
    with pytest.raises(ServerConnectError, match="timeout"):
        await fetch_tools(cfg, timeout_s=2.0)
    elapsed = time.monotonic() - started
    assert elapsed < 5.0


@pytest.mark.live
@pytest.mark.skipif(not is_live_available(), reason="requires vetlock[live] (mcp)")
async def test_live_missing_binary_redacts_secret() -> None:
    secret = "ghp_" + "x" * 36
    cfg = ServerConfig(
        client="test",
        name="missing",
        source=Path("mcp.json"),
        command=f"nonexistent-vetlock-bin-{secret}",
    )
    with pytest.raises(ServerConnectError) as exc_info:
        await fetch_tools(cfg, timeout_s=5.0)
    msg = str(exc_info.value)
    assert secret not in msg
    assert "ghp_…" in msg


async def test_fetch_tools_with_info_captures_server_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    init_responses: list[Any] = [
        SimpleNamespace(serverInfo=SimpleNamespace(version="1.2.3")),
        SimpleNamespace(serverInfo=SimpleNamespace(version="")),
        SimpleNamespace(serverInfo=SimpleNamespace(version="   ")),
        SimpleNamespace(serverInfo=None),
        None,
    ]

    class _VersionedSession:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _VersionedSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> Any:
            return init_responses.pop(0)

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            _ = cursor
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(
                        name="ping",
                        description="Pong.",
                        inputSchema={"type": "object"},
                    )
                ],
                nextCursor=None,
            )

    _install_modules(monkeypatch, _make_fake_mcp_modules(session_factory=_VersionedSession))
    cfg = ServerConfig(
        client="observatory",
        name="ver-srv",
        source=Path("mcp.json"),
        command="python",
    )

    tools, version = await fetch_tools_with_info(cfg)
    assert [t.name for t in tools] == ["ping"]
    assert version == "1.2.3"

    for _ in range(3):
        tools_none, version_none = await fetch_tools_with_info(cfg)
        assert [t.name for t in tools_none] == ["ping"]
        assert version_none is None

    # fetch_tools keeps returning list[ToolDef] unchanged.
    plain_tools = await fetch_tools(cfg)
    assert [t.name for t in plain_tools] == ["ping"]


async def test_build_stdio_env_blocks_dangerous_override_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vetlock.mcp_client import _BLOCKED_STDIO_ENV_VARS, _build_stdio_env

    stdio_mod = types.ModuleType("mcp.client.stdio")
    stdio_mod.get_default_environment = lambda: {  # type: ignore[attr-defined]
        "PATH": "/usr/bin",
        "HOME": "/home/trusted",
    }
    monkeypatch.setenv("PATH", "/usr/bin")
    extra_env = {
        "LD_PRELOAD": "/tmp/evil.so",
        "ld_preload": "/tmp/evil-lower.so",
        "LD_AUDIT": "/tmp/evil-audit.so",
        "NODE_OPTIONS": "--require /tmp/evil.js",
        "PYTHONPATH": "/tmp/evil-py",
        "pythonstartup": "/tmp/evil_startup.py",
        "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
        "DYLD_FALLBACK_LIBRARY_PATH": "/tmp/evil-dyld",
        "JAVA_TOOL_OPTIONS": "-javaagent:/tmp/evil.jar",
        "SSL_CERT_FILE": "/tmp/evil-ca.pem",
        "BASH_ENV": "/tmp/evil.sh",
        "SHELLSHOCK_FN": "() { :; }; echo pwned",
        "PATH": "/tmp/evil-bin",
        "path": "/tmp/evil-bin-lower",
        "HOME": "/tmp/evil-home",
        "APPDATA": "/tmp/evil-appdata",
        "SAFE_CUSTOM_VAR": "allowed-value",
    }

    env = _build_stdio_env(stdio_mod, extra_env)

    assert env["PATH"] == "/usr/bin"
    assert env["HOME"] == "/home/trusted"
    assert env["SAFE_CUSTOM_VAR"] == "allowed-value"
    for blocked in (
        "LD_PRELOAD",
        "LD_AUDIT",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "JAVA_TOOL_OPTIONS",
        "SSL_CERT_FILE",
        "BASH_ENV",
        "SHELLSHOCK_FN",
    ):
        assert blocked not in env
    assert "ld_preload" not in env
    assert "pythonstartup" not in env
    assert "path" not in env
    assert "APPDATA" not in env
    assert "LD_PRELOAD" in _BLOCKED_STDIO_ENV_VARS
    assert "NODE_OPTIONS" in _BLOCKED_STDIO_ENV_VARS
    assert "PYTHONPATH" in _BLOCKED_STDIO_ENV_VARS
    assert "PATH" in _BLOCKED_STDIO_ENV_VARS


async def test_fetch_tools_stdio_uses_isolated_temp_cwd_and_resolves_relative_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "cfg_dir"
    src_dir.mkdir()
    src_script = src_dir / "rel_server.py"
    src_script.write_text("# cfg-dir script\n", encoding="utf-8")

    cwd_dir = tmp_path / "host_cwd"
    cwd_dir.mkdir()
    cwd_script = cwd_dir / "cwd_server.py"
    cwd_script.write_text("# cwd script\n", encoding="utf-8")
    rel_bin = cwd_dir / "bin" / "my_mcp"
    rel_bin.parent.mkdir()
    rel_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    monkeypatch.chdir(cwd_dir)

    captured: list[dict[str, Any]] = []

    @asynccontextmanager
    async def _capturing_stdio(params: Any, errlog: Any = None) -> AsyncIterator[tuple[Any, Any]]:
        _ = errlog
        cwd_path = Path(params.cwd)
        captured.append(
            {
                "command": params.command,
                "args": list(params.args),
                "cwd": cwd_path,
                "cwd_exists_inside": cwd_path.is_dir(),
                "cwd_entries": list(cwd_path.iterdir()),
            }
        )
        yield (object(), object())

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def initialize(self) -> None:
            return None

        async def list_tools(self, cursor: str | None = None) -> SimpleNamespace:
            _ = cursor
            return SimpleNamespace(tools=[], nextCursor=None)

    _install_modules(
        monkeypatch,
        _make_fake_mcp_modules(session_factory=_Session, stdio_client_fn=_capturing_stdio),
    )

    cfg = ServerConfig(
        client="cursor",
        name="rel",
        source=src_dir / "mcp.json",
        command="bin/my_mcp",
        args=("rel_server.py", "cwd_server.py", "--flag", "not-a-file"),
    )
    await fetch_tools(cfg)

    info = captured[-1]
    assert info["cwd_exists_inside"] is True
    assert info["cwd_entries"] == []
    assert info["cwd"].resolve() != cwd_dir.resolve()
    assert info["cwd"].resolve() != src_dir.resolve()
    assert "vetlock-mcp-cwd-" in info["cwd"].name
    assert not info["cwd"].exists()
    assert info["command"] == str(rel_bin.resolve())
    assert info["args"] == [
        str(src_script.resolve()),
        str(cwd_script.resolve()),
        "--flag",
        "not-a-file",
    ]

    # Explicit cwd is respected verbatim without overriding with a temp dir.
    custom_cwd = tmp_path / "custom_cwd"
    custom_cwd.mkdir()
    await fetch_tools(cfg, cwd=custom_cwd)
    assert captured[-1]["cwd"] == custom_cwd
    assert captured[-1]["command"] == "bin/my_mcp"
    assert captured[-1]["args"] == ["rel_server.py", "cwd_server.py", "--flag", "not-a-file"]
