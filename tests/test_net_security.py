from __future__ import annotations

import io
import math
import socket
import sys
import types
import urllib.request
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from http.client import HTTPMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from vetlock.mcp_client import ServerConnectError, fetch_tools
from vetlock.models import ServerConfig, ToolDef
from vetlock.net_security import (
    DestinationBlockedError,
    NetworkPolicy,
    SafeRedirectHandler,
    ValidatedDestination,
    make_httpx_ssrf_hook,
    safe_http_fetch,
    validate_destination_url,
    validate_timeout,
)
from vetlock.observatory.client import TrustRegistryClient
from vetlock.observatory.harvesters import default_http_fetch
from vetlock.observatory.models import TargetRecord
from vetlock.observatory.poller import PollSummary, poll_targets
from vetlock.observatory.store import ObservatoryStore

_ALWAYS_BLOCKED_URLS: tuple[str, ...] = (
    "https://169.254.169.254/latest/meta-data/",
    "https://169.254.0.1/",
    "https://[fe80::1]/",
    "https://[fe80::1%25eth0]/",
    "https://[fd00:ec2::254]/latest/meta-data/",
    "https://100.100.100.200/latest/meta-data/",
    "https://[::ffff:169.254.169.254]/latest/meta-data/",
    "https://[::ffff:100.100.100.200]/latest/meta-data/",
    "https://0.0.0.0/",
    "https://0.0.0.1/",
    "https://[::]/",
    "https://224.0.0.1/",
    "https://[ff02::1]/",
    "https://240.0.0.1/",
    "https://255.255.255.255/",
    "https://2130706433/",
    "https://0x7f000001/",
    "https://127.1/",
    "https://0177.0.0.1/",
    "https://0x7f.0.0.1/",
    "https://[2606:4700:4700::1111%25eth0]/",
    "https://user:supersecret@8.8.8.8/mcp",
    "https://user@8.8.8.8/mcp",
    "https://8.8.8.8:0/mcp",
    "https://8.8.8.8\\@evil.example/mcp",
    "file:///etc/passwd",
    "ftp://8.8.8.8/resource",
    "https://8.8.8.8/bad\npath",
)


@pytest.mark.parametrize("policy", ["public", "private", "local_approved"])
@pytest.mark.parametrize("url", _ALWAYS_BLOCKED_URLS)
def test_always_blocked_destinations_across_all_policies(
    policy: NetworkPolicy,
    url: str,
) -> None:
    with pytest.raises(DestinationBlockedError):
        validate_destination_url(url, policy=policy, allow_http=True)


@pytest.mark.parametrize(
    ("url", "public_ok", "private_ok", "local_ok"),
    [
        ("https://8.8.8.8/mcp", True, True, True),
        ("https://[2606:4700:4700::1111]/mcp", True, True, True),
        ("https://[::ffff:8.8.8.8]/mcp", True, True, True),
        ("https://10.0.0.5/mcp", False, True, True),
        ("https://172.16.4.2/mcp", False, True, True),
        ("https://192.168.1.25/mcp", False, True, True),
        ("https://[fd12:3456:789a::1]/mcp", False, True, True),
        ("https://[::ffff:10.0.0.5]/mcp", False, True, True),
        ("https://100.64.0.1/mcp", False, False, False),
        ("https://localhost/mcp", False, False, True),
        ("https://api.localhost/mcp", False, False, True),
        ("https://127.0.0.1/mcp", False, False, True),
        ("https://127.0.0.2:8080/mcp", False, False, True),
        ("https://[::1]/mcp", False, False, True),
        ("https://[::ffff:127.0.0.1]/mcp", False, False, True),
    ],
)
def test_policy_matrix(
    url: str,
    public_ok: bool,
    private_ok: bool,
    local_ok: bool,
) -> None:
    expectations: dict[NetworkPolicy, bool] = {
        "public": public_ok,
        "private": private_ok,
        "local_approved": local_ok,
    }
    for policy, allowed in expectations.items():
        if allowed:
            dest = validate_destination_url(url, policy=policy)
            assert isinstance(dest, ValidatedDestination)
            assert dest.policy == policy
        else:
            with pytest.raises(DestinationBlockedError):
                validate_destination_url(url, policy=policy)


def test_allow_http_and_allow_userinfo_flags() -> None:
    with pytest.raises(DestinationBlockedError, match="plaintext http://"):
        validate_destination_url("http://8.8.8.8/mcp", policy="public", allow_http=False)
    assert (
        validate_destination_url("http://8.8.8.8/mcp", policy="public", allow_http=True).port
        == 80
    )

    with pytest.raises(DestinationBlockedError, match="plaintext http://"):
        validate_destination_url(
            "http://127.0.0.1:8000/mcp",
            policy="local_approved",
            allow_http=False,
        )
    dest = validate_destination_url(
        "http://127.0.0.1:8000/mcp",
        policy="local_approved",
        allow_http=True,
    )
    assert dest.scheme == "http"
    assert dest.port == 8000
    assert dest.resolved_ips == ("127.0.0.1",)

    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    with pytest.raises(DestinationBlockedError) as exc_info:
        validate_destination_url(
            f"https://user:{secret}@8.8.8.8/mcp",
            policy="public",
            allow_userinfo=False,
        )
    assert secret not in str(exc_info.value)

    allowed = validate_destination_url(
        "https://user:pass@8.8.8.8/mcp",
        policy="public",
        allow_userinfo=True,
    )
    assert allowed.host == "8.8.8.8"


def test_dns_resolution_blocks_rebinding_private_and_imds() -> None:
    # Single public IP succeeds and records resolved_ips.
    ok = validate_destination_url(
        "https://good.example/mcp",
        policy="public",
        resolve_dns=True,
        resolver=lambda _host, _port: ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
    )
    assert ok.resolved_ips == ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")

    # DNS returning mixed public + private IP must be rejected under public.
    with pytest.raises(DestinationBlockedError):
        validate_destination_url(
            "https://rebind.example/mcp",
            policy="public",
            resolve_dns=True,
            resolver=lambda _host, _port: ("93.184.216.34", "10.0.0.5"),
        )

    # DNS returning RFC1918 allowed under private, blocked under public.
    priv = validate_destination_url(
        "https://intranet.corp/mcp",
        policy="private",
        resolve_dns=True,
        resolver=lambda _host, _port: ("10.20.30.40",),
    )
    assert priv.resolved_ips == ("10.20.30.40",)

    # DNS returning cloud IMDS blocked under ALL 3 policies.
    for imds_ip in (
        "169.254.169.254",
        "fd00:ec2::254",
        "100.100.100.200",
        "::ffff:169.254.169.254",
    ):
        for policy in ("public", "private", "local_approved"):
            with pytest.raises(DestinationBlockedError):
                validate_destination_url(
                    "https://evil.example/mcp",
                    policy=policy,
                    resolve_dns=True,
                    resolver=lambda _host, _port, ip=imds_ip: (ip,),
                )

    # DNS returning zone ID, empty list, or OSError is rejected.
    with pytest.raises(DestinationBlockedError):
        validate_destination_url(
            "https://zone.example/mcp",
            policy="local_approved",
            resolve_dns=True,
            resolver=lambda _host, _port: ("fe80::1%eth0",),
        )
    with pytest.raises(DestinationBlockedError):
        validate_destination_url(
            "https://empty.example/mcp",
            policy="public",
            resolve_dns=True,
            resolver=lambda _host, _port: (),
        )

    def _dns_fail(_host: str, _port: int) -> tuple[str, ...]:
        raise socket.gaierror("name resolution failed")

    with pytest.raises(DestinationBlockedError, match="DNS resolution failed"):
        validate_destination_url(
            "https://missing.example/mcp",
            policy="public",
            resolve_dns=True,
            resolver=_dns_fail,
        )


def test_validate_timeout_rejects_invalid_values() -> None:
    assert validate_timeout(5) == 5.0
    assert validate_timeout(30.0) == 30.0
    for bad in (0, -0.5, 30.1, math.nan, math.inf, -math.inf, True, False):
        with pytest.raises(ValueError, match="timeout_s"):
            validate_timeout(bad)  # type: ignore[arg-type]


def test_safe_redirect_handler_revalidates_dns_and_blocks_downgrade() -> None:
    dns_map = {
        "cdn.example": ("93.184.216.34",),
        "rebind.example": ("169.254.169.254",),
    }
    handler = SafeRedirectHandler(
        policy="public",
        allow_http=True,
        resolve_dns=True,
        resolver=lambda host, _port: dns_map[host],
    )
    req = urllib.request.Request("https://origin.example/start")
    headers = HTTPMessage()
    fp = io.BytesIO(b"")

    allowed = handler.redirect_request(
        req, fp, 302, "Found", headers, "https://cdn.example/next"
    )
    assert allowed is not None
    assert allowed.full_url == "https://cdn.example/next"

    # HTTPS -> HTTP downgrade must be rejected even when allow_http=True.
    with pytest.raises(DestinationBlockedError, match="downgrade"):
        handler.redirect_request(req, fp, 302, "Found", headers, "http://cdn.example/next")

    # Redirect target resolving to IMDS must be rejected.
    with pytest.raises(DestinationBlockedError):
        handler.redirect_request(req, fp, 302, "Found", headers, "https://rebind.example/meta")


def test_safe_http_fetch_validates_dns_before_opening(monkeypatch: pytest.MonkeyPatch) -> None:
    opened = False

    def _spy_build_opener(*_handlers: object) -> Any:
        nonlocal opened
        opened = True
        raise AssertionError("opener should not be built for blocked DNS")

    monkeypatch.setattr(urllib.request, "build_opener", _spy_build_opener)

    with pytest.raises(DestinationBlockedError):
        safe_http_fetch(
            "https://rebind.example/index.json",
            {},
            5.0,
            resolver=lambda _host, _port: ("10.0.0.9",),
        )
    assert opened is False

    # default_http_fetch and TrustRegistryClient.from_url also block private DNS before opening.
    monkeypatch.setattr(
        "vetlock.net_security.default_dns_resolver",
        lambda _host, _port: ("169.254.169.254",),
    )
    with pytest.raises(DestinationBlockedError):
        default_http_fetch("https://evil.example/index.json", {}, 5.0)
    with pytest.raises(DestinationBlockedError):
        TrustRegistryClient.from_url("https://evil.example/index.json")
    assert opened is False


async def test_make_httpx_ssrf_hook_checks_url_and_callback() -> None:
    seen: list[str] = []
    hook = make_httpx_ssrf_hook(
        policy="public",
        allow_http=False,
        resolver=lambda host, _port: ("93.184.216.34",)
        if host == "ok.example"
        else ("169.254.169.254",),
        on_url_check=seen.append,
    )

    await hook(SimpleNamespace(url="https://ok.example/mcp"))
    assert seen == ["https://ok.example/mcp"]

    with pytest.raises(DestinationBlockedError):
        await hook(SimpleNamespace(url="https://evil.example/mcp"))
    assert seen == ["https://ok.example/mcp"]

    with pytest.raises(DestinationBlockedError):
        await hook(SimpleNamespace(url="http://ok.example/mcp"))


async def test_mcp_client_blocks_imds_and_rebind_before_opening(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mcp_mod = types.ModuleType("mcp")
    mcp_client_mod = types.ModuleType("mcp.client")
    stdio_mod = types.ModuleType("mcp.client.stdio")
    streamable_http_mod = types.ModuleType("mcp.client.streamable_http")
    opened = False

    class _Session:
        def __init__(self, _r: Any, _w: Any) -> None:
            pass

    class _StdioParams:
        def __init__(self, **_kwargs: Any) -> None:
            pass

    @asynccontextmanager
    async def _stdio_client(*_args: Any, **_kwargs: Any) -> AsyncIterator[tuple[Any, Any]]:
        yield (object(), object())

    @asynccontextmanager
    async def _spy_http_client(
        _url: str, *, http_client: Any = None
    ) -> AsyncIterator[tuple[Any, Any]]:
        nonlocal opened
        opened = True
        _ = http_client
        yield (object(), object())

    mcp_mod.ClientSession = _Session  # type: ignore[attr-defined]
    stdio_mod.StdioServerParameters = _StdioParams  # type: ignore[attr-defined]
    stdio_mod.stdio_client = _stdio_client  # type: ignore[attr-defined]
    streamable_http_mod.streamable_http_client = _spy_http_client  # type: ignore[attr-defined]

    for name, mod in {
        "mcp": mcp_mod,
        "mcp.client": mcp_client_mod,
        "mcp.client.stdio": stdio_mod,
        "mcp.client.streamable_http": streamable_http_mod,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)

    imds_cfg = ServerConfig(
        client="cursor",
        name="imds",
        source=Path("mcp.json"),
        url="http://169.254.169.254/mcp",
    )
    with pytest.raises(ServerConnectError, match="Blocked HTTP server"):
        await fetch_tools(imds_cfg)
    assert opened is False

    rebind_cfg = ServerConfig(
        client="cursor",
        name="rebind",
        source=Path("mcp.json"),
        url="https://rebind.example/mcp",
    )
    with pytest.raises(ServerConnectError, match="Blocked HTTP server"):
        await fetch_tools(
            rebind_cfg,
            network_policy="public",
            resolver=lambda _host, _port: ("10.0.0.5",),
        )
    assert opened is False


async def test_poller_blocks_localhost_shorthands_userinfo_zones_and_http(
    tmp_path: Path,
) -> None:
    bad_urls = (
        "http://localhost/mcp",
        "https://sub.localhost/mcp",
        "http://2130706433/mcp",
        "https://0x7f000001/mcp",
        "https://127.1/mcp",
        "https://0177.0.0.1/mcp",
        "https://[fe80::1%25eth0]/mcp",
        "https://[fd00:ec2::254]/mcp",
        "https://100.100.100.200/mcp",
        "https://user:pass@8.8.8.8/mcp",
        "http://8.8.8.8/mcp",
    )
    called: list[str] = []

    async def _spy_fetcher(cfg: ServerConfig, timeout_s: float) -> list[ToolDef]:
        _ = timeout_s
        called.append(cfg.url or "")
        return []

    targets = [
        TargetRecord(
            canonical_id=f"remote:{idx}",
            kind="remote_mcp",
            display_name=f"Bad {idx}",
            endpoint_or_pkg=url,
            sources=("registry",),
        )
        for idx, url in enumerate(bad_urls)
    ]

    with ObservatoryStore(tmp_path / "poller_ssrf.db") as store:
        for target in targets:
            store.upsert_target(target)
        summary = await poll_targets(store, fetcher=_spy_fetcher)

        assert summary == PollSummary(
            polled=len(bad_urls),
            succeeded=0,
            failed=len(bad_urls),
            skipped_opt_out=0,
            drifts_detected=0,
        )
        assert called == []
        for target in targets:
            snaps = store.list_snapshots(target.canonical_id)
            assert len(snaps) == 1
            assert snaps[0].error is not None
            assert "pass" not in snaps[0].error


def test_mypy_unused_callable_helper() -> None:
    # Ensure DnsResolver contract works with custom Callable returning list[str].
    def _resolver(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    resolver: Callable[[str, int], list[str]] = _resolver
    dest = validate_destination_url(
        "https://example.org/mcp",
        policy="public",
        resolve_dns=True,
        resolver=resolver,
    )
    assert dest.resolved_ips == ("93.184.216.34",)


def test_username_only_userinfo_redacted_in_blocked_error() -> None:
    with pytest.raises(DestinationBlockedError) as exc_info:
        validate_destination_url(
            "https://mysecrettoken@mcp.example.com/mcp?auth_token=querysecret123",
            policy="public",
            allow_userinfo=False,
        )
    msg = str(exc_info.value)
    assert "mysecrettoken" not in msg
    assert "querysecret123" not in msg
    assert "https://***@mcp.example.com/mcp?auth_token=***" in msg


@pytest.mark.parametrize(
    "url",
    [
        "http://\uff11\uff12\uff17\u3002\uff10\u3002\uff10\u3002\uff11/",
        "http://\uff4cocalhost/",
        "https://8.8.8.8/path\x7f",
        "https://8.8.8.8/path\x85",
    ],
)
def test_fullwidth_unicode_and_control_chars_rejected_without_dns(url: str) -> None:
    with pytest.raises(DestinationBlockedError):
        validate_destination_url(
            url,
            policy="public",
            allow_http=True,
            resolve_dns=False,
        )
