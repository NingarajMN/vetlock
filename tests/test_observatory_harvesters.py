from __future__ import annotations

import io
import json
import math
import urllib.error
import urllib.request
from collections.abc import Mapping
from http.client import HTTPMessage
from pathlib import Path
from typing import Any

import pytest

from vetlock.observatory.harvesters import (
    DEFAULT_REGISTRY_ENDPOINTS,
    MAX_RESPONSE_BYTES,
    _SafeRedirectHandler,
    default_http_fetch,
    fetch_npm_latest_version,
    fetch_pypi_latest_version,
    fetch_registry_pages,
    harvest_registry,
    validate_http_url,
)
from vetlock.observatory.poller import RESEARCH_USER_AGENT
from vetlock.observatory.store import ObservatoryStore


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._stream = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@pytest.mark.parametrize(
    "valid_url",
    [
        "https://registry.modelcontextprotocol.io/v0/servers",
        "http://registry.example.com:8080/servers?limit=50",
        "https://8.8.8.8/v0/servers",
        "https://[2606:4700:4700::1111]/v0/servers",
        "https://[::ffff:8.8.8.8]/v0/servers",
    ],
)
def test_validate_http_url_accepts_public_urls(valid_url: str) -> None:
    assert validate_http_url(f"  {valid_url}  ") == valid_url


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "https:///missing-host",
        "https://example.com:0/path",
        "https://example.com:99999/path",
        "https://example.com/bad\nheader",
        "http://localhost/servers",
        "https://LOCALHOST:8080/servers",
        "https://sub.localhost/servers",
        "http://127.0.0.1/servers",
        "http://10.0.0.1/servers",
        "http://172.16.0.1/servers",
        "http://192.168.1.1/servers",
        "http://169.254.169.254/latest/meta-data",
        "http://0.0.0.0/servers",
        "http://[::1]/servers",
        "http://[fe80::1]/servers",
        "http://[fe80::1%25eth0]/",
        "http://[2606:4700:4700::1111%25eth0]/",
        "http://[fc00::1]/servers",
        "http://[::ffff:127.0.0.1]/servers",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://127.1/",
        "http://0177.0.0.1/",
    ],
)
def test_validate_http_url_rejects_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_http_url(bad_url)


def test_validate_http_url_redacts_secrets_in_errors() -> None:
    secret_url = "https://user:supersecretpass@127.0.0.1/api?k=ghp_123456789012345678901234567890123456"
    with pytest.raises(ValueError) as exc_info:
        validate_http_url(secret_url)
    msg = str(exc_info.value)
    assert "supersecretpass" not in msg
    assert "ghp_123456789012345678901234567890123456" not in msg


def test_safe_redirect_handler_blocks_private_and_allows_public() -> None:
    handler = _SafeRedirectHandler()
    req = urllib.request.Request("https://registry.example.com/v0/servers")
    headers = HTTPMessage()

    allowed = handler.redirect_request(
        req, io.BytesIO(b""), 302, "Found", headers, "/v1/servers?cursor=abc"
    )
    assert allowed is not None
    assert allowed.full_url == "https://registry.example.com/v1/servers?cursor=abc"

    for bad_target in (
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data",
        "http://[::ffff:10.0.0.1]/internal",
        "http://localhost:8000/secret",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            handler.redirect_request(req, io.BytesIO(b""), 302, "Found", headers, bad_target)


def test_default_http_fetch_enforces_size_limit_and_redacts_network_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "vetlock.net_security.default_dns_resolver",
        lambda _host, _port: ("93.184.216.34",),
    )

    class _FakeOpener:
        def __init__(self, body: bytes | None = None, err: Exception | None = None) -> None:
            self._body = body
            self._err = err

        def open(self, req: urllib.request.Request, timeout: float = 0.0) -> _FakeResponse:
            if self._err is not None:
                raise self._err
            assert self._body is not None
            return _FakeResponse(self._body)

    # Exact cap succeeds.
    exact_payload = b"x" * MAX_RESPONSE_BYTES
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *handlers: _FakeOpener(body=exact_payload)
    )
    assert (
        default_http_fetch("https://registry.example.com/ok", {"Accept": "application/json"}, 5.0)
        == exact_payload
    )

    # Cap + 1 raises ValueError.
    oversized_payload = b"x" * (MAX_RESPONSE_BYTES + 1)
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *handlers: _FakeOpener(body=oversized_payload)
    )
    with pytest.raises(ValueError, match="exceeded maximum size"):
        default_http_fetch("https://registry.example.com/big", {}, 5.0)

    # Network error is wrapped and redacted.
    secret_token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *handlers: _FakeOpener(err=urllib.error.URLError(f"boom {secret_token}")),
    )
    with pytest.raises(OSError) as exc_info:
        default_http_fetch("https://registry.example.com/err", {}, 5.0)
    assert secret_token not in str(exc_info.value)

    # Invalid timeouts rejected before opening.
    for bad_timeout in (0, -1.0, 30.1, 60.0, math.nan, math.inf, True):
        with pytest.raises(ValueError):
            default_http_fetch("https://registry.example.com/ok", {}, bad_timeout)  # type: ignore[arg-type]


def test_fetch_registry_pages_cursor_pagination_and_headers() -> None:
    seen_calls: list[tuple[str, dict[str, str], float]] = []
    pages = {
        DEFAULT_REGISTRY_ENDPOINTS["official"]: {
            "servers": [{"name": "srv-1", "url": "https://a.example.com/mcp"}],
            "metadata": {"next_cursor": "c2"},
        },
        f"{DEFAULT_REGISTRY_ENDPOINTS['official']}?cursor=c2": {
            "servers": [{"name": "srv-2", "url": "https://b.example.com/mcp"}],
            "metadata": {"nextCursor": "c3"},
        },
        f"{DEFAULT_REGISTRY_ENDPOINTS['official']}?cursor=c3": {
            "servers": [{"name": "srv-3", "url": "https://c.example.com/mcp"}],
            "metadata": {},
        },
    }

    def fake_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        seen_calls.append((url, dict(headers), timeout_s))
        return json.dumps(pages[url]).encode("utf-8")

    result = fetch_registry_pages("official", max_pages=10, timeout_s=12.5, fetcher=fake_fetcher)
    assert [item["name"] for item in result] == ["srv-1", "srv-2", "srv-3"]
    assert len(seen_calls) == 3
    for _, hdrs, t in seen_calls:
        assert hdrs == {"User-Agent": RESEARCH_USER_AGENT, "Accept": "application/json"}
        assert t == 12.5


def test_fetch_registry_pages_stops_on_repeated_cursor_and_max_pages() -> None:
    calls = 0

    def looping_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        nonlocal calls
        calls += 1
        return json.dumps(
            {
                "items": [{"name": f"item-{calls}"}],
                "nextCursor": "same-cursor",
            }
        ).encode("utf-8")

    # Page 1 gets "same-cursor" -> fetches page 2 -> gets "same-cursor" again -> stops!
    result = fetch_registry_pages("smithery", max_pages=10, fetcher=looping_fetcher)
    assert len(result) == 2
    assert calls == 2

    # Respects max_pages cap.
    page_counter = 0

    def infinite_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        nonlocal page_counter
        page_counter += 1
        return json.dumps(
            {
                "data": [{"name": f"entry-{page_counter}"}],
                "next_cursor": f"cur-{page_counter}",
            }
        ).encode("utf-8")

    capped = fetch_registry_pages("glama", max_pages=3, fetcher=infinite_fetcher)
    assert len(capped) == 3
    assert page_counter == 3


def test_fetch_registry_pages_pageinfo_pagination_and_top_level_list() -> None:
    # pageInfo.endCursor with hasNextPage
    glama_pages = {
        "https://glama.ai/api/mcp/v1/servers": {
            "entries": [{"name": "g1"}],
            "pageInfo": {"endCursor": "end-1", "hasNextPage": True},
        },
        "https://glama.ai/api/mcp/v1/servers?cursor=end-1": {
            "entries": [{"name": "g2"}],
            "pageInfo": {"endCursor": "end-2", "hasNextPage": False},
        },
    }

    def glama_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps(glama_pages[url]).encode("utf-8")

    res = fetch_registry_pages("glama", fetcher=glama_fetcher)
    assert [r["name"] for r in res] == ["g1", "g2"]

    # pagination.page < totalPages
    smithery_pages = {
        "https://registry.smithery.ai/servers": {
            "servers": [{"name": "s1"}],
            "pagination": {"page": 1, "totalPages": 2},
        },
        "https://registry.smithery.ai/servers?page=2": {
            "servers": [{"name": "s2"}],
            "pagination": {"page": 2, "totalPages": 2},
        },
    }

    def smithery_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps(smithery_pages[url]).encode("utf-8")

    res2 = fetch_registry_pages("smithery", fetcher=smithery_fetcher)
    assert [r["name"] for r in res2] == ["s1", "s2"]

    # Top-level list
    def list_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps([{"name": "top-1"}, {"name": "top-2"}]).encode("utf-8")

    res3 = fetch_registry_pages("official", fetcher=list_fetcher)
    assert [r["name"] for r in res3] == ["top-1", "top-2"]


def test_fetch_registry_pages_next_url_validated_for_ssrf() -> None:
    def evil_next_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps(
            {
                "servers": [{"name": "ok"}],
                "next": "http://169.254.169.254/latest/meta-data",
            }
        ).encode("utf-8")

    with pytest.raises(ValueError, match="non-global IP"):
        fetch_registry_pages("official", fetcher=evil_next_fetcher)

    with pytest.raises(ValueError):
        fetch_registry_pages("official", base_url="http://127.0.0.1:8080/servers")

    with pytest.raises(ValueError):
        fetch_registry_pages("official", max_pages=0)


def test_fetch_registry_pages_rejects_cross_origin_downgrade_and_oversized_fetcher() -> None:
    def cross_origin_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps(
            {
                "servers": [{"name": "ok"}],
                "next": "https://evil.example.com/v0/servers?cursor=2",
            }
        ).encode("utf-8")

    with pytest.raises(ValueError, match="cross-origin"):
        fetch_registry_pages("official", fetcher=cross_origin_fetcher)

    def downgrade_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps(
            {
                "servers": [{"name": "ok"}],
                "next": "http://registry.modelcontextprotocol.io/v0/servers?cursor=2",
            }
        ).encode("utf-8")

    with pytest.raises(ValueError, match="cross-origin"):
        fetch_registry_pages("official", fetcher=downgrade_fetcher)

    def port_mismatch_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps(
            {
                "servers": [{"name": "ok"}],
                "next": "https://registry.modelcontextprotocol.io:8443/v0/servers?cursor=2",
            }
        ).encode("utf-8")

    with pytest.raises(ValueError, match="cross-origin"):
        fetch_registry_pages("official", fetcher=port_mismatch_fetcher)

    def oversized_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return b"x" * (MAX_RESPONSE_BYTES + 1)

    with pytest.raises(ValueError, match="exceeded maximum size"):
        fetch_registry_pages("official", fetcher=oversized_fetcher)


def test_fetch_npm_latest_version() -> None:
    requested_urls: list[str] = []

    def fake_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        requested_urls.append(url)
        assert headers["User-Agent"] == RESEARCH_USER_AGENT
        if "server-filesystem" in url:
            payload = {"name": "@modelcontextprotocol/server-filesystem", "version": "1.2.3"}
            return json.dumps(payload).encode()
        if "missing-pkg" in url:
            raise OSError("404 Not Found")
        if "bad-json" in url:
            return b"not json"
        return json.dumps({"version": "0.9.0"}).encode()

    assert (
        fetch_npm_latest_version("@modelcontextprotocol/server-filesystem", fetcher=fake_fetcher)
        == "1.2.3"
    )
    assert (
        requested_urls[-1]
        == "https://registry.npmjs.org/@modelcontextprotocol%2Fserver-filesystem/latest"
    )

    assert fetch_npm_latest_version("mcp-server-git", fetcher=fake_fetcher) == "0.9.0"
    assert requested_urls[-1] == "https://registry.npmjs.org/mcp-server-git/latest"

    assert fetch_npm_latest_version("missing-pkg", fetcher=fake_fetcher) is None
    assert fetch_npm_latest_version("bad-json", fetcher=fake_fetcher) is None

    for bad_pkg in ("", "../evil", "@scope/bad name", "UPPER/bad"):
        with pytest.raises(ValueError):
            fetch_npm_latest_version(bad_pkg, fetcher=fake_fetcher)


def test_fetch_pypi_latest_version() -> None:
    requested_urls: list[str] = []

    def fake_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        requested_urls.append(url)
        if "my-mcp-server" in url:
            return json.dumps({"info": {"version": "2.4.1"}}).encode()
        if "missing-pkg" in url:
            raise OSError("404 Not Found")
        return json.dumps({"info": {}}).encode()

    assert fetch_pypi_latest_version("My_MCP.Server", fetcher=fake_fetcher) == "2.4.1"
    assert requested_urls[-1] == "https://pypi.org/pypi/my-mcp-server/json"

    assert fetch_pypi_latest_version("missing-pkg", fetcher=fake_fetcher) is None
    assert fetch_pypi_latest_version("no-version", fetcher=fake_fetcher) is None

    for bad_pkg in ("", "../evil", "bad name", "-leading"):
        with pytest.raises(ValueError):
            fetch_pypi_latest_version(bad_pkg, fetcher=fake_fetcher)


def test_harvest_registry_end_to_end_into_store(tmp_path: Path) -> None:
    pages: dict[str, dict[str, Any]] = {
        DEFAULT_REGISTRY_ENDPOINTS["official"]: {
            "servers": [
                {
                    "server": {
                        "name": "Alpha MCP",
                        "remotes": [{"type": "sse", "url": "https://alpha.example.com/sse"}],
                    }
                },
                {
                    "server": {
                        "name": "Invalid Local",
                        "remotes": [{"type": "sse", "url": "http://127.0.0.1:8000/sse"}],
                    }
                },
            ],
            "metadata": {"next_cursor": "page2"},
        },
        f"{DEFAULT_REGISTRY_ENDPOINTS['official']}?cursor=page2": {
            "servers": [
                # Duplicate of Alpha MCP with trailing slash/default port
                {
                    "server": {
                        "name": "Alpha MCP Duplicate",
                        "remotes": [{"type": "sse", "url": "HTTPS://ALPHA.EXAMPLE.COM:443/sse/"}],
                    }
                },
                {
                    "server": {
                        "name": "Beta NPM",
                        "packages": [
                            {"registryType": "npm", "identifier": "@example/beta-mcp"}
                        ],
                    }
                },
            ],
            "metadata": {},
        },
    }

    def fake_fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        return json.dumps(pages[url]).encode("utf-8")

    with ObservatoryStore(tmp_path / "observatory.db") as store:
        imported, skipped = harvest_registry("official", store, fetcher=fake_fetcher)
        assert imported == 2
        assert skipped == 1

        targets = store.list_targets()
        ids = {t.canonical_id for t in targets}
        assert ids == {
            "remote:https://alpha.example.com/sse",
            "npm:@example/beta-mcp",
        }
        assert all(t.sources == ("official",) for t in targets)
