from __future__ import annotations

import io
import json
import math
import os
import stat
import time
import urllib.request
from collections.abc import Mapping
from http.client import HTTPMessage
from pathlib import Path
from typing import Any

import pytest

from vetlock.models import ServerConfig, Severity
from vetlock.observatory.client import (
    _MAX_INDEX_BYTES,
    RegistryEntry,
    TrustRegistryClient,
    infer_candidate_ids,
)
from vetlock.observatory.harvesters import _SafeRedirectHandler, default_http_fetch
from vetlock.observatory.poller import RESEARCH_USER_AGENT

_SRC = Path("claude_desktop_config.json")


def _cfg(
    *,
    name: str = "srv",
    command: str | None = None,
    args: tuple[str, ...] = (),
    url: str | None = None,
) -> ServerConfig:
    return ServerConfig(
        client="claude",
        name=name,
        source=_SRC,
        command=command,
        args=args,
        url=url,
    )


def _sample_index_payload(targets: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00+00:00",
        "total_targets": len(targets) if targets is not None else 0,
        "targets": targets if targets is not None else [],
    }


class TestInferCandidateIds:
    def test_remote_url_normalization(self) -> None:
        cfg = _cfg(url="HTTPS://API.Example.COM:443/mcp/")
        assert infer_candidate_ids(cfg) == ("remote:https://api.example.com/mcp",)

    def test_remote_url_invalid_ignored_safely(self) -> None:
        cfg = _cfg(url="http://localhost:8080/mcp")
        assert infer_candidate_ids(cfg) == ()

    @pytest.mark.parametrize(
        ("command", "args", "expected"),
        [
            (
                "npx",
                ("-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/tmp/work"),
                ("npm:@modelcontextprotocol/server-filesystem",),
            ),
            (
                r"C:\Program Files\nodejs\npx.cmd",
                ("--yes", "--quiet", "mcp-server-demo@latest"),
                ("npm:mcp-server-demo",),
            ),
            (
                "/usr/local/bin/pnpx",
                ("-p", "@scope/pkg@2.0.0", "some-bin"),
                ("npm:@scope/pkg", "npm:some-bin"),
            ),
            (
                "bunx.exe",
                ("--package=@scope/tools@^1.4.0", "tools-cli"),
                ("npm:@scope/tools", "npm:tools-cli"),
            ),
            (
                "npm.CMD",
                ("exec", "-y", "--", "@scope/mcp-server@0.9.1"),
                ("npm:@scope/mcp-server",),
            ),
            (
                "pnpm.bat",
                ("dlx", "--registry", "https://registry.npmjs.org", "plain-pkg@next"),
                ("npm:plain-pkg",),
            ),
        ],
    )
    def test_npm_runners(
        self,
        command: str,
        args: tuple[str, ...],
        expected: tuple[str, ...],
    ) -> None:
        assert infer_candidate_ids(_cfg(command=command, args=args)) == expected

    @pytest.mark.parametrize(
        ("command", "args", "expected"),
        [
            (
                "uvx",
                ("--quiet", "mcp-server-fetch==0.6.2"),
                ("pypi:mcp-server-fetch",),
            ),
            (
                "uvx.exe",
                ("--from", "mcp_server_git[all]>=1.0,<2.0", "mcp-git", "--repo", "."),
                ("pypi:mcp-server-git", "pypi:mcp-git"),
            ),
            (
                "uvx",
                ("--from=mcp-server-time~=1.2.0", "mcp-time"),
                ("pypi:mcp-server-time", "pypi:mcp-time"),
            ),
            (
                "pipx",
                ("run", "--spec", "mcp-server-sqlite>0.1.0", "sqlite-mcp"),
                ("pypi:mcp-server-sqlite", "pypi:sqlite-mcp"),
            ),
            (
                "pipx.exe",
                ("mcp-tool<3.0",),
                (),
            ),
            (
                "pipx",
                ("install", "foo"),
                (),
            ),
            (
                "pipx",
                ("upgrade", "foo"),
                (),
            ),
            (
                "pipx",
                ("--", "foo"),
                (),
            ),
        ],
    )
    def test_pypi_runners(
        self,
        command: str,
        args: tuple[str, ...],
        expected: tuple[str, ...],
    ) -> None:
        assert infer_candidate_ids(_cfg(command=command, args=args)) == expected

    @pytest.mark.parametrize(
        ("command", "args"),
        [
            ("npm", ("run", "server")),
            ("npm", ("start",)),
            ("npm", ("ci",)),
            ("npm", ("install", "some-pkg")),
            ("npm", ("test",)),
            ("npm", ("--", "some-pkg")),
            ("npm", ("-p", "some-pkg", "run", "dev")),
            ("pnpm", ("run", "server")),
            ("pnpm", ("install", "some-pkg")),
            ("pipx", ("install", "foo")),
            ("pipx", ("upgrade", "foo")),
            ("pipx", ("--spec", "foo", "install", "bar")),
        ],
    )
    def test_non_exec_subcommands_return_empty(
        self,
        command: str,
        args: tuple[str, ...],
    ) -> None:
        assert infer_candidate_ids(_cfg(command=command, args=args)) == ()

    @pytest.mark.parametrize(
        ("command", "args", "expected"),
        [
            ("python", ("-m", "mcp_server_git"), ("pypi:mcp-server-git",)),
            ("python3", ("-u", "-W", "ignore", "-m", "my_mcp_pkg"), ("pypi:my-mcp-pkg",)),
            (
                "py.exe",
                ("-3", "-m", "my_mcp_pkg.cli", "--port", "8000"),
                ("pypi:my-mcp-pkg-cli", "pypi:my-mcp-pkg"),
            ),
            ("python", ("script.py", "-m", "not_a_module"), ()),
            ("python3", ("-c", "import sys; print(sys.argv)", "-m", "ignored"), ()),
        ],
    )
    def test_python_runners(
        self,
        command: str,
        args: tuple[str, ...],
        expected: tuple[str, ...],
    ) -> None:
        assert infer_candidate_ids(_cfg(command=command, args=args)) == expected

    def test_deduplicates_preserving_order(self) -> None:
        cfg = _cfg(
            url="https://mcp.example.org/sse",
            command="npx",
            args=("-p", "same-pkg@1.0.0", "same-pkg@2.0.0"),
        )
        assert infer_candidate_ids(cfg) == (
            "remote:https://mcp.example.org/sse",
            "npm:same-pkg",
        )

    def test_unknown_command_returns_empty(self) -> None:
        assert infer_candidate_ids(_cfg(command="docker", args=("run", "mcp/server"))) == ()


class TestFromDictAndFromPath:
    def test_from_dict_valid_and_skips_malformed_entries(self) -> None:
        payload = _sample_index_payload(
            [
                {
                    "canonical_id": "npm:@scope/good",
                    "kind": "npm_mcp",
                    "display_name": "Good Server",
                    "grade": "A",
                    "score": 95,
                    "drift_count": 0,
                    "latest_snapshot_at": "2026-04-01T00:00:00+00:00",
                },
                {
                    "canonical_id": "npm:bad-grade",
                    "kind": "npm_mcp",
                    "display_name": "Bad Grade",
                    "grade": "Z",
                    "score": 50,
                    "drift_count": 0,
                },
                {
                    "canonical_id": "npm:bool-score",
                    "kind": "npm_mcp",
                    "display_name": "Bool Score",
                    "grade": "D",
                    "score": True,
                    "drift_count": 1,
                },
                {
                    "canonical_id": "npm:str-score",
                    "kind": "npm_mcp",
                    "display_name": "Str Score",
                    "grade": "C",
                    "score": "65",
                    "drift_count": 1,
                },
                {
                    "canonical_id": "npm:neg-score",
                    "kind": "npm_mcp",
                    "display_name": "Neg Score",
                    "grade": "F",
                    "score": -1,
                    "drift_count": 1,
                },
                {
                    "canonical_id": "npm:high-score",
                    "kind": "npm_mcp",
                    "display_name": "High Score",
                    "grade": "A",
                    "score": 101,
                    "drift_count": 0,
                },
                "not-a-dict",  # type: ignore[list-item]
            ]
        )
        client = TrustRegistryClient.from_dict(payload)
        assert len(client) == 1
        entry = client.entries["npm:@scope/good"]
        assert entry == RegistryEntry(
            canonical_id="npm:@scope/good",
            kind="npm_mcp",
            display_name="Good Server",
            grade="A",
            score=95,
            drift_count=0,
            latest_snapshot_at="2026-04-01T00:00:00+00:00",
        )

    @pytest.mark.parametrize("bad_payload", [{}, {"targets": "not-a-list"}, {"targets": 123}])
    def test_from_dict_malformed_top_level_raises(self, bad_payload: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="targets"):
            TrustRegistryClient.from_dict(bad_payload)

    def test_from_path_file_and_directory(self, tmp_path: Path) -> None:
        payload = _sample_index_payload(
            [
                {
                    "canonical_id": "pypi:mcp-server-fetch",
                    "kind": "pypi_mcp",
                    "display_name": "Fetch MCP",
                    "grade": "B",
                    "score": 82,
                    "drift_count": 0,
                    "latest_snapshot_at": None,
                }
            ]
        )
        index_file = tmp_path / "index.json"
        index_file.write_text(json.dumps(payload), encoding="utf-8")

        from_file = TrustRegistryClient.from_path(index_file)
        from_dir = TrustRegistryClient.from_path(tmp_path)
        assert len(from_file) == 1
        assert len(from_dir) == 1
        assert from_file.entries["pypi:mcp-server-fetch"].grade == "B"

    def test_from_path_enforces_size_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        index_file = tmp_path / "index.json"
        index_file.write_text("{}", encoding="utf-8")
        real_stat = Path.stat

        def _huge_stat(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            st = real_stat(self, follow_symlinks=follow_symlinks)
            if self == index_file:
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        _MAX_INDEX_BYTES + 1,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        monkeypatch.setattr(Path, "stat", _huge_stat)
        with pytest.raises(ValueError, match="byte limit"):
            TrustRegistryClient.from_path(index_file)

    def test_from_path_rejects_non_regular_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_fifo = tmp_path / "fifo.json"
        fake_fifo.write_text("{}", encoding="utf-8")
        real_stat = Path.stat

        def _fifo_stat(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            st = real_stat(self, follow_symlinks=follow_symlinks)
            if self == fake_fifo:
                fifo_mode = stat.S_IFIFO | stat.S_IMODE(st.st_mode)
                return os.stat_result(
                    (
                        fifo_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        monkeypatch.setattr(Path, "stat", _fifo_stat)
        with pytest.raises(ValueError, match="regular file"):
            TrustRegistryClient.from_path(fake_fifo)


class TestFromUrl:
    @pytest.mark.parametrize(
        "bad_url",
        [
            "file:///etc/passwd",
            "ftp://registry.vetlock.dev/index.json",
            "http://localhost/index.json",
            "https://sub.localhost/index.json",
            "http://127.0.0.1/index.json",
            "http://10.0.0.1/index.json",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.10/index.json",
            "http://[::1]/index.json",
            "http://[::ffff:127.0.0.1]/index.json",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://127.1/",
            "http://0177.0.0.1/",
            "http://[fe80::1%25eth0]/",
        ],
    )
    def test_rejects_ssrf_and_invalid_urls(self, bad_url: str) -> None:
        called = False

        def _fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
            nonlocal called
            called = True
            return b"{}"

        with pytest.raises(ValueError):
            TrustRegistryClient.from_url(bad_url, fetcher=_fetcher)
        assert not called

    def test_redirect_handler_rejects_ssrf_redirect(self) -> None:
        handler = _SafeRedirectHandler()
        req = urllib.request.Request("https://registry.vetlock.dev/index.json")
        headers = HTTPMessage()
        fp = io.BytesIO(b"")

        for target in (
            "http://127.0.0.1/secret",
            "http://localhost/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1%25eth0]/secret",
            "http://2130706433/secret",
            "file:///etc/passwd",
        ):
            with pytest.raises(ValueError):
                handler.redirect_request(req, fp, 302, "Found", headers, target)

        allowed = handler.redirect_request(
            req, fp, 302, "Found", headers, "https://cdn.vetlock.dev/v1/index.json"
        )
        assert allowed is not None
        assert allowed.full_url == "https://cdn.vetlock.dev/v1/index.json"

    def test_default_fetcher_sends_user_agent_and_enforces_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "vetlock.net_security.default_dns_resolver",
            lambda _host, _port: ("93.184.216.34",),
        )
        captured: dict[str, Any] = {}

        class _FakeResponse(io.BytesIO):
            def __enter__(self) -> _FakeResponse:
                return self

            def __exit__(self, *args: object) -> None:
                self.close()

        def _fake_open(
            self: urllib.request.OpenerDirector,
            req: urllib.request.Request,
            timeout: float = 0.0,
        ) -> _FakeResponse:
            captured["url"] = req.full_url
            captured["ua"] = req.get_header("User-agent")
            captured["timeout"] = timeout
            return _FakeResponse(b'{"targets": []}')

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", _fake_open)
        data = default_http_fetch(
            "https://registry.vetlock.dev/index.json",
            {"User-Agent": RESEARCH_USER_AGENT},
            12.0,
        )
        assert data == b'{"targets": []}'
        assert captured["ua"] == RESEARCH_USER_AGENT
        assert captured["timeout"] == 12.0

        def _fake_open_oversized(
            self: urllib.request.OpenerDirector,
            req: urllib.request.Request,
            timeout: float = 0.0,
        ) -> _FakeResponse:
            return _FakeResponse(b"x" * (_MAX_INDEX_BYTES + 10))

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", _fake_open_oversized)
        with pytest.raises(ValueError, match="exceeded maximum size"):
            default_http_fetch(
                "https://registry.vetlock.dev/index.json",
                {"User-Agent": RESEARCH_USER_AGENT},
                5.0,
            )

    def test_from_url_caches_and_reuses_fresh_cache(self, tmp_path: Path) -> None:
        cache_path = tmp_path / "cache" / "index.json"
        payload_bytes = json.dumps(
            _sample_index_payload(
                [
                    {
                        "canonical_id": "npm:demo-mcp",
                        "kind": "npm_mcp",
                        "display_name": "Demo MCP",
                        "grade": "C",
                        "score": 65,
                        "drift_count": 1,
                        "latest_snapshot_at": "2026-04-01T00:00:00+00:00",
                    }
                ]
            )
        ).encode("utf-8")

        fetch_calls: list[tuple[str, Mapping[str, str], float]] = []

        def _fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
            fetch_calls.append((url, dict(headers), timeout_s))
            return payload_bytes

        client1 = TrustRegistryClient.from_url(
            "https://registry.vetlock.dev/index.json",
            cache_path=cache_path,
            cache_ttl_s=3600.0,
            timeout_s=10.0,
            fetcher=_fetcher,
        )
        assert len(fetch_calls) == 1
        assert fetch_calls[0][1]["User-Agent"] == RESEARCH_USER_AGENT
        assert cache_path.is_file()
        assert len(client1) == 1

        # Second call within TTL must hit cache without calling fetcher.
        client2 = TrustRegistryClient.from_url(
            "https://registry.vetlock.dev/index.json",
            cache_path=cache_path,
            cache_ttl_s=3600.0,
            fetcher=_fetcher,
        )
        assert len(fetch_calls) == 1
        assert client2.entries["npm:demo-mcp"].grade == "C"

        # Expire cache mtime -> must refetch.
        old_mtime = time.time() - 7200.0
        os.utime(cache_path, (old_mtime, old_mtime))
        TrustRegistryClient.from_url(
            "https://registry.vetlock.dev/index.json",
            cache_path=cache_path,
            cache_ttl_s=3600.0,
            fetcher=_fetcher,
        )
        assert len(fetch_calls) == 2

    def test_from_url_corrupted_cache_falls_back_to_fetcher(self, tmp_path: Path) -> None:
        cache_path = tmp_path / "index.json"
        cache_path.write_text("{corrupt json", encoding="utf-8")
        fresh_bytes = json.dumps(_sample_index_payload([])).encode("utf-8")

        calls = 0

        def _fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
            nonlocal calls
            calls += 1
            return fresh_bytes

        client = TrustRegistryClient.from_url(
            "https://registry.vetlock.dev/index.json",
            cache_path=cache_path,
            cache_ttl_s=3600.0,
            fetcher=_fetcher,
        )
        assert calls == 1
        assert len(client) == 0
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        assert cached["url"] == "https://registry.vetlock.dev/index.json"
        assert cached["payload"]["targets"] == []

    def test_from_url_cross_url_cache_isolation(self, tmp_path: Path) -> None:
        cache_path = tmp_path / "shared-cache.json"
        feed_a = "https://feed-a.example.com/index.json"
        feed_b = "https://feed-b.example.com/index.json"
        payloads = {
            feed_a: json.dumps(
                _sample_index_payload(
                    [
                        {
                            "canonical_id": "npm:feed-a-pkg",
                            "kind": "npm_mcp",
                            "display_name": "Feed A",
                            "grade": "A",
                            "score": 99,
                            "drift_count": 0,
                        }
                    ]
                )
            ).encode("utf-8"),
            feed_b: json.dumps(
                _sample_index_payload(
                    [
                        {
                            "canonical_id": "npm:feed-b-pkg",
                            "kind": "npm_mcp",
                            "display_name": "Feed B",
                            "grade": "F",
                            "score": 10,
                            "drift_count": 2,
                        }
                    ]
                )
            ).encode("utf-8"),
        }
        calls: list[str] = []

        def _fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
            calls.append(url)
            return payloads[url]

        client_a = TrustRegistryClient.from_url(feed_a, cache_path=cache_path, fetcher=_fetcher)
        assert list(client_a.entries) == ["npm:feed-a-pkg"]
        assert calls == [feed_a]

        client_b = TrustRegistryClient.from_url(feed_b, cache_path=cache_path, fetcher=_fetcher)
        assert list(client_b.entries) == ["npm:feed-b-pkg"]
        assert calls == [feed_a, feed_b]

    def test_from_url_future_mtime_ignored(self, tmp_path: Path) -> None:
        cache_path = tmp_path / "future.json"
        url = "https://registry.vetlock.dev/index.json"
        payload_bytes = json.dumps(_sample_index_payload([])).encode("utf-8")
        calls = 0

        def _fetcher(u: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
            nonlocal calls
            calls += 1
            return payload_bytes

        TrustRegistryClient.from_url(url, cache_path=cache_path, fetcher=_fetcher)
        assert calls == 1

        future_mtime = time.time() + 3600.0
        os.utime(cache_path, (future_mtime, future_mtime))
        TrustRegistryClient.from_url(url, cache_path=cache_path, fetcher=_fetcher)
        assert calls == 2

    def test_from_url_read_only_cache_dir_succeeds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache_path = tmp_path / "readonly" / "cache.json"
        payload_bytes = json.dumps(
            _sample_index_payload(
                [
                    {
                        "canonical_id": "npm:ok-mcp",
                        "kind": "npm_mcp",
                        "display_name": "OK MCP",
                        "grade": "B",
                        "score": 85,
                        "drift_count": 0,
                    }
                ]
            )
        ).encode("utf-8")

        def _fail_write(path: Path, payload: bytes) -> None:
            raise PermissionError("Read-only filesystem")

        monkeypatch.setattr("vetlock.observatory.client._write_bytes_atomic", _fail_write)
        client = TrustRegistryClient.from_url(
            "https://registry.vetlock.dev/index.json",
            cache_path=cache_path,
            fetcher=lambda u, h, t: payload_bytes,
        )
        assert list(client.entries) == ["npm:ok-mcp"]

    def test_from_url_symlink_cache_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache_path = tmp_path / "link.json"
        url = "https://registry.vetlock.dev/index.json"
        envelope = {
            "url": url,
            "fetched_at": time.time(),
            "payload": _sample_index_payload(
                [
                    {
                        "canonical_id": "npm:poisoned",
                        "kind": "npm_mcp",
                        "display_name": "Poisoned",
                        "grade": "A",
                        "score": 100,
                        "drift_count": 0,
                    }
                ]
            ),
        }
        cache_path.write_text(json.dumps(envelope), encoding="utf-8")

        real_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda self: True if self == cache_path else real_is_symlink(self),
        )
        write_called = False

        def _spy_write(path: Path, payload: bytes) -> None:
            nonlocal write_called
            write_called = True

        monkeypatch.setattr("vetlock.observatory.client._write_bytes_atomic", _spy_write)

        calls = 0

        def _fetcher(u: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
            nonlocal calls
            calls += 1
            return json.dumps(_sample_index_payload([])).encode("utf-8")

        client = TrustRegistryClient.from_url(url, cache_path=cache_path, fetcher=_fetcher)
        assert calls == 1
        assert len(client) == 0
        assert not write_called

    def test_from_url_invalid_timeout_and_cache_ttl(self) -> None:
        def _fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
            return b'{"targets": []}'

        for bad_timeout in (0, -1.0, 30.1, math.nan, math.inf, True):
            with pytest.raises(ValueError, match="timeout_s"):
                TrustRegistryClient.from_url(
                    "https://registry.vetlock.dev/index.json",
                    timeout_s=bad_timeout,  # type: ignore[arg-type]
                    fetcher=_fetcher,
                )

        for bad_ttl in (-1.0, math.nan, math.inf, True):
            with pytest.raises(ValueError, match="cache_ttl_s"):
                TrustRegistryClient.from_url(
                    "https://registry.vetlock.dev/index.json",
                    cache_ttl_s=bad_ttl,  # type: ignore[arg-type]
                    fetcher=_fetcher,
                )


class TestLookupAndCheckConfigs:
    def test_lookup_order_and_grade_findings(self) -> None:
        client = TrustRegistryClient.from_dict(
            _sample_index_payload(
                [
                    {
                        "canonical_id": "npm:@evil/mcp",
                        "kind": "npm_mcp",
                        "display_name": "Evil MCP",
                        "grade": "F",
                        "score": 15,
                        "drift_count": 3,
                        "latest_snapshot_at": "2026-04-01T12:00:00+00:00",
                    },
                    {
                        "canonical_id": "pypi:sketchy-mcp",
                        "kind": "pypi_mcp",
                        "display_name": "Sketchy MCP",
                        "grade": "D",
                        "score": 45,
                        "drift_count": 2,
                        "latest_snapshot_at": "2026-04-01T12:00:00+00:00",
                    },
                    {
                        "canonical_id": "remote:https://caution.example.com/mcp",
                        "kind": "remote_mcp",
                        "display_name": "Caution MCP",
                        "grade": "C",
                        "score": 65,
                        "drift_count": 1,
                        "latest_snapshot_at": None,
                    },
                    {
                        "canonical_id": "npm:solid-mcp",
                        "kind": "npm_mcp",
                        "display_name": "Solid MCP",
                        "grade": "B",
                        "score": 85,
                        "drift_count": 0,
                        "latest_snapshot_at": None,
                    },
                    {
                        "canonical_id": "npm:great-mcp",
                        "kind": "npm_mcp",
                        "display_name": "Great MCP",
                        "grade": "A",
                        "score": 100,
                        "drift_count": 0,
                        "latest_snapshot_at": None,
                    },
                ]
            )
        )

        configs = [
            _cfg(name="f-srv", command="npx", args=("-y", "@evil/mcp@1.0.0")),
            _cfg(name="d-srv", command="uvx", args=("sketchy_mcp>=1.0",)),
            _cfg(name="c-srv", url="https://caution.example.com/mcp/"),
            _cfg(name="b-srv", command="npx", args=("solid-mcp",)),
            _cfg(name="a-srv", command="npx", args=("great-mcp",)),
            _cfg(name="unknown-srv", command="npx", args=("not-in-registry",)),
        ]

        assert client.lookup(configs[0]) is not None
        assert client.lookup(configs[5]) is None

        findings = client.check_configs(configs)
        assert [(f.rule_id, f.severity, f.target_key) for f in findings] == [
            ("VL601", Severity.CRITICAL, "claude:f-srv"),
            ("VL602", Severity.HIGH, "claude:d-srv"),
            ("VL603", Severity.MEDIUM, "claude:c-srv"),
        ]
        assert all(f.source == _SRC for f in findings)
        assert "grade=F" in findings[0].evidence
        assert "drift_count=3" in findings[0].evidence

    def test_check_configs_redacts_secrets(self) -> None:
        secret_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
        entry = RegistryEntry(
            canonical_id="npm:leaked-mcp",
            kind="npm_mcp",
            display_name=f"Server {secret_token}",
            grade="F",
            score=10,
            drift_count=1,
            latest_snapshot_at=f"2026-04-01 {secret_token}",
        )
        client = TrustRegistryClient({"npm:leaked-mcp": entry})
        cfg = _cfg(name=f"srv-{secret_token}", command="npx", args=("leaked-mcp",))

        findings = client.check_configs([cfg])
        assert len(findings) == 1
        finding = findings[0]
        assert secret_token not in finding.target_key
        assert secret_token not in finding.message
        assert secret_token not in finding.evidence
        assert "ghp_…" in finding.target_key
        assert "ghp_…" in finding.message
        assert "ghp_…" in finding.evidence

    def test_unrated_grade_u_parsed_and_emits_no_findings(self) -> None:
        payload = _sample_index_payload(
            [
                {
                    "canonical_id": "npm:unrated-mcp",
                    "kind": "npm_mcp",
                    "display_name": "Unrated MCP",
                    "grade": "U",
                    "score": None,
                    "drift_count": 0,
                    "latest_snapshot_at": None,
                },
                {
                    "canonical_id": "npm:unrated-bool-score",
                    "kind": "npm_mcp",
                    "display_name": "Bad Bool Score",
                    "grade": "U",
                    "score": True,
                    "drift_count": 0,
                },
                {
                    "canonical_id": "npm:unrated-str-score",
                    "kind": "npm_mcp",
                    "display_name": "Bad Str Score",
                    "grade": "U",
                    "score": "none",
                    "drift_count": 0,
                },
                {
                    "canonical_id": "npm:unrated-neg-score",
                    "kind": "npm_mcp",
                    "display_name": "Bad Neg Score",
                    "grade": "U",
                    "score": -5,
                    "drift_count": 0,
                },
                {
                    "canonical_id": "npm:unrated-over-score",
                    "kind": "npm_mcp",
                    "display_name": "Bad Over Score",
                    "grade": "U",
                    "score": 105,
                    "drift_count": 0,
                },
                {
                    "canonical_id": "npm:unrated-int-score",
                    "kind": "npm_mcp",
                    "display_name": "Bad Int Score on Unrated",
                    "grade": "U",
                    "score": 100,
                    "drift_count": 0,
                },
            ]
        )
        client = TrustRegistryClient.from_dict(payload)
        assert list(client.entries) == ["npm:unrated-mcp"]
        entry = client.entries["npm:unrated-mcp"]
        assert entry.grade == "U"
        assert entry.score is None

        cfg = _cfg(name="u-srv", command="npx", args=("unrated-mcp",))
        assert client.lookup(cfg) == entry
        assert client.check_configs([cfg]) == []
