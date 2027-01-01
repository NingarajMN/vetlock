from __future__ import annotations

from pathlib import Path

import pytest

from vetlock.observatory.models import TargetRecord
from vetlock.observatory.poller import (
    _deserialize_tools,
    _extract_target_host,
    _normalize_url_parts,
    is_opted_out,
    load_opt_out_patterns,
)
from vetlock.observatory.registry import (
    canonical_target_id,
    normalize_remote_url,
    normalize_repo_url,
)
from vetlock.sandbox.sinkhole import (
    _default_port_for_protocol,
    _normalize_protocol,
    _parse_single_record,
    _safe_int,
    _split_host_port,
)


def test_poller_opt_out_and_tool_deserialization_branches(tmp_path: Path) -> None:
    opt_file = tmp_path / "optout.txt"
    opt_file.write_text("# comment\n\n*.blocked.example/mcp\nexample.org:8443\n", encoding="utf-8")
    patterns = load_opt_out_patterns(opt_file)
    assert patterns == ("*.blocked.example/mcp", "example.org:8443")

    assert _normalize_url_parts("no-scheme") is None
    assert _normalize_url_parts("https://example.com:99999") is None
    assert _normalize_url_parts("https:///only-path") is None
    assert _normalize_url_parts("https://[::1]:443/a/") == ("https", "[::1]", "::1", "/a", "")

    t_wildcard = TargetRecord(
        canonical_id="remote:https://sub.blocked.example/mcp",
        kind="remote_mcp",
        display_name="Sub",
        endpoint_or_pkg="https://sub.blocked.example/mcp",
        sources=("s",),
    )
    assert is_opted_out(t_wildcard, ("# ignored", "", "*.blocked.example/mcp")) is True
    assert is_opted_out(t_wildcard, ("*.blocked.example/other",)) is False

    t_host_path = TargetRecord(
        canonical_id="remote:https://api.example.org/v1",
        kind="remote_mcp",
        display_name="API",
        endpoint_or_pkg="https://api.example.org/v1?k=1",
        sources=("s",),
    )
    assert is_opted_out(t_host_path, ("api.example.org/v1?k=1",)) is True
    assert is_opted_out(t_host_path, ("api.example.org/v1?k=2",)) is False

    t_port = TargetRecord(
        canonical_id="remote:https://example.org:8443/sse",
        kind="remote_mcp",
        display_name="Port",
        endpoint_or_pkg="https://example.org:8443/sse",
        sources=("s",),
    )
    assert is_opted_out(t_port, ("example.org:8443",)) is True
    assert is_opted_out(t_port, ("example.org:badport",)) is False

    t_ipv6 = TargetRecord(
        canonical_id="remote:https://[2001:db8::1]/mcp",
        kind="remote_mcp",
        display_name="IPv6",
        endpoint_or_pkg="https://[2001:db8::1]/mcp",
        sources=("s",),
    )
    assert is_opted_out(t_ipv6, ("[2001:db8::1]",)) is True

    t_bare = TargetRecord(
        canonical_id="remote:bare",
        kind="remote_mcp",
        display_name="Bare",
        endpoint_or_pkg="sub.example.net/path",
        sources=("s",),
    )
    assert _extract_target_host(t_bare, t_bare.endpoint_or_pkg, None) == "sub.example.net"
    assert is_opted_out(t_bare, ("*.example.net/path",)) is False
    assert is_opted_out(t_bare, ("example.net",)) is True

    assert _deserialize_tools('{"not": "a-list"}', "srv") == []
    tools = _deserialize_tools('["skip", {"name": "t1", "description": null}]', "srv")
    assert len(tools) == 1 and tools[0].name == "t1" and tools[0].description == ""


def test_registry_normalization_error_branches() -> None:
    with pytest.raises(ValueError, match="string"):
        normalize_remote_url(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Unsupported"):
        normalize_remote_url("ftp://public.example.org/mcp")
    with pytest.raises(ValueError, match="missing hostname"):
        normalize_remote_url("https:///only-path")
    with pytest.raises(ValueError, match="Invalid port 0"):
        normalize_remote_url("https://public.example.org:0/mcp")
    with pytest.raises(ValueError, match="Placeholder"):
        normalize_remote_url("https://your-server.example.com/mcp")
    with pytest.raises(ValueError, match="Placeholder"):
        normalize_remote_url("https://singlelabel/mcp")

    with pytest.raises(ValueError, match="string"):
        normalize_repo_url(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Unsupported"):
        normalize_repo_url("ftp://github.com/org/repo")
    with pytest.raises(ValueError, match="Invalid repository URL"):
        normalize_repo_url("no-dot-host/org/repo")
    with pytest.raises(ValueError, match="Placeholder host"):
        normalize_repo_url("https://localhost/org/repo")
    with pytest.raises(ValueError, match="missing owner/repo"):
        normalize_repo_url("https://github.com/onlyowner")
    with pytest.raises(ValueError, match="placeholder repository path"):
        normalize_repo_url("https://github.com/org/..")
    assert normalize_repo_url("git+https://github.com/Org/Repo.git") == "github.com/org/repo"
    assert normalize_repo_url("github.com/Org/Repo") == "github.com/org/repo"

    with pytest.raises(ValueError, match="Unsupported target kind"):
        canonical_target_id("bad_kind", "x")  # type: ignore[arg-type]


def test_sinkhole_parser_edge_cases() -> None:
    assert _split_host_port("", default_port=80) == ("", 80)
    assert _split_host_port("[::1]:8443", default_port=443) == ("::1", 8443)
    assert _split_host_port("[::1]:bad", default_port=443) == ("::1", 443)
    assert _split_host_port("[::1]", default_port=443) == ("::1", 443)
    assert _split_host_port("host.example:bad", default_port=80) == ("host.example", 80)

    assert _normalize_protocol("DNS") == "dns"
    assert _normalize_protocol("HTTPS") == "http"
    assert _normalize_protocol("raw") == "tcp"

    assert _default_port_for_protocol("dns") == 53
    assert _default_port_for_protocol("http", "https://a.example") == 443
    assert _default_port_for_protocol("http", "http://a.example") == 80
    assert _default_port_for_protocol("tcp") == 443

    assert _safe_int(True, 80) == 80
    assert _safe_int(8080, 80) == 8080
    assert _safe_int("9000", 80) == 9000
    assert _safe_int("bad", 80) == 80
    assert _safe_int(None, 80) == 80

    assert _parse_single_record("   ") is None
    assert _parse_single_record("{bad json") is None
    assert _parse_single_record("[1, 2]") is None

    # JSONL without host falls back to url hostname
    parsed_json = _parse_single_record(
        '{"type":"http","url":"https://exfil.example/p","timestamp":"2026-01-01T00:00:00Z"}'
    )
    assert parsed_json is not None
    rec, ev = parsed_json
    assert rec["host"] == "exfil.example"
    assert ev.port == 443

    # Plain-text DNS, HTTP, TCP lines with timestamp prefix
    dns_res = _parse_single_record("2026-01-01T00:00:00Z DNS A evil.example extra")
    assert dns_res is not None and dns_res[0]["query_type"] == "A"

    http_res = _parse_single_record(
        "2026-01-01T00:00:00Z HTTP POST https://a.example:8443/hook body"
    )
    assert http_res is not None and http_res[0]["port"] == 8443

    tcp_res = _parse_single_record("2026-01-01T00:00:00Z CONNECT 198.51.100.1:9001 hello")
    assert tcp_res is not None and tcp_res[0]["port"] == 9001
