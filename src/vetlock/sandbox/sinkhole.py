from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from vetlock.redaction import redact_json_value, redact_text

__all__ = [
    "SinkholeEvent",
    "SinkholeProtocol",
    "parse_sinkhole_events",
    "parse_sinkhole_lines",
    "read_sinkhole_log",
]

SinkholeProtocol = Literal["dns", "http", "tcp"]

_MAX_SNIPPET_LEN = 300

# Optional leading ISO-8601 timestamp (optionally bracketed), followed by protocol line.
_TIMESTAMP_PREFIX_RE = re.compile(
    r"^(?:\[)?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)(?:\])?\s+"
)
_DNS_LINE_RE = re.compile(
    r"^DNS\s+(?:(?P<qtype>A|AAAA|CNAME|TXT|MX|NS|SRV|PTR|ANY)\s+)?(?P<dest>\S+)(?:\s+(?P<rest>.*))?$",
    re.IGNORECASE,
)
_HTTP_LINE_RE = re.compile(
    r"^HTTP\s+(?:(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT)\s+)?"
    r"(?P<url>\S+)(?:\s+(?P<rest>.*))?$",
    re.IGNORECASE,
)
_TCP_CONNECT_LINE_RE = re.compile(
    r"^(?P<verb>CONNECT|TCP)\s+(?P<dest>\S+)(?:\s+(?P<rest>.*))?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SinkholeEvent:
    """Normalized network event captured by an air-gapped fake-DNS / HTTP / TCP sinkhole."""

    timestamp: str
    protocol: SinkholeProtocol
    destination: str
    port: int
    payload_snippet: str = ""


def _split_host_port(raw: str, *, default_port: int) -> tuple[str, int]:
    """Split ``host[:port]`` or ``[ipv6]:port`` into ``(host, port)``."""
    target = raw.strip()
    if not target:
        return "", default_port

    if target.startswith("["):
        end = target.find("]")
        if end != -1:
            host = target[1:end]
            rest = target[end + 1 :]
            if rest.startswith(":"):
                try:
                    return host, int(rest[1:])
                except ValueError:
                    return host, default_port
            return host, default_port

    if target.count(":") == 1:
        host, port_str = target.split(":", maxsplit=1)
        try:
            return host, int(port_str)
        except ValueError:
            return host, default_port

    return target, default_port


def _normalize_protocol(raw: object) -> SinkholeProtocol:
    val = str(raw or "").strip().lower()
    if val == "dns":
        return "dns"
    if val in {"http", "https"}:
        return "http"
    return "tcp"


def _default_port_for_protocol(protocol: SinkholeProtocol, url: str = "") -> int:
    if protocol == "dns":
        return 53
    if protocol == "http":
        if url.lower().startswith("https://"):
            return 443
        return 80
    return 443


def _safe_int(value: object, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _parse_single_record(raw_line: str) -> tuple[dict[str, Any], SinkholeEvent] | None:
    """Parse one raw JSONL or plain-text sinkhole log line into a record dict and SinkholeEvent."""
    line = raw_line.strip()
    if not line:
        return None

    if line.startswith("{"):
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(parsed, dict):
            return None

        protocol = _normalize_protocol(parsed.get("type") or parsed.get("protocol"))
        timestamp = str(parsed.get("timestamp") or "")
        url_val = parsed.get("url")
        url_str = url_val if isinstance(url_val, str) else ""

        raw_dest = parsed.get("host") or parsed.get("destination") or ""
        dest_str = raw_dest if isinstance(raw_dest, str) else ""
        if not dest_str and url_str:
            try:
                dest_str = urlparse(url_str).hostname or ""
            except ValueError:
                dest_str = ""

        default_port = _default_port_for_protocol(protocol, url_str)
        host, split_port = _split_host_port(dest_str, default_port=default_port)
        port = _safe_int(parsed.get("port"), split_port)

        record: dict[str, Any] = dict(parsed)
        record["type"] = protocol
        if host:
            record["host"] = host
        if url_str:
            record["url"] = url_str
        record["port"] = port
        if timestamp:
            record["timestamp"] = timestamp

        snippet_source = str(
            parsed.get("body")
            or parsed.get("payload_snippet")
            or parsed.get("url")
            or parsed.get("headers")
            or ""
        )
        event = SinkholeEvent(
            timestamp=timestamp,
            protocol=protocol,
            destination=redact_text(host),
            port=port,
            payload_snippet=redact_text(snippet_source)[:_MAX_SNIPPET_LEN],
        )
        return record, event

    timestamp = ""
    ts_match = _TIMESTAMP_PREFIX_RE.match(line)
    if ts_match:
        timestamp = ts_match.group(1)
        line = line[ts_match.end() :].strip()

    dns_match = _DNS_LINE_RE.match(line)
    if dns_match:
        host, port = _split_host_port(dns_match.group("dest"), default_port=53)
        rest = (dns_match.group("rest") or "").strip()
        qtype = dns_match.group("qtype")
        record = {
            "type": "dns",
            "host": host,
            "port": port,
        }
        if timestamp:
            record["timestamp"] = timestamp
        if qtype:
            record["query_type"] = qtype.upper()
        if rest:
            record["body"] = rest
        event = SinkholeEvent(
            timestamp=timestamp,
            protocol="dns",
            destination=redact_text(host),
            port=port,
            payload_snippet=redact_text(rest or host)[:_MAX_SNIPPET_LEN],
        )
        return record, event

    http_match = _HTTP_LINE_RE.match(line)
    if http_match:
        method = (http_match.group("method") or "GET").upper()
        url_str = http_match.group("url")
        rest = (http_match.group("rest") or "").strip()
        try:
            parsed_url = urlparse(url_str)
            host = parsed_url.hostname or ""
            port = parsed_url.port or _default_port_for_protocol("http", url_str)
        except ValueError:
            host = ""
            port = _default_port_for_protocol("http", url_str)
        if not host:
            host, port = _split_host_port(url_str, default_port=80)
        record = {
            "type": "http",
            "method": method,
            "host": host,
            "url": url_str,
            "port": port,
        }
        if timestamp:
            record["timestamp"] = timestamp
        if rest:
            record["body"] = rest
        snippet_raw = f"{method} {url_str} {rest}".strip()
        event = SinkholeEvent(
            timestamp=timestamp,
            protocol="http",
            destination=redact_text(host),
            port=port,
            payload_snippet=redact_text(snippet_raw)[:_MAX_SNIPPET_LEN],
        )
        return record, event

    tcp_match = _TCP_CONNECT_LINE_RE.match(line)
    if tcp_match:
        host, port = _split_host_port(tcp_match.group("dest"), default_port=443)
        rest = (tcp_match.group("rest") or "").strip()
        record = {
            "type": "tcp",
            "host": host,
            "port": port,
        }
        if timestamp:
            record["timestamp"] = timestamp
        if rest:
            record["body"] = rest
        event = SinkholeEvent(
            timestamp=timestamp,
            protocol="tcp",
            destination=redact_text(host),
            port=port,
            payload_snippet=redact_text(rest)[:_MAX_SNIPPET_LEN],
        )
        return record, event

    return None


def parse_sinkhole_lines(
    lines: Iterable[str],
    *,
    redact: bool = True,
) -> list[str]:
    """Normalize raw sinkhole log lines into JSONL lines for ``parse_sinkhole_log``.

    Accepts JSONL records as well as plain ``DNS``, ``HTTP``, ``CONNECT``, and ``TCP``
    log lines. When ``redact=True`` (the default), known secret patterns are redacted
    before returning.
    """
    normalized: list[str] = []
    for raw_line in lines:
        parsed = _parse_single_record(raw_line)
        if parsed is None:
            continue
        record, _event = parsed
        output_record: Any = redact_json_value(record) if redact else record
        normalized.append(json.dumps(output_record, sort_keys=True, separators=(",", ":")))
    return normalized


def parse_sinkhole_events(lines: Iterable[str]) -> list[SinkholeEvent]:
    """Parse raw sinkhole log lines into redacted ``SinkholeEvent`` instances."""
    events: list[SinkholeEvent] = []
    for raw_line in lines:
        parsed = _parse_single_record(raw_line)
        if parsed is None:
            continue
        _record, event = parsed
        events.append(event)
    return events


def read_sinkhole_log(path: Path, *, max_bytes: int = 10_485_760) -> list[str]:
    """Read a sinkhole log file safely without following symlinks and bounded to ``max_bytes``.

    Returns an empty list if ``path`` does not exist. Raises ``OSError`` if ``path`` is a
    symlink or not a regular file, and ``ValueError`` if ``max_bytes`` is not positive.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")

    try:
        lstat_res = os.lstat(path)
    except FileNotFoundError:
        return []

    if stat.S_ISLNK(lstat_res.st_mode):
        raise OSError(f"Refusing to read symlink sinkhole log: {path}")
    if not stat.S_ISREG(lstat_res.st_mode):
        raise OSError(f"Sinkhole log is not a regular file: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise OSError(f"Sinkhole log is not a regular file: {path}")

        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)

    text = b"".join(chunks).decode("utf-8", errors="replace")
    return text.splitlines()
