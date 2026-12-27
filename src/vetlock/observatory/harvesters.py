from __future__ import annotations

import ipaddress
import json
import math
import re
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from http.client import HTTPMessage
from typing import IO, Any, Literal
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from vetlock.observatory.poller import RESEARCH_USER_AGENT
from vetlock.observatory.registry import parse_catalog_entries
from vetlock.observatory.store import ObservatoryStore
from vetlock.redaction import redact_text

__all__ = [
    "DEFAULT_REGISTRY_ENDPOINTS",
    "MAX_RESPONSE_BYTES",
    "HarvestSource",
    "HttpFetcher",
    "default_http_fetch",
    "fetch_npm_latest_version",
    "fetch_pypi_latest_version",
    "fetch_registry_pages",
    "harvest_registry",
    "validate_http_url",
]

HttpFetcher = Callable[[str, Mapping[str, str], float], bytes]
HarvestSource = Literal["official", "smithery", "glama"]

MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_MAX_TIMEOUT_S = 30.0

DEFAULT_REGISTRY_ENDPOINTS: dict[HarvestSource, str] = {
    "official": "https://registry.modelcontextprotocol.io/v0/servers",
    "smithery": "https://registry.smithery.ai/servers",
    "glama": "https://glama.ai/api/mcp/v1/servers",
}

_WRAPPER_KEYS: tuple[str, ...] = ("servers", "items", "entries", "data")
_NPM_PKG_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_PYPI_PKG_RE = re.compile(r"^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$")
_PEP503_SEP_RE = re.compile(r"[-_.]+")
_NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]*|[0-9]+)$")


def _validate_timeout(timeout_s: float) -> float:
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
        or timeout_s > _MAX_TIMEOUT_S
    ):
        raise ValueError(
            redact_text(
                f"timeout_s must be a positive finite number <= {_MAX_TIMEOUT_S:g}, "
                f"got {timeout_s!r}"
            )
        )
    return float(timeout_s)


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".").strip("[]")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return (scheme, hostname, port)


def validate_http_url(url: str) -> str:
    """Validate that a URL is an HTTP(S) URL targeting a public hostname or global IP."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned):
        raise ValueError(redact_text(f"Invalid HTTP URL: {url!r}"))

    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(redact_text(f"Malformed HTTP URL {url!r}: {exc}")) from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(redact_text(f"Unsupported URL scheme in {url!r}"))

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(redact_text(f"URL missing hostname: {url!r}"))

    if port == 0:
        raise ValueError(redact_text(f"Invalid port 0 in URL: {url!r}"))

    host = hostname.lower().rstrip(".").strip("[]")
    if not host or host == "localhost" or host.endswith(".localhost"):
        raise ValueError(redact_text(f"Refusing localhost URL: {url!r}"))

    if "%" in host:
        raise ValueError(redact_text(f"Refusing URL with percent/zone identifier in host: {url!r}"))

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if labels and _NUMERIC_IPV4_LABEL_RE.match(labels[-1]):
            raise ValueError(
                redact_text(f"Refusing non-canonical numeric IPv4 URL: {url!r}")
            ) from None
        return cleaned

    effective_ip = (
        ip.ipv4_mapped
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
        else ip
    )
    if not effective_ip.is_global:
        raise ValueError(redact_text(f"Refusing non-global IP URL: {url!r}"))

    return cleaned


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every redirect target via validate_http_url."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urljoin(req.full_url, newurl)
        validated = validate_http_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, validated)


def default_http_fetch(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
    """Fetch an HTTP(S) URL with SSRF validation, safe redirects, and a response size cap."""
    validated_url = validate_http_url(url)
    validated_timeout = _validate_timeout(timeout_s)

    opener = urllib.request.build_opener(_SafeRedirectHandler())
    request = urllib.request.Request(validated_url, headers=dict(headers), method="GET")
    try:
        with opener.open(request, timeout=validated_timeout) as response:
            data = bytes(response.read(MAX_RESPONSE_BYTES + 1))
    except ValueError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OSError(
            redact_text(f"HTTP fetch failed for {validated_url}: {exc}")
        ) from exc

    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError(
            redact_text(
                f"Response from {validated_url} exceeded maximum size of {MAX_RESPONSE_BYTES} bytes"
            )
        )
    return data


def _with_query_param(url: str, key: str, value: str) -> str:
    parsed = urlsplit(url)
    params = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != key]
    params.append((key, value))
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urlencode(params), parsed.fragment)
    )


def _extract_page_entries(payload: Any, url: str) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [dict(item) for item in payload if isinstance(item, Mapping)]
    if isinstance(payload, Mapping):
        for key in _WRAPPER_KEYS:
            if key in payload:
                raw_items = payload[key]
                if not isinstance(raw_items, list):
                    raise ValueError(
                        redact_text(
                            f"Expected list for key {key!r} in response from {url}"
                        )
                    )
                return [dict(item) for item in raw_items if isinstance(item, Mapping)]
    raise ValueError(
        redact_text(
            f"Unsupported registry JSON structure from {url}: "
            "expected a list or object with 'servers', 'items', 'entries', or 'data'"
        )
    )


def _extract_next_url(
    payload: Mapping[str, Any],
    *,
    base_url: str,
    current_url: str,
    seen_cursors: set[str],
) -> str | None:
    metadata = payload.get("metadata")
    metadata_map = metadata if isinstance(metadata, Mapping) else {}

    # 1. Explicit next URL (top-level or nested in metadata).
    raw_next = payload.get("next")
    if not isinstance(raw_next, str) or not raw_next.strip():
        raw_next = metadata_map.get("next")
    if isinstance(raw_next, str) and raw_next.strip():
        resolved = urljoin(current_url, raw_next.strip())
        validated_next = validate_http_url(resolved)
        if _origin_tuple(validated_next) != _origin_tuple(base_url):
            raise ValueError(
                redact_text(
                    f"Refusing cross-origin pagination URL {validated_next!r} "
                    f"(expected same origin as {base_url!r})"
                )
            )
        return validated_next

    # 2. Cursor-based pagination (metadata.next_cursor/nextCursor, top-level, or pageInfo).
    cursor: str | None = None
    for candidate in (
        metadata_map.get("next_cursor"),
        metadata_map.get("nextCursor"),
        payload.get("next_cursor"),
        payload.get("nextCursor"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            cursor = candidate.strip()
            break

    if cursor is None:
        page_info = payload.get("pageInfo")
        if isinstance(page_info, Mapping) and page_info.get("hasNextPage", True) is not False:
            end_cursor = page_info.get("endCursor")
            if isinstance(end_cursor, str) and end_cursor.strip():
                cursor = end_cursor.strip()

    if cursor is not None:
        if cursor in seen_cursors:
            return None
        seen_cursors.add(cursor)
        return validate_http_url(_with_query_param(base_url, "cursor", cursor))

    # 3. Page-number pagination (pagination.page < pagination.totalPages).
    pagination = payload.get("pagination")
    if isinstance(pagination, Mapping):
        page = pagination.get("page")
        total_pages = pagination.get("totalPages")
        if total_pages is None:
            total_pages = pagination.get("total_pages")
        if (
            isinstance(page, int)
            and not isinstance(page, bool)
            and isinstance(total_pages, int)
            and not isinstance(total_pages, bool)
            and page < total_pages
        ):
            return validate_http_url(_with_query_param(current_url, "page", str(page + 1)))

    return None


def fetch_registry_pages(
    source: HarvestSource,
    *,
    base_url: str | None = None,
    max_pages: int = 10,
    timeout_s: float = 15.0,
    fetcher: HttpFetcher | None = None,
) -> list[dict[str, Any]]:
    """Fetch paginated raw server entries from an MCP registry HTTP API."""
    if source not in DEFAULT_REGISTRY_ENDPOINTS:
        raise ValueError(redact_text(f"Unsupported harvest source: {source!r}"))
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
        raise ValueError(f"max_pages must be an integer >= 1, got {max_pages!r}")
    validated_timeout = _validate_timeout(timeout_s)

    initial_url = validate_http_url(
        base_url if base_url is not None else DEFAULT_REGISTRY_ENDPOINTS[source]
    )
    http_fetch = fetcher if fetcher is not None else default_http_fetch
    headers: dict[str, str] = {
        "User-Agent": RESEARCH_USER_AGENT,
        "Accept": "application/json",
    }

    entries: list[dict[str, Any]] = []
    current_url = initial_url
    seen_urls: set[str] = {initial_url}
    seen_cursors: set[str] = set()

    for _ in range(max_pages):
        raw_bytes = http_fetch(current_url, headers, validated_timeout)
        if len(raw_bytes) > MAX_RESPONSE_BYTES:
            raise ValueError(
                redact_text(
                    f"Response from {current_url} exceeded maximum size of "
                    f"{MAX_RESPONSE_BYTES} bytes"
                )
            )
        try:
            payload: Any = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                redact_text(f"Invalid JSON response from {current_url}: {exc}")
            ) from exc

        entries.extend(_extract_page_entries(payload, current_url))

        if not isinstance(payload, Mapping):
            break

        next_url = _extract_next_url(
            payload,
            base_url=initial_url,
            current_url=current_url,
            seen_cursors=seen_cursors,
        )
        if next_url is None or next_url in seen_urls:
            break
        seen_urls.add(next_url)
        current_url = next_url

    return entries


def _validate_npm_package_name(package_name: str) -> str:
    if not isinstance(package_name, str):
        raise ValueError("npm package name must be a string")
    cleaned = package_name.strip().lower()
    if (
        not cleaned
        or ".." in cleaned
        or any(ch.isspace() for ch in cleaned)
        or not _NPM_PKG_RE.match(cleaned)
    ):
        raise ValueError(redact_text(f"Invalid npm package name: {package_name!r}"))
    return cleaned


def _validate_pypi_package_name(package_name: str) -> str:
    if not isinstance(package_name, str):
        raise ValueError("PyPI package name must be a string")
    cleaned = package_name.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned) or not _PYPI_PKG_RE.match(cleaned):
        raise ValueError(redact_text(f"Invalid PyPI package name: {package_name!r}"))
    return _PEP503_SEP_RE.sub("-", cleaned).lower()


def fetch_npm_latest_version(
    package_name: str,
    *,
    timeout_s: float = 10.0,
    fetcher: HttpFetcher | None = None,
) -> str | None:
    """Fetch the latest published version of an npm package, or None on lookup failure."""
    validated_timeout = _validate_timeout(timeout_s)
    normalized = _validate_npm_package_name(package_name)
    encoded_pkg = quote(normalized, safe="@")
    url = validate_http_url(f"https://registry.npmjs.org/{encoded_pkg}/latest")

    http_fetch = fetcher if fetcher is not None else default_http_fetch
    headers: dict[str, str] = {
        "User-Agent": RESEARCH_USER_AGENT,
        "Accept": "application/json",
    }

    try:
        raw_bytes = http_fetch(url, headers, validated_timeout)
        payload: Any = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None

    if not isinstance(payload, Mapping):
        return None
    version = payload.get("version")
    if isinstance(version, str) and version.strip():
        return version.strip()
    return None


def fetch_pypi_latest_version(
    package_name: str,
    *,
    timeout_s: float = 10.0,
    fetcher: HttpFetcher | None = None,
) -> str | None:
    """Fetch the latest published version of a PyPI package, or None on lookup failure."""
    validated_timeout = _validate_timeout(timeout_s)
    normalized = _validate_pypi_package_name(package_name)
    encoded_pkg = quote(normalized, safe="")
    url = validate_http_url(f"https://pypi.org/pypi/{encoded_pkg}/json")

    http_fetch = fetcher if fetcher is not None else default_http_fetch
    headers: dict[str, str] = {
        "User-Agent": RESEARCH_USER_AGENT,
        "Accept": "application/json",
    }

    try:
        raw_bytes = http_fetch(url, headers, validated_timeout)
        payload: Any = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None

    if not isinstance(payload, Mapping):
        return None
    info = payload.get("info")
    if not isinstance(info, Mapping):
        return None
    version = info.get("version")
    if isinstance(version, str) and version.strip():
        return version.strip()
    return None


def harvest_registry(
    source: HarvestSource,
    store: ObservatoryStore,
    *,
    base_url: str | None = None,
    max_pages: int = 10,
    timeout_s: float = 15.0,
    fetcher: HttpFetcher | None = None,
) -> tuple[int, int]:
    """Harvest entries from a registry source, normalize/deduplicate, and upsert into store."""
    raw_entries = fetch_registry_pages(
        source,
        base_url=base_url,
        max_pages=max_pages,
        timeout_s=timeout_s,
        fetcher=fetcher,
    )
    records = parse_catalog_entries(raw_entries, source_name=source)
    skipped_invalid = sum(
        1 for entry in raw_entries if not parse_catalog_entries([entry], source_name=source)
    )
    for record in records:
        store.upsert_target(record)
    return len(records), skipped_invalid
