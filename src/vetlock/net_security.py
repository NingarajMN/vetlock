from __future__ import annotations

import asyncio
import ipaddress
import math
import re
import socket
import urllib.error
import urllib.request
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from http.client import HTTPMessage
from typing import IO, Any, Literal
from urllib.parse import urljoin, urlsplit

from vetlock.redaction import redact_text, sanitize_url_for_display

__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_TIMEOUT_S",
    "DestinationBlockedError",
    "DnsResolver",
    "NetworkPolicy",
    "SafeRedirectHandler",
    "ValidatedDestination",
    "default_dns_resolver",
    "make_httpx_ssrf_hook",
    "safe_http_fetch",
    "validate_destination_url",
    "validate_timeout",
]

NetworkPolicy = Literal["public", "private", "local_approved"]
DnsResolver = Callable[[str, int], Sequence[str]]

DEFAULT_MAX_TIMEOUT_S = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024

_VALID_POLICIES: frozenset[str] = frozenset({"public", "private", "local_approved"})
_NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]*|[0-9]+)$")

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Unconditionally blocked under every policy: link-local, cloud IMDS,
# this-host/unspecified, multicast, and reserved ranges.
_ALWAYS_BLOCKED_NETWORKS: tuple[_IPNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud IMDS
    ipaddress.ip_network("169.254.0.0/16"),  # IPv4 link-local / cloud IMDS
    ipaddress.ip_network("224.0.0.0/4"),  # IPv4 multicast (is_global is True in 3.12)
    ipaddress.ip_network("240.0.0.0/4"),  # IPv4 reserved / broadcast
    ipaddress.ip_network("::/128"),  # IPv6 unspecified
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS EC2 IPv6 IMDS
    ipaddress.ip_network("ff00::/8"),  # IPv6 multicast (is_global is True in 3.12)
)

_LOOPBACK_NETWORKS: tuple[_IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

_PRIVATE_NETWORKS: tuple[_IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_CGNAT_NETWORK: _IPNetwork = ipaddress.ip_network("100.64.0.0/10")


class DestinationBlockedError(ValueError):
    """Raised when a destination URL or resolved IP violates the network policy."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))


@dataclass(frozen=True)
class ValidatedDestination:
    """Validated HTTP(S) destination metadata produced by validate_destination_url."""

    url: str
    scheme: str
    host: str
    port: int
    resolved_ips: tuple[str, ...]
    policy: NetworkPolicy


def _in_networks(ip: _IPAddress, networks: tuple[_IPNetwork, ...]) -> bool:
    return any(ip.version == net.version and ip in net for net in networks)


def _unwrap_ip(ip: _IPAddress) -> _IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _check_ip_allowed(raw_ip: _IPAddress, policy: NetworkPolicy, url: str) -> str:
    ip = _unwrap_ip(raw_ip)
    is_loopback = ip.is_loopback or _in_networks(ip, _LOOPBACK_NETWORKS)

    safe_url = sanitize_url_for_display(url)
    if (
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or (ip.is_reserved and not is_loopback)
        or _in_networks(ip, _ALWAYS_BLOCKED_NETWORKS)
    ):
        raise DestinationBlockedError(
            f"Refusing blocked non-global IP address {ip} under policy {policy!r}: {safe_url!r}"
        )

    is_private = _in_networks(ip, _PRIVATE_NETWORKS)
    is_cgnat = ip.version == _CGNAT_NETWORK.version and ip in _CGNAT_NETWORK

    if policy == "public":
        if is_loopback or is_private or is_cgnat or not ip.is_global:
            raise DestinationBlockedError(
                f"Refusing non-global IP URL: {safe_url!r} (resolved {ip})"
            )
    elif policy == "private":
        if is_loopback:
            raise DestinationBlockedError(
                f"Refusing loopback IP URL under policy {policy!r}: {safe_url!r} (resolved {ip})"
            )
        if not (is_private or ip.is_global):
            raise DestinationBlockedError(
                f"Refusing non-global IP URL under policy {policy!r}: {safe_url!r} (resolved {ip})"
            )
    else:  # policy == "local_approved"
        if not (is_loopback or is_private or ip.is_global):
            raise DestinationBlockedError(
                f"Refusing non-global IP URL under policy {policy!r}: {safe_url!r} (resolved {ip})"
            )

    return str(ip)


def default_dns_resolver(host: str, port: int) -> tuple[str, ...]:
    """Resolve host:port via socket.getaddrinfo and return unique IP address strings."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: set[str] = set()
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return tuple(ips)


def validate_timeout(timeout_s: float, *, max_s: float = DEFAULT_MAX_TIMEOUT_S) -> float:
    """Validate that timeout_s is a finite positive non-bool number <= max_s."""
    if (
        isinstance(max_s, bool)
        or not isinstance(max_s, (int, float))
        or not math.isfinite(max_s)
        or max_s <= 0
    ):
        raise ValueError(f"max_s must be a positive finite number, got {max_s!r}")
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
        or timeout_s > max_s
    ):
        raise ValueError(
            redact_text(
                f"timeout_s must be a positive finite number <= {max_s:g}, got {timeout_s!r}"
            )
        )
    return float(timeout_s)


def validate_destination_url(
    url: str,
    *,
    policy: NetworkPolicy = "public",
    allow_http: bool = False,
    allow_userinfo: bool = False,
    resolve_dns: bool = False,
    resolver: DnsResolver | None = None,
) -> ValidatedDestination:
    """Validate an HTTP(S) destination URL and optionally every DNS-resolved IP."""
    if policy not in _VALID_POLICIES:
        raise ValueError(f"Unsupported network policy: {policy!r}")
    if not isinstance(url, str):
        raise DestinationBlockedError("URL must be a string")

    cleaned = url.strip()
    safe_url = sanitize_url_for_display(url)
    if (
        not cleaned
        or any(
            ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in url
        )
        or any(ch.isspace() for ch in cleaned)
    ):
        raise DestinationBlockedError(f"Invalid HTTP URL: {safe_url!r}")

    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise DestinationBlockedError(f"Malformed HTTP URL {safe_url!r}: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise DestinationBlockedError(f"Unsupported URL scheme in {safe_url!r}")
    if scheme == "http" and not allow_http:
        raise DestinationBlockedError(f"Refusing plaintext http:// URL: {safe_url!r}")

    if "\\" in parsed.netloc:
        raise DestinationBlockedError(
            f"Refusing URL with backslash in authority: {safe_url!r}"
        )

    if not allow_userinfo and (parsed.username is not None or parsed.password is not None):
        raise DestinationBlockedError(
            f"Refusing URL containing userinfo credentials: {safe_url!r}"
        )

    hostname = parsed.hostname
    if not hostname:
        raise DestinationBlockedError(f"URL missing hostname: {safe_url!r}")

    if port == 0:
        raise DestinationBlockedError(f"Invalid port 0 in URL: {safe_url!r}")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)

    if "%" in hostname:
        raise DestinationBlockedError(
            f"Refusing URL with percent/zone identifier in host: {safe_url!r}"
        )

    host = hostname.lower().rstrip(".").strip("[]")
    if not host:
        raise DestinationBlockedError(f"URL missing hostname: {safe_url!r}")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".").strip("[]")
        except UnicodeError as exc:
            raise DestinationBlockedError(
                f"Refusing URL with invalid IDNA hostname: {safe_url!r}"
            ) from exc
    if not host:
        raise DestinationBlockedError(f"URL missing hostname: {safe_url!r}")
    if "%" in host:
        raise DestinationBlockedError(
            f"Refusing URL with percent/zone identifier in host: {safe_url!r}"
        )

    if policy != "local_approved" and (host == "localhost" or host.endswith(".localhost")):
        raise DestinationBlockedError(f"Refusing localhost URL: {safe_url!r}")

    literal_ip: _IPAddress | None
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None
        labels = host.split(".")
        if labels and _NUMERIC_IPV4_LABEL_RE.match(labels[-1]):
            raise DestinationBlockedError(
                f"Refusing non-canonical numeric IPv4 URL: {safe_url!r}"
            ) from None

    if literal_ip is not None:
        normalized_ip = _check_ip_allowed(literal_ip, policy, cleaned)
        return ValidatedDestination(
            url=cleaned,
            scheme=scheme,
            host=host,
            port=effective_port,
            resolved_ips=(normalized_ip,),
            policy=policy,
        )

    if not resolve_dns:
        return ValidatedDestination(
            url=cleaned,
            scheme=scheme,
            host=host,
            port=effective_port,
            resolved_ips=(),
            policy=policy,
        )

    safe_cleaned = sanitize_url_for_display(cleaned)
    active_resolver = default_dns_resolver if resolver is None else resolver
    try:
        raw_ips = active_resolver(host, effective_port)
    except OSError as exc:
        raise DestinationBlockedError(
            f"DNS resolution failed for {host} ({safe_cleaned!r}): {exc}"
        ) from exc

    if not raw_ips:
        raise DestinationBlockedError(
            f"DNS resolution returned no IP addresses for {host}: {safe_cleaned!r}"
        )

    validated_ips: list[str] = []
    seen_ips: set[str] = set()
    for raw_ip in raw_ips:
        if "%" in raw_ip:
            raise DestinationBlockedError(
                f"Refusing resolved IP with zone identifier for {host}: {safe_cleaned!r}"
            )
        try:
            parsed_ip = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise DestinationBlockedError(
                f"Invalid resolved IP address {raw_ip!r} for {host}: {safe_cleaned!r}"
            ) from exc
        normalized_ip = _check_ip_allowed(parsed_ip, policy, cleaned)
        if normalized_ip not in seen_ips:
            seen_ips.add(normalized_ip)
            validated_ips.append(normalized_ip)

    return ValidatedDestination(
        url=cleaned,
        scheme=scheme,
        host=host,
        port=effective_port,
        resolved_ips=tuple(validated_ips),
        policy=policy,
    )


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every hop and blocks HTTPS->HTTP downgrades."""

    def __init__(
        self,
        *,
        policy: NetworkPolicy = "public",
        allow_http: bool = False,
        allow_userinfo: bool = False,
        resolve_dns: bool = True,
        resolver: DnsResolver | None = None,
    ) -> None:
        super().__init__()
        self._policy = policy
        self._allow_http = allow_http
        self._allow_userinfo = allow_userinfo
        self._resolve_dns = resolve_dns
        self._resolver = resolver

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
        prev_scheme = urlsplit(req.full_url).scheme.lower()
        dest = validate_destination_url(
            resolved,
            policy=self._policy,
            allow_http=self._allow_http,
            allow_userinfo=self._allow_userinfo,
            resolve_dns=self._resolve_dns,
            resolver=self._resolver,
        )
        if prev_scheme == "https" and dest.scheme == "http":
            raise DestinationBlockedError(
                "Refusing HTTPS to HTTP redirect downgrade from "
                f"{sanitize_url_for_display(req.full_url)!r} to "
                f"{sanitize_url_for_display(dest.url)!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, dest.url)


def safe_http_fetch(
    url: str,
    headers: Mapping[str, str],
    timeout_s: float,
    *,
    policy: NetworkPolicy = "public",
    allow_http: bool = False,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    resolver: DnsResolver | None = None,
) -> bytes:
    """Fetch an HTTP(S) URL with SSRF validation, safe redirects, and a response size cap."""
    dest = validate_destination_url(
        url,
        policy=policy,
        allow_http=allow_http,
        allow_userinfo=False,
        resolve_dns=True,
        resolver=resolver,
    )
    validated_timeout = validate_timeout(timeout_s)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError(f"max_bytes must be a positive integer, got {max_bytes!r}")

    handler = SafeRedirectHandler(
        policy=policy,
        allow_http=allow_http,
        allow_userinfo=False,
        resolve_dns=True,
        resolver=resolver,
    )
    opener = urllib.request.build_opener(handler)
    request = urllib.request.Request(dest.url, headers=dict(headers), method="GET")
    try:
        with opener.open(request, timeout=validated_timeout) as response:
            data = bytes(response.read(max_bytes + 1))
    except ValueError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OSError(
            redact_text(f"HTTP fetch failed for {sanitize_url_for_display(dest.url)}: {exc}")
        ) from exc

    if len(data) > max_bytes:
        raise ValueError(
            redact_text(
                f"Response from {sanitize_url_for_display(dest.url)} exceeded maximum size "
                f"of {max_bytes} bytes"
            )
        )
    return data


def make_httpx_ssrf_hook(
    *,
    policy: NetworkPolicy = "public",
    allow_http: bool = False,
    allow_userinfo: bool = False,
    resolver: DnsResolver | None = None,
    on_url_check: Callable[[str], None] | None = None,
) -> Callable[[Any], Awaitable[None]]:
    """Build an async httpx request event hook that validates every outgoing request URL."""

    async def _ssrf_hook(request: Any) -> None:
        raw_url = str(request.url)
        await asyncio.to_thread(
            validate_destination_url,
            raw_url,
            policy=policy,
            allow_http=allow_http,
            allow_userinfo=allow_userinfo,
            resolve_dns=True,
            resolver=resolver,
        )
        if on_url_check is not None:
            on_url_check(raw_url)

    return _ssrf_hook
