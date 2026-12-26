from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from vetlock.mcp_client import LiveDependencyError, fetch_tools_with_info
from vetlock.models import ServerConfig, ToolDef
from vetlock.observatory.drift import Tier3Reviewer, classify_tool_diff
from vetlock.observatory.models import DriftEvent, TargetRecord
from vetlock.observatory.store import ObservatoryStore
from vetlock.redaction import redact_text

__all__ = [
    "RESEARCH_USER_AGENT",
    "PollSummary",
    "ToolFetcher",
    "is_opted_out",
    "load_opt_out_patterns",
    "poll_targets",
]

RESEARCH_USER_AGENT = "VetLock-Observatory/0.4.0 (+https://vetlock.dev/observatory-optout)"
_OBSERVATORY_SOURCE = Path("<observatory>")

ToolFetcher = Callable[[ServerConfig, float], Awaitable[list[ToolDef]]]


@dataclass(frozen=True)
class PollSummary:
    """Aggregate outcome counts for a longitudinal remote MCP polling run."""

    polled: int
    succeeded: int
    failed: int
    skipped_opt_out: int
    drifts_detected: int


def load_opt_out_patterns(path: Path) -> tuple[str, ...]:
    """Load lowercase opt-out URL/domain patterns, ignoring blank and '#' comment lines."""
    patterns: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        cleaned = raw_line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        patterns.append(cleaned.lower())
    return tuple(patterns)


def _normalize_url_parts(raw: str) -> tuple[str, str, str, str, str] | None:
    """Return (scheme, netloc, hostname, path, query) for a URL containing '://'."""
    cleaned = raw.strip()
    if not cleaned or "://" not in cleaned:
        return None
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None
    hostname = parsed.hostname
    if not hostname:
        return None
    scheme = parsed.scheme.lower()
    host = hostname.lower().rstrip(".")
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    host_part = f"[{host}]" if ":" in host else host
    netloc = f"{host_part}:{port}" if port is not None else host_part
    path = parsed.path.rstrip("/")
    return (scheme, netloc, host, path, parsed.query)


def _matches_domain(host: str, domain: str) -> bool:
    """Return True when host equals domain or is a dot-bounded subdomain of domain."""
    return host == domain or host.endswith(f".{domain}")


def _extract_target_host(
    target: TargetRecord,
    raw_endpoint: str,
    target_parts: tuple[str, str, str, str, str] | None,
) -> str | None:
    if target_parts is not None:
        return target_parts[2]
    if target.kind == "remote_mcp" and "@" not in raw_endpoint.split("/", 1)[0]:
        try:
            hostname = urlsplit(f"//{raw_endpoint}").hostname
        except ValueError:
            return None
        return hostname.lower().rstrip(".") if hostname else None
    return None


def is_opted_out(target: TargetRecord, opt_out_patterns: Sequence[str]) -> bool:
    """Return True if target matches any exact URL, domain suffix, or '*.' wildcard pattern."""
    if not opt_out_patterns:
        return False

    raw_endpoint = target.endpoint_or_pkg.strip()
    raw_endpoint_lower = raw_endpoint.lower()
    target_parts = _normalize_url_parts(raw_endpoint)
    target_host = _extract_target_host(target, raw_endpoint, target_parts)

    for raw_pattern in opt_out_patterns:
        pattern = raw_pattern.strip().lower()
        if not pattern or pattern.startswith("#"):
            continue

        if raw_endpoint_lower == pattern:
            return True

        if "://" in pattern:
            pat_parts = _normalize_url_parts(pattern)
            if (
                pat_parts is not None
                and target_parts is not None
                and target_parts[:4] == pat_parts[:4]
                and (not pat_parts[4] or target_parts[4] == pat_parts[4])
            ):
                return True
            continue

        candidate = pattern.rstrip("/")
        if candidate.startswith("*."):
            rest = candidate[2:]
            if "/" in rest:
                if target_parts is None:
                    continue
                pat_parts = _normalize_url_parts(f"{target_parts[0]}://{rest}")
                if pat_parts is None:
                    continue
                domain = pat_parts[2]
                if (
                    domain
                    and _matches_domain(target_parts[2], domain)
                    and target_parts[3] == pat_parts[3]
                    and (not pat_parts[4] or target_parts[4] == pat_parts[4])
                ):
                    return True
                continue
            domain = rest.strip(".")
            if domain and target_host is not None and _matches_domain(target_host, domain):
                return True
            continue

        if "/" in candidate:
            if target_parts is not None:
                pat_host_path = _normalize_url_parts(f"{target_parts[0]}://{candidate}")
                if (
                    pat_host_path is not None
                    and target_parts[1:4] == pat_host_path[1:4]
                    and (not pat_host_path[4] or target_parts[4] == pat_host_path[4])
                ):
                    return True
            continue

        domain = candidate.strip(".")
        if not domain or target_host is None:
            continue

        if ":" in domain:
            try:
                has_port = urlsplit(f"//{domain}").port is not None
            except ValueError:
                continue
            if has_port:
                if target_parts is not None:
                    pat_host_port = _normalize_url_parts(f"{target_parts[0]}://{domain}")
                    if pat_host_port is not None and target_parts[1] == pat_host_port[1]:
                        return True
                continue
            if target_host == domain.strip("[]"):
                return True
            continue

        if _matches_domain(target_host, domain):
            return True

    return False


def _sort_tools(tools: Sequence[ToolDef]) -> list[ToolDef]:
    return sorted(
        tools,
        key=lambda tool: (
            tool.name,
            tool.description,
            json.dumps(tool.input_schema, sort_keys=True),
        ),
    )


def _serialize_tools(tools: Sequence[ToolDef]) -> str:
    payload = [
        {
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.input_schema,
        }
        for tool in tools
    ]
    return json.dumps(payload, sort_keys=True)


def _deserialize_tools(tools_json: str, server_key: str) -> list[ToolDef]:
    raw = json.loads(tools_json)
    if not isinstance(raw, list):
        return []
    tools: list[ToolDef] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        raw_schema = item.get("input_schema")
        input_schema = dict(raw_schema) if isinstance(raw_schema, Mapping) else {}
        raw_name = item.get("name")
        raw_desc = item.get("description")
        tools.append(
            ToolDef(
                server_key=server_key,
                name="" if raw_name is None else str(raw_name),
                description="" if raw_desc is None else str(raw_desc),
                input_schema=input_schema,
                source=_OBSERVATORY_SOURCE,
            )
        )
    return tools


def _validate_poll_url(url: str) -> str | None:
    """Reject non-HTTP(S) schemes and non-global IP literals before polling."""
    cleaned = url.strip()
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        return f"Invalid remote URL: {exc}"
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return f"Unsupported remote URL scheme: {scheme or '<missing>'}"
    host = parsed.hostname
    if not host:
        return "Remote URL missing hostname"
    cleaned_host = host.lower().rstrip(".").strip("[]")
    try:
        ip = ipaddress.ip_address(cleaned_host)
    except ValueError:
        return None
    is_global = (
        ip.ipv4_mapped.is_global
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
        else ip.is_global
    )
    if not is_global:
        return f"Refusing to poll non-global IP address: {cleaned_host}"
    return None


async def poll_targets(
    store: ObservatoryStore,
    *,
    targets: Sequence[TargetRecord] | None = None,
    opt_out_patterns: Sequence[str] = (),
    fetcher: ToolFetcher | None = None,
    reviewer: Tier3Reviewer | None = None,
    timeout_s: float = 15.0,
    concurrency: int = 8,
) -> PollSummary:
    """Poll remote MCP targets read-only (initialize + tools/list) and record drift events."""
    selected_targets = (
        store.list_targets(kind="remote_mcp", active_only=True)
        if targets is None
        else targets
    )

    to_poll: list[TargetRecord] = []
    skipped_opt_out = 0
    for target in selected_targets:
        if target.kind != "remote_mcp":
            continue
        if is_opted_out(target, opt_out_patterns):
            skipped_opt_out += 1
            continue
        to_poll.append(target)

    if not to_poll:
        return PollSummary(
            polled=0,
            succeeded=0,
            failed=0,
            skipped_opt_out=skipped_opt_out,
            drifts_detected=0,
        )

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def _poll_one(target: TargetRecord) -> tuple[int, int, int, int]:
        async with semaphore:
            validation_error = _validate_poll_url(target.endpoint_or_pkg)
            if validation_error is not None:
                store.record_snapshot(
                    target.canonical_id,
                    server_version=None,
                    tools_sha256="",
                    tools_json="[]",
                    error=redact_text(validation_error),
                )
                return (1, 0, 1, 0)

            cfg = ServerConfig(
                client="observatory",
                name=target.canonical_id,
                source=_OBSERVATORY_SOURCE,
                url=target.endpoint_or_pkg,
                headers={"User-Agent": RESEARCH_USER_AGENT},
            )
            new_version: str | None = None
            try:
                if fetcher is None:
                    fetched_tools, new_version = await fetch_tools_with_info(cfg, timeout_s)
                else:
                    fetched_tools = await fetcher(cfg, timeout_s)
            except LiveDependencyError:
                raise
            except Exception as exc:
                error_msg = str(exc) or type(exc).__name__
                store.record_snapshot(
                    target.canonical_id,
                    server_version=None,
                    tools_sha256="",
                    tools_json="[]",
                    error=redact_text(error_msg),
                )
                return (1, 0, 1, 0)

            ordered_tools = _sort_tools(fetched_tools)
            tools_json = _serialize_tools(ordered_tools)
            new_sha256 = hashlib.sha256(tools_json.encode("utf-8")).hexdigest()

            # Perform DB reads/writes synchronously on the event loop thread with no awaits.
            prev = store.latest_successful_snapshot(target.canonical_id)
            new_snapshot = store.record_snapshot(
                target.canonical_id,
                server_version=new_version,
                tools_sha256=new_sha256,
                tools_json=tools_json,
            )

            drifts = 0
            if prev is not None and prev.tools_sha256 != new_sha256:
                old_tools = _deserialize_tools(prev.tools_json, cfg.key)
                findings = classify_tool_diff(
                    old_tools,
                    ordered_tools,
                    old_version=prev.server_version,
                    new_version=new_version,
                    reviewer=reviewer,
                )
                detected_at = datetime.now(UTC).isoformat()
                for finding in findings:
                    if finding.tier == "noise":
                        continue
                    store.record_drift(
                        DriftEvent(
                            id=0,
                            canonical_id=target.canonical_id,
                            detected_at=detected_at,
                            old_snapshot_id=prev.id,
                            new_snapshot_id=new_snapshot.id,
                            tool_name=finding.tool_name,
                            tier=finding.tier,
                            severity=finding.severity,
                            unversioned_mutation=finding.unversioned_mutation,
                            added_text=finding.added_text,
                            rule_ids=finding.rule_ids,
                            summary=finding.summary,
                        )
                    )
                    drifts += 1

            return (1, 1, 0, drifts)

    results = await asyncio.gather(*(_poll_one(target) for target in to_poll))
    polled = sum(item[0] for item in results)
    succeeded = sum(item[1] for item in results)
    failed = sum(item[2] for item in results)
    drifts_detected = sum(item[3] for item in results)

    return PollSummary(
        polled=polled,
        succeeded=succeeded,
        failed=failed,
        skipped_opt_out=skipped_opt_out,
        drifts_detected=drifts_detected,
    )
