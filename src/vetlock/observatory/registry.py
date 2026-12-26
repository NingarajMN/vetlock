from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from vetlock.observatory.models import TargetKind, TargetRecord
from vetlock.observatory.store import ObservatoryStore
from vetlock.redaction import redact_text

__all__ = [
    "canonical_target_id",
    "import_catalog_file",
    "normalize_remote_url",
    "normalize_repo_url",
    "parse_catalog_entries",
]

_PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {
        "placeholder",
        "todo",
        "changeme",
        "tbd",
        "none",
        "null",
        "n/a",
        "your-url",
        "your-server",
        "your-package",
        "your-repo",
    }
)

_PLACEHOLDER_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "your-server.example.com",
        "placeholder",
        "todo",
        "changeme",
    }
)

_TEMPLATE_CHARS: frozenset[str] = frozenset({"<", ">", "{", "}"})

_SCP_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(.+)$")
_NPM_PKG_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_PYPI_PKG_RE = re.compile(r"^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$")
_PEP503_SEP_RE = re.compile(r"[-_.]+")

_VALID_KINDS: frozenset[str] = frozenset({"remote_mcp", "npm_mcp", "pypi_mcp", "skill_repo"})
_REPO_SCHEMES: frozenset[str] = frozenset({"http", "https", "ssh", "git"})
_WRAPPER_KEYS: tuple[str, ...] = ("servers", "items", "entries")


def _contains_template_or_space(value: str) -> bool:
    return any(ch in _TEMPLATE_CHARS or ch.isspace() for ch in value)


def _is_non_global_ip(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return not ip.ipv4_mapped.is_global
    return not ip.is_global


def _is_placeholder_host(host: str, path: str) -> bool:
    if host in _PLACEHOLDER_HOSTS:
        return True
    if host.endswith(".localhost"):
        return True
    if host.startswith("your-") and host.endswith(".example.com"):
        return True
    if host == "example.com" and not path:
        return True
    if _is_non_global_ip(host):
        return True
    # Bare single-label hosts (no dot and not IPv6) cannot be valid public remote hosts.
    return ":" not in host and "." not in host


def normalize_remote_url(url: str) -> str:
    """Normalize and validate an HTTP(S) remote MCP endpoint URL."""
    if not isinstance(url, str):
        raise ValueError("Remote URL must be a string")
    cleaned = url.strip()
    if not cleaned or cleaned.lower() in _PLACEHOLDER_WORDS or _contains_template_or_space(cleaned):
        raise ValueError(redact_text(f"Invalid or placeholder remote URL: {url!r}"))

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(redact_text(f"Unsupported remote URL scheme: {url!r}"))

    host = parsed.hostname
    if not host:
        raise ValueError(redact_text(f"Remote URL missing hostname: {url!r}"))
    host = host.lower().rstrip(".")

    port = parsed.port
    if port == 0:
        raise ValueError(redact_text(f"Invalid port 0 in remote URL: {url!r}"))
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None

    path = parsed.path.rstrip("/")
    if _is_placeholder_host(host, path):
        raise ValueError(redact_text(f"Placeholder host in remote URL: {url!r}"))

    host_part = f"[{host}]" if ":" in host else host
    netloc = f"{host_part}:{port}" if port is not None else host_part
    return f"{scheme}://{netloc}{path}"


def normalize_repo_url(url: str) -> str:
    """Normalize a GitHub/GitLab/Git repository URL to canonical 'host/owner/repo'."""
    if not isinstance(url, str):
        raise ValueError("Repository URL must be a string")
    cleaned = url.strip()
    if not cleaned or cleaned.lower() in _PLACEHOLDER_WORDS or _contains_template_or_space(cleaned):
        raise ValueError(redact_text(f"Invalid or placeholder repository URL: {url!r}"))

    if cleaned.lower().startswith("git+"):
        cleaned = cleaned[4:]

    host: str
    raw_path: str
    scp_match = _SCP_REPO_RE.match(cleaned) if "://" not in cleaned else None
    if scp_match is not None:
        host = scp_match.group(1).lower().rstrip(".")
        raw_path = scp_match.group(2)
    elif "://" in cleaned:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in _REPO_SCHEMES or not parsed.hostname:
            raise ValueError(redact_text(f"Unsupported or incomplete repository URL: {url!r}"))
        host = parsed.hostname.lower().rstrip(".")
        raw_path = parsed.path
    else:
        host_candidate, sep, _ = cleaned.partition("/")
        if not sep or "." not in host_candidate:
            raise ValueError(redact_text(f"Invalid repository URL: {url!r}"))
        parsed = urlsplit(f"https://{cleaned}")
        if not parsed.hostname:
            raise ValueError(redact_text(f"Invalid repository URL: {url!r}"))
        host = parsed.hostname.lower().rstrip(".")
        raw_path = parsed.path

    if _is_placeholder_host(host, ""):
        raise ValueError(redact_text(f"Placeholder host in repository URL: {url!r}"))

    trimmed_path = raw_path.strip("/")
    if trimmed_path.lower().endswith(".git"):
        trimmed_path = trimmed_path[:-4].rstrip("/")

    segments = [seg.lower() for seg in trimmed_path.split("/") if seg]
    if len(segments) < 2:
        raise ValueError(redact_text(f"Repository URL missing owner/repo path: {url!r}"))
    if any(seg in {".", ".."} or seg in _PLACEHOLDER_WORDS for seg in segments):
        raise ValueError(redact_text(f"Invalid or placeholder repository path: {url!r}"))

    return f"{host}/{'/'.join(segments)}"


def _normalize_npm_package(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError("npm package name must be a string")
    cleaned = name.strip().lower()
    if (
        not cleaned
        or cleaned in _PLACEHOLDER_WORDS
        or _contains_template_or_space(cleaned)
        or not _NPM_PKG_RE.match(cleaned)
    ):
        raise ValueError(redact_text(f"Invalid or placeholder npm package name: {name!r}"))
    return cleaned


def _normalize_pypi_package(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError("PyPI package name must be a string")
    cleaned = name.strip()
    if (
        not cleaned
        or cleaned.lower() in _PLACEHOLDER_WORDS
        or _contains_template_or_space(cleaned)
        or not _PYPI_PKG_RE.match(cleaned)
    ):
        raise ValueError(redact_text(f"Invalid or placeholder PyPI package name: {name!r}"))
    normalized = _PEP503_SEP_RE.sub("-", cleaned).lower()
    if normalized in _PLACEHOLDER_WORDS:
        raise ValueError(redact_text(f"Placeholder PyPI package name: {name!r}"))
    return normalized


def canonical_target_id(kind: TargetKind, identifier: str) -> str:
    """Return the canonical deduplication ID for a target kind and raw identifier."""
    if kind == "remote_mcp":
        return f"remote:{normalize_remote_url(identifier)}"
    if kind == "npm_mcp":
        return f"npm:{_normalize_npm_package(identifier)}"
    if kind == "pypi_mcp":
        return f"pypi:{_normalize_pypi_package(identifier)}"
    if kind == "skill_repo":
        return f"skill:{normalize_repo_url(identifier)}"
    raise ValueError(redact_text(f"Unsupported target kind: {kind!r}"))


def _first_str(entry: Mapping[str, Any], keys: Sequence[str]) -> str | None:
    for key in keys:
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_repo_field(entry: Mapping[str, Any]) -> str | None:
    for key in ("repo_url", "repository", "repo"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, Mapping):
            nested = _first_str(value, ("url", "repo_url", "repository"))
            if nested is not None:
                return nested
    return None


def _extract_normalized_repo_url(entry: Mapping[str, Any]) -> str | None:
    raw_repo = _extract_repo_field(entry)
    if raw_repo is None:
        return None
    try:
        return f"https://{normalize_repo_url(raw_repo)}"
    except ValueError:
        return None


def _iter_remote_candidates(entry: Mapping[str, Any]) -> list[str]:
    candidates: list[str] = []
    for key in ("endpoint", "deploymentUrl", "remote_url", "url", "endpoint_or_pkg"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            candidates.append(value.strip())
    remotes = entry.get("remotes")
    if isinstance(remotes, Sequence) and not isinstance(remotes, (str, bytes)):
        for item in remotes:
            if isinstance(item, str) and item.strip():
                candidates.append(item.strip())
            elif isinstance(item, Mapping):
                remote_url = _first_str(item, ("url", "endpoint", "deploymentUrl"))
                if remote_url is not None:
                    candidates.append(remote_url)
    return candidates


def _iter_package_candidates(
    entry: Mapping[str, Any],
    *,
    registry_filter: str | None = None,
) -> list[tuple[TargetKind, str]]:
    candidates: list[tuple[TargetKind, str]] = []

    if registry_filter in (None, "npm"):
        for key in ("npmPackage", "npm_package"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                candidates.append(("npm_mcp", value.strip()))

    if registry_filter in (None, "pypi"):
        for key in ("pypiPackage", "pypi_package"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                candidates.append(("pypi_mcp", value.strip()))

    if registry_filter is not None:
        pkg_val = _first_str(entry, ("package", "identifier", "endpoint_or_pkg"))
        if pkg_val is not None:
            target_kind: TargetKind = "npm_mcp" if registry_filter == "npm" else "pypi_mcp"
            candidates.append((target_kind, pkg_val))

    packages = entry.get("packages")
    if isinstance(packages, Sequence) and not isinstance(packages, (str, bytes)):
        for item in packages:
            if not isinstance(item, Mapping):
                continue
            reg = _first_str(item, ("registryType", "registry_name", "registry", "type"))
            pkg_name = _first_str(item, ("identifier", "name", "package"))
            if reg is None or pkg_name is None:
                continue
            reg_lower = reg.lower()
            if reg_lower == "npm" and registry_filter in (None, "npm"):
                candidates.append(("npm_mcp", pkg_name))
            elif reg_lower == "pypi" and registry_filter in (None, "pypi"):
                candidates.append(("pypi_mcp", pkg_name))

    return candidates


def _try_remote(candidates: Sequence[str]) -> tuple[TargetKind, str, str] | None:
    for candidate in candidates:
        try:
            normalized = normalize_remote_url(candidate)
            return ("remote_mcp", normalized, f"remote:{normalized}")
        except ValueError:
            continue
    return None


def _try_packages(
    candidates: Sequence[tuple[TargetKind, str]],
) -> tuple[TargetKind, str, str] | None:
    for pkg_kind, pkg_name in candidates:
        try:
            cid = canonical_target_id(pkg_kind, pkg_name)
            _, _, normalized = cid.partition(":")
            return (pkg_kind, normalized, cid)
        except ValueError:
            continue
    return None


def _try_repo(candidates: Sequence[str]) -> tuple[TargetKind, str, str] | None:
    for candidate in candidates:
        try:
            normalized = normalize_repo_url(candidate)
            return ("skill_repo", normalized, f"skill:{normalized}")
        except ValueError:
            continue
    return None


def _resolve_target_identity(
    entry: Mapping[str, Any],
) -> tuple[TargetKind, str, str] | None:
    raw_kind = entry.get("kind")
    if raw_kind is not None:
        if not isinstance(raw_kind, str) or raw_kind not in _VALID_KINDS:
            return None
        if raw_kind == "remote_mcp":
            return _try_remote(_iter_remote_candidates(entry))
        if raw_kind == "npm_mcp":
            pkg_candidates = _iter_package_candidates(entry, registry_filter="npm")
            qname = _first_str(entry, ("qualifiedName",))
            if qname is not None:
                pkg_candidates.append(("npm_mcp", qname))
            return _try_packages(pkg_candidates)
        if raw_kind == "pypi_mcp":
            return _try_packages(_iter_package_candidates(entry, registry_filter="pypi"))
        repo_candidates: list[str] = []
        repo_field = _extract_repo_field(entry)
        if repo_field is not None:
            repo_candidates.append(repo_field)
        for key in ("url", "endpoint_or_pkg"):
            val = _first_str(entry, (key,))
            if val is not None:
                repo_candidates.append(val)
        return _try_repo(repo_candidates)

    # Implicit kind resolution across Official Registry, Smithery, Glama, and flat dicts.
    explicit_remote_candidates: list[str] = []
    has_explicit_remote_field = False
    for key in ("endpoint", "deploymentUrl", "remote_url"):
        if key in entry and entry.get(key) is not None:
            has_explicit_remote_field = True
        val = _first_str(entry, (key,))
        if val is not None:
            explicit_remote_candidates.append(val)
    remotes = entry.get("remotes")
    if isinstance(remotes, Sequence) and not isinstance(remotes, (str, bytes)) and len(remotes) > 0:
        has_explicit_remote_field = True
        for item in remotes:
            if isinstance(item, str) and item.strip():
                explicit_remote_candidates.append(item.strip())
            elif isinstance(item, Mapping):
                remote_url = _first_str(item, ("url", "endpoint", "deploymentUrl"))
                if remote_url is not None:
                    explicit_remote_candidates.append(remote_url)

    resolved = _try_remote(explicit_remote_candidates)
    if resolved is not None:
        return resolved

    # Prefer explicit npm/pypi package metadata over generic listing `url` (e.g., Glama page URLs).
    pkg_keys_present = any(
        entry.get(key) is not None
        for key in ("npmPackage", "npm_package", "pypiPackage", "pypi_package")
    )
    packages_raw = entry.get("packages")
    has_packages_list = (
        isinstance(packages_raw, Sequence)
        and not isinstance(packages_raw, (str, bytes))
        and len(packages_raw) > 0
    )
    if pkg_keys_present or has_packages_list:
        return _try_packages(_iter_package_candidates(entry))

    if has_explicit_remote_field:
        return None

    url_val = _first_str(entry, ("url", "endpoint_or_pkg"))
    if url_val is not None:
        if url_val.rstrip("/").lower().endswith(".git"):
            return _try_repo([url_val])
        return _try_remote([url_val])
    if "url" in entry or "endpoint_or_pkg" in entry:
        return None

    qname = _first_str(entry, ("qualifiedName",))
    if qname is not None and (qname.startswith("@") or "/" not in qname):
        return _try_packages([("npm_mcp", qname)])

    repo_field = _extract_repo_field(entry)
    if repo_field is not None:
        return _try_repo([repo_field])

    return None


def _unwrap_entry(raw: Mapping[str, Any]) -> Mapping[str, Any]:
    inner = raw.get("server")
    if not isinstance(inner, Mapping):
        return raw
    merged = dict(raw)
    merged.update(inner)
    return merged


def _parse_single_entry(raw: Mapping[str, Any], source_name: str) -> TargetRecord | None:
    if not isinstance(raw, Mapping):
        return None
    entry = _unwrap_entry(raw)
    identity = _resolve_target_identity(entry)
    if identity is None:
        return None

    kind, endpoint_or_pkg, canonical_id = identity
    raw_name = _first_str(entry, ("display_name", "displayName", "name", "title", "qualifiedName"))
    display_name = redact_text(raw_name) if raw_name is not None else endpoint_or_pkg
    repo_url = (
        f"https://{endpoint_or_pkg}"
        if kind == "skill_repo"
        else _extract_normalized_repo_url(entry)
    )
    active = bool(entry.get("active", True))

    return TargetRecord(
        canonical_id=canonical_id,
        kind=kind,
        display_name=display_name,
        endpoint_or_pkg=endpoint_or_pkg,
        sources=(source_name,),
        repo_url=repo_url,
        active=active,
    )


def _merge_records(existing: TargetRecord, incoming: TargetRecord) -> TargetRecord:
    merged_sources = tuple(sorted(set(existing.sources) | set(incoming.sources)))
    repo_url = incoming.repo_url if incoming.repo_url is not None else existing.repo_url
    display_name = (
        incoming.display_name
        if incoming.display_name != incoming.endpoint_or_pkg
        else existing.display_name
    )
    return TargetRecord(
        canonical_id=existing.canonical_id,
        kind=existing.kind,
        display_name=display_name,
        endpoint_or_pkg=existing.endpoint_or_pkg,
        sources=merged_sources,
        repo_url=repo_url,
        active=incoming.active,
    )


def _parse_catalog_entries_with_stats(
    raw_entries: Sequence[Mapping[str, Any]],
    source_name: str,
) -> tuple[list[TargetRecord], int]:
    cleaned_source = source_name.strip()
    if not cleaned_source:
        raise ValueError("source_name must be a non-empty string")

    deduped: dict[str, TargetRecord] = {}
    skipped_invalid = 0
    for raw in raw_entries:
        record = _parse_single_entry(raw, cleaned_source)
        if record is None:
            skipped_invalid += 1
            continue
        existing = deduped.get(record.canonical_id)
        deduped[record.canonical_id] = (
            record if existing is None else _merge_records(existing, record)
        )
    return list(deduped.values()), skipped_invalid


def parse_catalog_entries(
    raw_entries: Sequence[Mapping[str, Any]],
    source_name: str,
) -> list[TargetRecord]:
    """Parse, validate, and deduplicate catalog entries from a single registry source."""
    records, _ = _parse_catalog_entries_with_stats(raw_entries, source_name)
    return records


def _extract_raw_entries(payload: Any, path: Path) -> Sequence[Mapping[str, Any]]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, Mapping):
        for key in _WRAPPER_KEYS:
            if key in payload:
                entries = payload[key]
                if isinstance(entries, list):
                    return entries
                raise ValueError(
                    redact_text(f"Catalog wrapper key {key!r} in {path} must contain a list")
                )
    raise ValueError(
        redact_text(
            f"Unsupported catalog JSON structure in {path}: "
            "expected a list or object with 'servers', 'items', or 'entries'"
        )
    )


def import_catalog_file(
    path: Path,
    source_name: str,
    store: ObservatoryStore,
) -> tuple[int, int]:
    """Load a catalog JSON file, normalize and deduplicate entries, and upsert into store."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(redact_text(f"Failed to read catalog file {path}: {exc}")) from exc

    raw_entries = _extract_raw_entries(payload, path)
    records, skipped_invalid = _parse_catalog_entries_with_stats(raw_entries, source_name)
    for record in records:
        store.upsert_target(record)
    return len(records), skipped_invalid
