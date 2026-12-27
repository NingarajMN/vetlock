from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import tempfile
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http.client import HTTPMessage
from pathlib import Path
from types import MappingProxyType
from typing import IO, Any, cast
from urllib.parse import urljoin, urlsplit

from vetlock.models import Finding, ServerConfig, Severity
from vetlock.observatory.poller import RESEARCH_USER_AGENT
from vetlock.observatory.registry import canonical_target_id
from vetlock.observatory.scoring import Grade
from vetlock.redaction import redact_text

__all__ = [
    "HttpFetcher",
    "RegistryEntry",
    "TrustRegistryClient",
    "infer_candidate_ids",
]

HttpFetcher = Callable[[str, Mapping[str, str], float], bytes]

_MAX_INDEX_BYTES = 10 * 1024 * 1024  # 10 MiB
_VALID_GRADES: frozenset[str] = frozenset({"A", "B", "C", "D", "F"})

_GRADE_RULES: dict[Grade, tuple[str, Severity]] = {
    "F": ("VL601", Severity.CRITICAL),
    "D": ("VL602", Severity.HIGH),
    "C": ("VL603", Severity.MEDIUM),
}

_NPM_RUNNERS: frozenset[str] = frozenset({"npx", "pnpx", "bunx", "npm", "pnpm"})
_NPM_SUBCOMMANDS: frozenset[str] = frozenset({"exec", "dlx", "x"})
_NPM_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "--call",
        "-C",
        "--dir",
        "--prefix",
        "--registry",
        "--cache",
        "--userconfig",
        "--shell",
        "--node-options",
    }
)

_PYPI_RUNNERS: frozenset[str] = frozenset({"uvx", "pipx"})
_PYPI_PACKAGE_FLAGS: frozenset[str] = frozenset({"--from", "--spec"})
_PYPI_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-p",
        "--python",
        "--with",
        "--with-editable",
        "--index-url",
        "--extra-index-url",
        "--find-links",
        "--cache-dir",
        "--directory",
        "--project",
        "--constraints",
        "--requirements",
        "--python-preference",
        "--resolution",
        "--prerelease",
        "--index",
        "--default-index",
        "--exclude-newer",
        "--suffix",
    }
)

_PYTHON_RUNNERS: frozenset[str] = frozenset({"python", "python3", "py"})
_PYTHON_VERSIONED_RE = re.compile(r"^python3\.\d+$")
_PYTHON_VALUE_FLAGS: frozenset[str] = frozenset({"-W", "-X"})

_PEP440_SPLIT_RE = re.compile(r"[\[\s;@<>=!~]")
_PATH_SPLIT_RE = re.compile(r"[/\\]")
_WIN_EXEC_SUFFIXES: tuple[str, ...] = (".exe", ".cmd", ".bat")


@dataclass(frozen=True)
class RegistryEntry:
    """Summary trust entry for a single target in an Observatory registry index."""

    canonical_id: str
    kind: str
    display_name: str
    grade: Grade
    score: int
    drift_count: int
    latest_snapshot_at: str | None


def _normalize_command_name(command: str) -> str:
    cleaned = command.strip()
    if not cleaned:
        return ""
    base = _PATH_SPLIT_RE.split(cleaned)[-1].lower()
    for suffix in _WIN_EXEC_SUFFIXES:
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _strip_npm_version(spec: str) -> str:
    cleaned = spec.strip()
    if not cleaned:
        return ""
    if cleaned.startswith("@"):
        slash_idx = cleaned.find("/")
        if slash_idx == -1:
            return ""
        at_idx = cleaned.find("@", slash_idx + 1)
        return cleaned[:at_idx] if at_idx != -1 else cleaned
    at_idx = cleaned.find("@")
    return cleaned[:at_idx] if at_idx != -1 else cleaned


def _strip_pypi_version(spec: str) -> str:
    cleaned = spec.strip()
    if not cleaned:
        return ""
    return _PEP440_SPLIT_RE.split(cleaned, maxsplit=1)[0].strip()


def _extract_npm_packages(runner: str, args: Sequence[str]) -> list[str]:
    explicit_pkgs: list[str] = []
    positional_pkg: str | None = None
    skip_next = False
    after_double_dash = False
    subcommand_checked = runner not in {"npm", "pnpm"}

    for idx, raw_arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        arg = raw_arg.strip()
        if not arg:
            continue

        if after_double_dash:
            positional_pkg = arg
            break

        if arg == "--":
            after_double_dash = True
            continue

        if arg in {"-p", "--package"}:
            if idx + 1 < len(args):
                explicit_pkgs.append(args[idx + 1].strip())
                skip_next = True
            continue

        if arg.startswith("--package="):
            explicit_pkgs.append(arg.split("=", 1)[1].strip())
            continue

        if arg in _NPM_VALUE_FLAGS:
            skip_next = True
            continue

        if arg.startswith("-"):
            continue

        if not subcommand_checked:
            subcommand_checked = True
            if arg.lower() in _NPM_SUBCOMMANDS:
                continue

        positional_pkg = arg
        break

    packages = list(explicit_pkgs)
    if positional_pkg is not None:
        packages.append(positional_pkg)
    return [_strip_npm_version(pkg) for pkg in packages if pkg]


def _extract_pypi_packages(runner: str, args: Sequence[str]) -> list[str]:
    explicit_pkgs: list[str] = []
    positional_pkg: str | None = None
    skip_next = False
    after_double_dash = False
    subcommand_checked = runner != "pipx"

    for idx, raw_arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        arg = raw_arg.strip()
        if not arg:
            continue

        if after_double_dash:
            positional_pkg = arg
            break

        if arg == "--":
            after_double_dash = True
            continue

        if arg in _PYPI_PACKAGE_FLAGS:
            if idx + 1 < len(args):
                explicit_pkgs.append(args[idx + 1].strip())
                skip_next = True
            continue

        matched_eq_flag = False
        for flag in _PYPI_PACKAGE_FLAGS:
            prefix = f"{flag}="
            if arg.startswith(prefix):
                explicit_pkgs.append(arg[len(prefix) :].strip())
                matched_eq_flag = True
                break
        if matched_eq_flag:
            continue

        if arg in _PYPI_VALUE_FLAGS:
            skip_next = True
            continue

        if arg.startswith("-"):
            continue

        if not subcommand_checked:
            subcommand_checked = True
            if arg.lower() == "run":
                continue

        positional_pkg = arg
        break

    packages = list(explicit_pkgs)
    if positional_pkg is not None:
        packages.append(positional_pkg)
    return [_strip_pypi_version(pkg) for pkg in packages if pkg]


def _extract_python_modules(args: Sequence[str]) -> list[str]:
    skip_next = False
    module: str | None = None

    for idx, raw_arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        arg = raw_arg.strip()
        if not arg:
            continue

        if arg == "--" or arg == "-c" or arg.startswith("-c"):
            break

        if arg == "-m":
            if idx + 1 < len(args):
                module = args[idx + 1].strip()
            break

        if arg.startswith("-m") and len(arg) > 2:
            module = arg[2:].strip()
            break

        if arg in _PYTHON_VALUE_FLAGS:
            skip_next = True
            continue

        if arg.startswith("-"):
            continue

        # Positional script path before -m means remaining args belong to the script.
        break

    if not module:
        return []

    normalized = module.replace("_", "-")
    candidates = [normalized]
    if "." in module:
        top_level = module.split(".", 1)[0].replace("_", "-")
        if top_level and top_level != normalized:
            candidates.append(top_level)
    return candidates


def infer_candidate_ids(cfg: ServerConfig) -> tuple[str, ...]:
    """Infer ordered, deduplicated Observatory canonical target IDs from a ServerConfig."""
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(kind: str, raw_value: str) -> None:
        if not raw_value:
            return
        try:
            if kind == "remote_mcp":
                cid = canonical_target_id("remote_mcp", raw_value)
            elif kind == "npm_mcp":
                cid = canonical_target_id("npm_mcp", raw_value)
            elif kind == "pypi_mcp":
                cid = canonical_target_id("pypi_mcp", raw_value)
            else:
                return
        except ValueError:
            return
        if cid not in seen:
            seen.add(cid)
            candidates.append(cid)

    if cfg.url:
        _add("remote_mcp", cfg.url)

    if cfg.command:
        runner = _normalize_command_name(cfg.command)
        if runner in _NPM_RUNNERS:
            for pkg in _extract_npm_packages(runner, cfg.args):
                _add("npm_mcp", pkg)
        elif runner in _PYPI_RUNNERS:
            for pkg in _extract_pypi_packages(runner, cfg.args):
                _add("pypi_mcp", pkg)
        elif runner in _PYTHON_RUNNERS or _PYTHON_VERSIONED_RE.match(runner):
            for mod in _extract_python_modules(cfg.args):
                _add("pypi_mcp", mod)

    return tuple(candidates)


def _validate_registry_url(url: str) -> str:
    """Validate an HTTP(S) registry URL, rejecting localhost and non-global IP literals."""
    if not isinstance(url, str):
        raise ValueError("Registry URL must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Registry URL must not be empty")
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(redact_text(f"Invalid registry URL: {exc}")) from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(
            redact_text(f"Unsupported registry URL scheme: {scheme or '<missing>'}")
        )
    if port == 0:
        raise ValueError("Registry URL has invalid port 0")

    host = parsed.hostname
    if not host:
        raise ValueError("Registry URL missing hostname")
    cleaned_host = host.lower().rstrip(".").strip("[]")
    if cleaned_host == "localhost" or cleaned_host.endswith(".localhost"):
        raise ValueError(redact_text(f"Refusing to fetch registry from localhost: {cleaned_host}"))

    try:
        ip = ipaddress.ip_address(cleaned_host)
    except ValueError:
        return cleaned

    is_global = (
        ip.ipv4_mapped.is_global
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
        else ip.is_global
    )
    if not is_global:
        raise ValueError(
            redact_text(f"Refusing to fetch registry from non-global IP: {cleaned_host}")
        )
    return cleaned


class _ValidatingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTP redirect handler that validates every redirect target against SSRF rules."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved_url = urljoin(req.full_url, newurl)
        _validate_registry_url(resolved_url)
        return super().redirect_request(req, fp, code, msg, headers, resolved_url)


def _default_http_fetcher(
    url: str,
    headers: Mapping[str, str],
    timeout_s: float,
) -> bytes:
    validated_url = _validate_registry_url(url)
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_ValidatingRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())

    request = urllib.request.Request(validated_url, headers=dict(headers), method="GET")
    with opener.open(request, timeout=timeout_s) as response:
        payload: bytes = response.read(_MAX_INDEX_BYTES + 1)
    if len(payload) > _MAX_INDEX_BYTES:
        raise ValueError(f"Registry response exceeds {_MAX_INDEX_BYTES} byte limit")
    return payload


def _write_bytes_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def _parse_entry(item: object) -> RegistryEntry | None:
    if not isinstance(item, Mapping):
        return None

    canonical_id = item.get("canonical_id")
    if not isinstance(canonical_id, str) or not canonical_id.strip():
        return None
    canonical_id = canonical_id.strip()

    kind = item.get("kind")
    if not isinstance(kind, str) or not kind.strip():
        return None
    kind = kind.strip()

    raw_display_name = item.get("display_name")
    if raw_display_name is None:
        display_name = canonical_id
    elif isinstance(raw_display_name, str) and raw_display_name.strip():
        display_name = raw_display_name.strip()
    else:
        return None

    raw_grade = item.get("grade")
    if not isinstance(raw_grade, str) or raw_grade not in _VALID_GRADES:
        return None
    grade = cast(Grade, raw_grade)

    raw_score = item.get("score")
    if not isinstance(raw_score, int) or isinstance(raw_score, bool):
        return None

    raw_drift_count = item.get("drift_count", 0)
    if not isinstance(raw_drift_count, int) or isinstance(raw_drift_count, bool):
        return None
    if raw_drift_count < 0:
        return None

    raw_latest = item.get("latest_snapshot_at")
    if raw_latest is not None and not isinstance(raw_latest, str):
        return None

    return RegistryEntry(
        canonical_id=redact_text(canonical_id),
        kind=kind,
        display_name=redact_text(display_name),
        grade=grade,
        score=raw_score,
        drift_count=raw_drift_count,
        latest_snapshot_at=redact_text(raw_latest) if raw_latest is not None else None,
    )


class TrustRegistryClient:
    """Offline/cached client for querying VetLock Observatory trust registry indexes."""

    def __init__(self, entries: Mapping[str, RegistryEntry]) -> None:
        self._entries: dict[str, RegistryEntry] = dict(entries)

    @property
    def entries(self) -> Mapping[str, RegistryEntry]:
        """Read-only view of loaded registry entries keyed by canonical_id."""
        return MappingProxyType(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TrustRegistryClient:
        """Build a TrustRegistryClient from a parsed index.json mapping."""
        if not isinstance(data, Mapping):
            raise ValueError("Registry index payload must be a JSON object")

        raw_targets = data.get("targets")
        if not isinstance(raw_targets, list):
            raise ValueError("Registry index payload must contain a 'targets' list")

        entries: dict[str, RegistryEntry] = {}
        for item in raw_targets:
            parsed = _parse_entry(item)
            if parsed is not None:
                entries[parsed.canonical_id] = parsed
        return cls(entries)

    @classmethod
    def from_path(cls, index_path: Path) -> TrustRegistryClient:
        """Load a registry index from a JSON file or a directory containing index.json."""
        target_path = index_path / "index.json" if index_path.is_dir() else index_path
        st = target_path.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(
                redact_text(f"Registry index path is not a regular file: {target_path}")
            )
        if st.st_size > _MAX_INDEX_BYTES:
            raise ValueError(
                redact_text(
                    f"Registry index exceeds {_MAX_INDEX_BYTES} byte limit: {target_path}"
                )
            )

        with target_path.open("rb") as handle:
            fd_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(fd_stat.st_mode):
                raise ValueError(
                    redact_text(f"Registry index path is not a regular file: {target_path}")
                )
            raw_bytes = handle.read(_MAX_INDEX_BYTES + 1)

        if len(raw_bytes) > _MAX_INDEX_BYTES:
            raise ValueError(
                redact_text(
                    f"Registry index exceeds {_MAX_INDEX_BYTES} byte limit: {target_path}"
                )
            )

        try:
            payload: object = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                redact_text(f"Failed to parse registry index JSON {target_path}: {exc}")
            ) from exc

        if not isinstance(payload, Mapping):
            raise ValueError("Registry index payload must be a JSON object")
        return cls.from_dict(payload)

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        cache_path: Path | None = None,
        cache_ttl_s: float = 3600.0,
        timeout_s: float = 15.0,
        fetcher: HttpFetcher | None = None,
    ) -> TrustRegistryClient:
        """Fetch a registry index over HTTP(S) with SSRF validation and optional disk cache."""
        validated_url = _validate_registry_url(url)

        if cache_path is not None and cache_ttl_s > 0:
            try:
                st = cache_path.stat()
            except OSError:
                st = None
            if st is not None and stat.S_ISREG(st.st_mode):
                age_s = time.time() - st.st_mtime
                if age_s < cache_ttl_s:
                    try:
                        return cls.from_path(cache_path)
                    except (OSError, ValueError):
                        pass

        active_fetcher = _default_http_fetcher if fetcher is None else fetcher
        headers = {
            "User-Agent": RESEARCH_USER_AGENT,
            "Accept": "application/json",
        }
        raw_bytes = active_fetcher(validated_url, headers, timeout_s)
        if len(raw_bytes) > _MAX_INDEX_BYTES:
            raise ValueError(f"Registry response exceeds {_MAX_INDEX_BYTES} byte limit")

        try:
            payload: object = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                redact_text(f"Failed to parse registry index JSON from URL: {exc}")
            ) from exc

        if not isinstance(payload, Mapping):
            raise ValueError("Registry index payload must be a JSON object")

        client = cls.from_dict(payload)
        if cache_path is not None:
            _write_bytes_atomic(cache_path, raw_bytes)
        return client

    def lookup(self, cfg: ServerConfig) -> RegistryEntry | None:
        """Look up the first matching RegistryEntry for a ServerConfig."""
        for candidate_id in infer_candidate_ids(cfg):
            entry = self._entries.get(candidate_id)
            if entry is not None:
                return entry
        return None

    def check_configs(self, configs: Sequence[ServerConfig]) -> list[Finding]:
        """Evaluate MCP ServerConfigs against the trust registry and emit VL601-VL603 findings."""
        findings: list[Finding] = []
        for cfg in configs:
            entry = self.lookup(cfg)
            if entry is None:
                continue
            rule_info = _GRADE_RULES.get(entry.grade)
            if rule_info is None:
                continue
            rule_id, severity = rule_info
            message = (
                f"MCP server '{entry.display_name}' ({entry.canonical_id}) has trust grade "
                f"{entry.grade} (score {entry.score}/100) in VetLock Observatory registry"
            )
            evidence_parts = [
                f"canonical_id={entry.canonical_id}",
                f"grade={entry.grade}",
                f"score={entry.score}",
                f"drift_count={entry.drift_count}",
            ]
            if entry.latest_snapshot_at is not None:
                evidence_parts.append(f"latest_snapshot_at={entry.latest_snapshot_at}")
            evidence = " ".join(evidence_parts)

            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    target_key=redact_text(cfg.key),
                    message=redact_text(message),
                    evidence=redact_text(evidence),
                    source=cfg.source,
                )
            )
        return findings
