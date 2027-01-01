from __future__ import annotations

import contextlib
import getpass
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from vetlock.agents.base import (
    MAX_CONFIG_FILE_BYTES,
    AgentDiscoverer,
    is_own_home,
    is_safe_dir,
    is_safe_regular_file,
)
from vetlock.agents.clients import DEFAULT_DISCOVERERS
from vetlock.models import ServerConfig
from vetlock.redaction import redact_text, sanitize_url_for_display

__all__ = [
    "ISOLATED_ENV_VARS",
    "MAX_BINARY_BYTES",
    "BinarySignatureInfo",
    "BinarySignatureStatus",
    "FleetInventoryReport",
    "InventoryServerEntry",
    "InventorySkillEntry",
    "UserInventoryReport",
    "collect_fleet_inventory",
    "inspect_binary_signature",
    "resolve_stdio_binary",
]

BinarySignatureStatus = Literal["verified", "unsigned", "unverified", "not_found", "error"]

MAX_BINARY_BYTES: int = 100 * 1024 * 1024
_MAX_PATH_ENV_BYTES: int = 64 * 1024
_MAX_PATH_ENV_ENTRIES: int = 256
_MAX_SKILL_WALK_DEPTH: int = 3
_MAX_SKILL_ENTRIES_PER_DIR: int = 256
_OS_VERIFY_TIMEOUT_SECONDS: int = 10

ISOLATED_ENV_VARS: tuple[str, ...] = (
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "CURSOR_CONFIG_DIR",
    "OPENCODE_CONFIG_DIR",
    "VSCODE_PORTABLE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "HOME",
    "USERPROFILE",
)

_WINDOWS_IGNORED_USER_DIRS: frozenset[str] = frozenset(
    {"public", "default", "default user", "all users", "defaultapppool"}
)
_POSIX_IGNORED_HOMES: frozenset[str] = frozenset(
    {"/", "/nonexistent", "/var/empty", "/dev/null", "/sbin", "/bin", "/usr/sbin"}
)


@dataclass(frozen=True)
class BinarySignatureInfo:
    """Offline hash and optional OS code-signature metadata for a stdio server binary."""

    resolved_path: str | None
    sha256: str | None
    signed: bool | None
    signer: str | None
    status: BinarySignatureStatus
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "resolved_path": self.resolved_path,
            "sha256": self.sha256,
            "signed": self.signed,
            "signer": self.signer,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class InventoryServerEntry:
    """Redacted metadata record for a discovered MCP server."""

    client: str
    name: str
    transport: Literal["stdio", "http"]
    source_path: str
    source_sha256: str | None = None
    scope: str | None = None
    command: str | None = None
    args: tuple[str, ...] = ()
    env_keys: tuple[str, ...] = ()
    url: str | None = None
    header_keys: tuple[str, ...] = ()
    binary_signature: BinarySignatureInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "client": self.client,
            "name": self.name,
            "transport": self.transport,
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "scope": self.scope,
            "command": self.command,
            "args": list(self.args),
            "env_keys": list(self.env_keys),
            "url": self.url,
            "header_keys": list(self.header_keys),
            "binary_signature": (
                self.binary_signature.to_dict() if self.binary_signature is not None else None
            ),
        }


@dataclass(frozen=True)
class InventorySkillEntry:
    """Content-free metadata record for a discovered agent skill or rule artifact."""

    client: str
    name: str
    path: str
    sha256: str | None = None
    size_bytes: int | None = None
    companion_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "client": self.client,
            "name": self.name,
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "companion_count": self.companion_count,
        }


@dataclass(frozen=True)
class UserInventoryReport:
    """Per-user AI client MCP server and skill inventory."""

    username: str
    home_dir: str
    is_current_user: bool
    servers: tuple[InventoryServerEntry, ...] = ()
    skills: tuple[InventorySkillEntry, ...] = ()
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "home_dir": self.home_dir,
            "is_current_user": self.is_current_user,
            "servers": [server.to_dict() for server in self.servers],
            "skills": [skill.to_dict() for skill in self.skills],
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class FleetInventoryReport:
    """Host-wide fleet discovery report across one or more local user profiles."""

    generated_at: str
    hostname: str
    platform: str
    all_users: bool
    verify_signatures: bool
    users: tuple[UserInventoryReport, ...] = ()
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "hostname": self.hostname,
            "platform": self.platform,
            "all_users": self.all_users,
            "verify_signatures": self.verify_signatures,
            "users": [user.to_dict() for user in self.users],
            "errors": list(self.errors),
        }


def _bound_search_path(search_path: str | None) -> str:
    raw = os.environ.get("PATH", "") if search_path is None else search_path
    if not raw:
        return ""
    bounded = raw[:_MAX_PATH_ENV_BYTES]
    entries = [part for part in bounded.split(os.pathsep) if part]
    return os.pathsep.join(entries[:_MAX_PATH_ENV_ENTRIES])


def _validate_regular_binary(candidate: Path) -> Path | None:
    """Safely validate candidate via lstat, resolving symlinks only to regular files."""
    try:
        st = candidate.lstat()
    except OSError:
        return None

    if stat.S_ISLNK(st.st_mode):
        try:
            resolved = candidate.resolve(strict=True)
            resolved_st = resolved.lstat()
        except (OSError, RuntimeError):
            return None
        if stat.S_ISLNK(resolved_st.st_mode) or not stat.S_ISREG(resolved_st.st_mode):
            return None
        return resolved

    if not stat.S_ISREG(st.st_mode):
        return None

    try:
        return candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return candidate


def resolve_stdio_binary(
    command: str,
    *,
    search_path: str | None = None,
    base_dir: Path | None = None,
) -> Path | None:
    """Resolve a stdio MCP command to a regular binary file without executing it."""
    cleaned = command.strip()
    if not cleaned or "\x00" in cleaned:
        return None

    has_separator = os.sep in cleaned or (os.altsep is not None and os.altsep in cleaned)
    direct_path = Path(cleaned)
    if direct_path.is_absolute():
        return _validate_regular_binary(direct_path)
    if has_separator:
        candidate = (base_dir / direct_path) if base_dir is not None else direct_path
        return _validate_regular_binary(candidate)

    bounded_path = _bound_search_path(search_path)
    if not bounded_path:
        return None

    located = shutil.which(cleaned, path=bounded_path)
    if located is None:
        return None
    return _validate_regular_binary(Path(located))


def _sha256_regular_file(
    path: Path,
    *,
    max_bytes: int,
) -> tuple[str | None, int | None, str | None]:
    """Hash a regular non-symlink file using O_NOFOLLOW and a strict read size cap."""
    flags = (
        os.O_RDONLY
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_BINARY", 0))
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        return None, None, "File not found"
    except OSError as exc:
        return None, None, redact_text(f"Unable to open file: {exc}")

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, None, "Target is not a regular file"
        if st.st_size > max_bytes:
            return None, st.st_size, f"File exceeds maximum supported size ({max_bytes} bytes)"

        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return (
                    None,
                    total,
                    f"File exceeds maximum supported size ({max_bytes} bytes)",
                )
            hasher.update(chunk)
        return hasher.hexdigest(), total, None
    except OSError as exc:
        return None, None, redact_text(f"Failed to read file: {exc}")
    finally:
        os.close(fd)


def _verify_macos_codesign(
    resolved: Path,
) -> tuple[bool | None, str | None, BinarySignatureStatus, str | None]:
    target_path = os.fspath(resolved)
    try:
        verify_proc = subprocess.run(
            ["/usr/bin/codesign", "--verify", "--strict", "--", target_path],
            capture_output=True,
            text=True,
            timeout=_OS_VERIFY_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, None, "error", redact_text(f"codesign invocation failed: {exc}")

    verify_output = f"{verify_proc.stdout}\n{verify_proc.stderr}"
    if verify_proc.returncode != 0:
        if "code object is not signed" in verify_output.lower():
            return False, None, "unsigned", "Binary is not signed"
        detail = redact_text(verify_output.strip()[:200]) or "codesign verification failed"
        return False, None, "error", detail

    try:
        info_proc = subprocess.run(
            ["/usr/bin/codesign", "-dv", "--verbose=2", "--", target_path],
            capture_output=True,
            text=True,
            timeout=_OS_VERIFY_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return True, None, "verified", redact_text(f"codesign metadata lookup failed: {exc}")

    output = f"{info_proc.stdout}\n{info_proc.stderr}"
    signer: str | None = None
    for line in output.splitlines():
        if line.startswith("Authority="):
            signer = redact_text(line.partition("=")[2].strip()) or None
            break

    return True, signer, "verified", None


def _verify_windows_authenticode(
    resolved: Path,
) -> tuple[bool | None, str | None, BinarySignatureStatus, str | None]:
    script = (
        "$sig = Get-AuthenticodeSignature -LiteralPath $env:VETLOCK_SIG_TARGET; "
        "$subject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }; "
        "[PSCustomObject]@{ Status = [string]$sig.Status; Signer = $subject } "
        "| ConvertTo-Json -Compress"
    )
    env = dict(os.environ)
    env["VETLOCK_SIG_TARGET"] = os.fspath(resolved)
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=_OS_VERIFY_TIMEOUT_SECONDS,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, None, "error", redact_text(f"Authenticode check failed: {exc}")

    if proc.returncode != 0:
        return None, None, "error", redact_text(proc.stderr.strip()[:200]) or "PowerShell error"

    try:
        payload = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        return None, None, "error", redact_text(f"Invalid Authenticode output: {exc}")

    if not isinstance(payload, dict):
        return None, None, "error", "Unexpected Authenticode JSON output"

    status_raw = str(payload.get("Status", "")).strip()
    signer_raw = payload.get("Signer")
    signer = redact_text(str(signer_raw)) if isinstance(signer_raw, str) and signer_raw else None

    if status_raw == "Valid":
        return True, signer, "verified", None
    if status_raw == "NotSigned":
        return False, None, "unsigned", "Binary is not signed"
    return False, signer, "unverified", redact_text(f"Authenticode status: {status_raw}")


def inspect_binary_signature(
    binary_path: Path,
    *,
    allow_os_tools: bool = False,
) -> BinarySignatureInfo:
    """Hash a regular binary file and optionally query OS code-signature metadata."""
    try:
        st = binary_path.lstat()
    except FileNotFoundError:
        return BinarySignatureInfo(
            resolved_path=None,
            sha256=None,
            signed=None,
            signer=None,
            status="not_found",
            detail="Binary file not found",
        )
    except OSError as exc:
        return BinarySignatureInfo(
            resolved_path=None,
            sha256=None,
            signed=None,
            signer=None,
            status="error",
            detail=redact_text(f"Unable to stat binary: {exc}"),
        )

    if stat.S_ISLNK(st.st_mode):
        resolved = _validate_regular_binary(binary_path)
        if resolved is None:
            return BinarySignatureInfo(
                resolved_path=None,
                sha256=None,
                signed=None,
                signer=None,
                status="error",
                detail="Symlink does not resolve to a regular file",
            )
    elif stat.S_ISREG(st.st_mode):
        try:
            resolved = binary_path.resolve(strict=True)
        except (OSError, RuntimeError):
            resolved = binary_path
    else:
        return BinarySignatureInfo(
            resolved_path=None,
            sha256=None,
            signed=None,
            signer=None,
            status="error",
            detail="Target is not a regular file",
        )

    redacted_resolved = redact_text(str(resolved))
    digest, _size, err = _sha256_regular_file(resolved, max_bytes=MAX_BINARY_BYTES)
    if err is not None or digest is None:
        return BinarySignatureInfo(
            resolved_path=redacted_resolved,
            sha256=None,
            signed=None,
            signer=None,
            status="error",
            detail=err or "Failed to hash binary",
        )

    if not allow_os_tools:
        return BinarySignatureInfo(
            resolved_path=redacted_resolved,
            sha256=digest,
            signed=None,
            signer=None,
            status="unverified",
            detail="OS signature verification disabled",
        )

    signed: bool | None
    signer: str | None
    status: BinarySignatureStatus
    detail: str | None
    if sys.platform == "darwin":
        signed, signer, status, detail = _verify_macos_codesign(resolved)
    elif sys.platform == "win32":
        signed, signer, status, detail = _verify_windows_authenticode(resolved)
    else:
        signed = None
        signer = None
        status = "unverified"
        detail = "OS code signature verification not supported on this platform"

    return BinarySignatureInfo(
        resolved_path=redacted_resolved,
        sha256=digest,
        signed=signed,
        signer=signer,
        status=status,
        detail=detail,
    )


@contextlib.contextmanager
def _isolated_user_env(home: Path) -> Iterator[None]:
    """Strip scanner-process env overrides when inspecting another user's home."""
    if is_own_home(home):
        yield
        return

    saved: dict[str, str] = {}
    for key in ISOLATED_ENV_VARS:
        if key in os.environ:
            saved[key] = os.environ.pop(key)
    try:
        yield
    finally:
        for key in ISOLATED_ENV_VARS:
            os.environ.pop(key, None)
        os.environ.update(saved)


def _current_username() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):
        return "unknown"


def _enumerate_local_user_homes() -> dict[str, Path]:
    """Enumerate safe local user home directories across POSIX and Windows."""
    homes: dict[str, Path] = {}
    current_user = _current_username()
    current_home = Path.home()
    if is_safe_dir(current_home):
        homes[current_user] = current_home

    if sys.platform == "win32":
        users_root = Path(os.environ.get("SYSTEMDRIVE", "C:") + "\\Users")
        if is_safe_dir(users_root):
            try:
                entries = sorted(users_root.iterdir(), key=lambda p: p.name.lower())
            except OSError:
                entries = []
            for entry in entries:
                if entry.name.lower() in _WINDOWS_IGNORED_USER_DIRS:
                    continue
                if is_safe_dir(entry):
                    homes.setdefault(entry.name, entry)
        return homes

    try:
        import pwd

        for entry in pwd.getpwall():
            pw_dir = entry.pw_dir
            if not pw_dir or pw_dir in _POSIX_IGNORED_HOMES:
                continue
            candidate = Path(pw_dir)
            if is_safe_dir(candidate):
                homes.setdefault(entry.pw_name, candidate)
    except (ImportError, OSError):
        pass

    return homes


def _build_server_entry(
    cfg: ServerConfig,
    *,
    verify_signatures: bool,
    source_hash_cache: dict[Path, str | None] | None = None,
    binary_resolve_cache: dict[tuple[str, Path | None], Path | None] | None = None,
    binary_sig_cache: dict[Path, BinarySignatureInfo] | None = None,
) -> InventoryServerEntry:
    # Use symlink-preserving abspath as cache key so O_NOFOLLOW symlink refusal
    # never conflates a symlink with its target regular file.
    source_cache_key = Path(os.path.abspath(cfg.source))
    if source_hash_cache is not None and source_cache_key in source_hash_cache:
        source_sha256 = source_hash_cache[source_cache_key]
    else:
        source_sha256, _size, _err = _sha256_regular_file(
            cfg.source,
            max_bytes=MAX_CONFIG_FILE_BYTES,
        )
        if source_hash_cache is not None:
            source_hash_cache[source_cache_key] = source_sha256

    redacted_command = redact_text(cfg.command) if cfg.command is not None else None
    redacted_args = tuple(redact_text(arg) for arg in cfg.args)
    env_keys = tuple(sorted(redact_text(k) for k in cfg.env))
    sanitized_url = sanitize_url_for_display(cfg.url) if cfg.url is not None else None
    header_keys = tuple(sorted(redact_text(k) for k in cfg.headers))

    binary_sig: BinarySignatureInfo | None = None
    if cfg.transport == "stdio" and cfg.command:
        base_dir = cfg.source.parent if cfg.source else None
        resolve_key = (cfg.command, base_dir)
        if binary_resolve_cache is not None and resolve_key in binary_resolve_cache:
            resolved = binary_resolve_cache[resolve_key]
        else:
            resolved = resolve_stdio_binary(cfg.command, base_dir=base_dir)
            if binary_resolve_cache is not None:
                binary_resolve_cache[resolve_key] = resolved

        if resolved is None:
            binary_sig = BinarySignatureInfo(
                resolved_path=None,
                sha256=None,
                signed=None,
                signer=None,
                status="not_found",
                detail="Command binary could not be resolved",
            )
        elif binary_sig_cache is not None and resolved in binary_sig_cache:
            binary_sig = binary_sig_cache[resolved]
        else:
            binary_sig = inspect_binary_signature(
                resolved,
                allow_os_tools=verify_signatures,
            )
            if binary_sig_cache is not None:
                binary_sig_cache[resolved] = binary_sig

    return InventoryServerEntry(
        client=cfg.client,
        name=redact_text(cfg.name),
        transport=cfg.transport,
        source_path=redact_text(str(cfg.source)),
        source_sha256=source_sha256,
        scope=redact_text(cfg.scope) if cfg.scope is not None else None,
        command=redacted_command,
        args=redacted_args,
        env_keys=env_keys,
        url=sanitized_url,
        header_keys=header_keys,
        binary_signature=binary_sig,
    )


def _collect_skills_metadata(
    client: str,
    skill_dir: Path,
    *,
    seen_files: set[Path],
) -> list[InventorySkillEntry]:
    """Collect content-free metadata for skill/rule files under a safe directory."""
    if not is_safe_dir(skill_dir):
        return []

    entries: list[InventorySkillEntry] = []
    stack: list[tuple[Path, int]] = [(skill_dir, 0)]

    while stack and len(entries) < _MAX_SKILL_ENTRIES_PER_DIR:
        current, depth = stack.pop()
        try:
            children = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue

        regular_files: list[Path] = []
        subdirs: list[Path] = []
        for child in children:
            if is_safe_regular_file(child, max_bytes=MAX_CONFIG_FILE_BYTES):
                regular_files.append(child)
            elif depth < _MAX_SKILL_WALK_DEPTH and is_safe_dir(child):
                subdirs.append(child)

        skill_md = next((f for f in regular_files if f.name.lower() == "skill.md"), None)
        if skill_md is not None:
            try:
                resolved = skill_md.resolve()
            except OSError:
                resolved = skill_md
            if resolved not in seen_files:
                seen_files.add(resolved)
                digest, size_bytes, _err = _sha256_regular_file(
                    skill_md,
                    max_bytes=MAX_CONFIG_FILE_BYTES,
                )
                entries.append(
                    InventorySkillEntry(
                        client=client,
                        name=redact_text(current.name),
                        path=redact_text(str(skill_md)),
                        sha256=digest,
                        size_bytes=size_bytes,
                        companion_count=max(0, len(regular_files) - 1),
                    )
                )
        else:
            for file_path in regular_files:
                if file_path.suffix.lower() != ".md":
                    continue
                try:
                    resolved = file_path.resolve()
                except OSError:
                    resolved = file_path
                if resolved in seen_files:
                    continue
                seen_files.add(resolved)
                digest, size_bytes, _err = _sha256_regular_file(
                    file_path,
                    max_bytes=MAX_CONFIG_FILE_BYTES,
                )
                entries.append(
                    InventorySkillEntry(
                        client=client,
                        name=redact_text(file_path.stem),
                        path=redact_text(str(file_path)),
                        sha256=digest,
                        size_bytes=size_bytes,
                        companion_count=0,
                    )
                )

        for subdir in reversed(subdirs):
            stack.append((subdir, depth + 1))

    return entries


def _resolve_path_safe(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path


def _collect_user_inventory(
    username: str,
    home: Path,
    *,
    verify_signatures: bool,
    include_skills: bool,
    discoverers: Sequence[type[AgentDiscoverer]],
    source_hash_cache: dict[Path, str | None] | None = None,
    binary_resolve_cache: dict[tuple[str, Path | None], Path | None] | None = None,
    binary_sig_cache: dict[Path, BinarySignatureInfo] | None = None,
) -> UserInventoryReport:
    own_home = is_own_home(home)
    servers: list[InventoryServerEntry] = []
    skills: list[InventorySkillEntry] = []
    errors: list[str] = []

    if not is_safe_dir(home):
        errors.append(
            redact_text(f"Skipping unsafe or inaccessible home directory for {username}: {home}")
        )
        return UserInventoryReport(
            username=redact_text(username),
            home_dir=redact_text(str(home)),
            is_current_user=own_home,
            errors=tuple(errors),
        )

    seen_configs: set[tuple[str, str, Path, str | None]] = set()
    seen_skill_files: set[Path] = set()
    cwd_for_user = Path.cwd() if own_home else home

    with _isolated_user_env(home):
        for discoverer_cls in discoverers:
            try:
                discoverer = discoverer_cls(home=home, cwd=cwd_for_user)
                result = discoverer.discover()
            except Exception as exc:
                errors.append(
                    redact_text(
                        f"{getattr(discoverer_cls, 'name', discoverer_cls.__name__)} "
                        f"discovery failed: {exc}"
                    )
                )
                continue

            for cfg in result.configs:
                dedup_key = (
                    cfg.client,
                    cfg.name,
                    _resolve_path_safe(cfg.source),
                    cfg.scope,
                )
                if dedup_key in seen_configs:
                    continue
                seen_configs.add(dedup_key)
                servers.append(
                    _build_server_entry(
                        cfg,
                        verify_signatures=verify_signatures,
                        source_hash_cache=source_hash_cache,
                        binary_resolve_cache=binary_resolve_cache,
                        binary_sig_cache=binary_sig_cache,
                    )
                )

            if include_skills:
                for skill_dir in result.skill_dirs:
                    skills.extend(
                        _collect_skills_metadata(
                            result.client,
                            skill_dir,
                            seen_files=seen_skill_files,
                        )
                    )

            for err in result.errors:
                errors.append(
                    redact_text(f"[{err.target_kind}] {err.path}: {err.message}")
                )

    return UserInventoryReport(
        username=redact_text(username),
        home_dir=redact_text(str(home)),
        is_current_user=own_home,
        servers=tuple(servers),
        skills=tuple(skills),
        errors=tuple(errors),
    )


def collect_fleet_inventory(
    *,
    all_users: bool = False,
    user_homes: dict[str, Path] | None = None,
    verify_signatures: bool = False,
    include_skills: bool = True,
) -> FleetInventoryReport:
    """Collect an offline, redacted AI client inventory across one or more users."""
    generated_at = datetime.now(UTC).isoformat()
    try:
        hostname = redact_text(socket.gethostname())
    except OSError:
        hostname = "unknown"

    if user_homes is not None:
        targets: dict[str, Path] = dict(sorted(user_homes.items(), key=lambda item: item[0]))
    elif all_users:
        targets = dict(sorted(_enumerate_local_user_homes().items(), key=lambda item: item[0]))
    else:
        targets = {_current_username(): Path.home()}

    user_reports: list[UserInventoryReport] = []
    top_errors: list[str] = []
    source_hash_cache: dict[Path, str | None] = {}
    binary_resolve_cache: dict[tuple[str, Path | None], Path | None] = {}
    binary_sig_cache: dict[Path, BinarySignatureInfo] = {}

    for username, home in targets.items():
        try:
            user_reports.append(
                _collect_user_inventory(
                    username,
                    home,
                    verify_signatures=verify_signatures,
                    include_skills=include_skills,
                    discoverers=DEFAULT_DISCOVERERS,
                    source_hash_cache=source_hash_cache,
                    binary_resolve_cache=binary_resolve_cache,
                    binary_sig_cache=binary_sig_cache,
                )
            )
        except Exception as exc:
            top_errors.append(
                redact_text(f"Inventory collection failed for user {username}: {exc}")
            )

    return FleetInventoryReport(
        generated_at=generated_at,
        hostname=hostname,
        platform=sys.platform,
        all_users=all_users,
        verify_signatures=verify_signatures,
        users=tuple(user_reports),
        errors=tuple(top_errors),
    )
