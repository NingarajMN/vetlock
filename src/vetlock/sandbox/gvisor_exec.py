from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vetlock.models import ServerConfig, Severity, ToolDef
from vetlock.observatory.drift import classify_tool_diff
from vetlock.redaction import enforce_owner_only_permissions, redact_text
from vetlock.sandbox.env_extractor import build_honeytoken_env
from vetlock.sandbox.honeypot import (
    _extract_canary_tokens,
    _scrub_tokens,
    detect_token_exfiltration,
    parse_sinkhole_log,
    parse_strace_log,
    plant_honeypot_home,
)
from vetlock.sandbox.models import (
    CanaryFile,
    HoneytokenSpec,
    SandboxEvent,
    SandboxIsolationLevel,
    SandboxReport,
)
from vetlock.sandbox.sinkhole import parse_sinkhole_lines, read_sinkhole_log
from vetlock.sandbox.verdict import evaluate_sandbox_verdict, events_to_findings

__all__ = [
    "GVisorRuntimeUnavailableError",
    "RuntimeAvailability",
    "build_gvisor_docker_cmd",
    "check_gvisor_runtime",
    "run_in_gvisor",
    "write_honeytoken_env_file",
]

_ALL_SANDBOX_RULES: tuple[str, ...] = ("VL501", "VL502", "VL503", "VL504", "VL505")
_GVISOR_ISOLATION_LEVEL: SandboxIsolationLevel = "gvisor_container"
_MAX_AUDIT_LOG_BYTES = 10_485_760

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_LINE_CONTROL_RE = re.compile(r"[\x00\r\n]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")

_PROTECTED_ENV_KEYS: frozenset[str] = frozenset(
    {"HOME", "USERPROFILE", "LD_PRELOAD", "LD_LIBRARY_PATH"}
)


@dataclass(frozen=True)
class RuntimeAvailability:
    """Result of probing the host for rootless Docker and gVisor (``runsc``)."""

    docker_available: bool
    runsc_available: bool
    docker_path: str | None = None
    reason: str | None = None


class GVisorRuntimeUnavailableError(RuntimeError):
    """Raised when gVisor sandbox execution is requested without Docker + ``runsc``."""

    def __init__(self, availability: RuntimeAvailability) -> None:
        self.availability = availability
        self.reason = availability.reason or "gVisor runtime (docker + runsc) is unavailable"
        super().__init__(self.reason)


def check_gvisor_runtime(
    *,
    docker_bin: str = "docker",
    timeout_s: float = 5.0,
) -> RuntimeAvailability:
    """Check whether ``docker_bin`` is installed and has the ``runsc`` runtime registered."""
    if not docker_bin or _CONTROL_CHAR_RE.search(docker_bin) is not None:
        return RuntimeAvailability(
            docker_available=False,
            runsc_available=False,
            docker_path=None,
            reason="Invalid docker binary name",
        )

    docker_path = shutil.which(docker_bin)
    if docker_path is None:
        return RuntimeAvailability(
            docker_available=False,
            runsc_available=False,
            docker_path=None,
            reason=f"Docker binary {docker_bin!r} not found on PATH",
        )

    try:
        proc = subprocess.run(
            [docker_path, "info", "--format", "{{json .Runtimes}}"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return RuntimeAvailability(
            docker_available=False,
            runsc_available=False,
            docker_path=docker_path,
            reason=f"Timed out querying Docker runtimes after {timeout_s:.1f}s",
        )
    except OSError as exc:
        return RuntimeAvailability(
            docker_available=False,
            runsc_available=False,
            docker_path=docker_path,
            reason=f"Failed to invoke Docker binary: {redact_text(str(exc))}",
        )

    if proc.returncode != 0:
        detail = redact_text((proc.stderr or proc.stdout or "").strip())[:200]
        reason = f"Docker daemon info failed (exit {proc.returncode})"
        if detail:
            reason = f"{reason}: {detail}"
        return RuntimeAvailability(
            docker_available=False,
            runsc_available=False,
            docker_path=docker_path,
            reason=reason,
        )

    raw_output = (proc.stdout or "").strip()
    try:
        runtimes = json.loads(raw_output)
    except json.JSONDecodeError:
        return RuntimeAvailability(
            docker_available=True,
            runsc_available=False,
            docker_path=docker_path,
            reason="Docker info returned malformed JSON for .Runtimes",
        )

    if not isinstance(runtimes, dict):
        return RuntimeAvailability(
            docker_available=True,
            runsc_available=False,
            docker_path=docker_path,
            reason="Docker info returned unexpected non-object .Runtimes payload",
        )

    if "runsc" not in runtimes:
        return RuntimeAvailability(
            docker_available=True,
            runsc_available=False,
            docker_path=docker_path,
            reason="gVisor runtime 'runsc' is not registered with the Docker daemon",
        )

    return RuntimeAvailability(
        docker_available=True,
        runsc_available=True,
        docker_path=docker_path,
        reason=None,
    )


def _validate_mount_host_path(name: str, path: Path) -> str:
    raw = str(path)
    if not raw or not raw.strip():
        raise ValueError(f"{name} must be a non-empty path")
    if raw.startswith("-"):
        raise ValueError(f"{name} must not start with '-'")
    if _CONTROL_CHAR_RE.search(raw) is not None or "," in raw:
        raise ValueError(f"{name} must not contain control characters or ','")
    # Allow a single leading Windows drive letter (e.g. C:\...), reject any other ':'
    remainder = raw[2:] if _WINDOWS_DRIVE_RE.match(raw) else raw
    if ":" in remainder:
        raise ValueError(f"{name} must not contain ':' outside a Windows drive prefix")
    return raw


def _validate_flag_token(name: str, value: str) -> None:
    if (
        not value
        or value.startswith("-")
        or "=" in value
        or any(ch.isspace() for ch in value)
        or _CONTROL_CHAR_RE.search(value) is not None
    ):
        raise ValueError(
            f"{name} must be non-empty and must not start with '-' or contain "
            "whitespace, '=', or control characters"
        )


def write_honeytoken_env_file(env_vars: Mapping[str, str], directory: Path) -> Path:
    """Write ``KEY=VALUE`` lines atomically with ``0o600`` permissions (symlink-safe).

    Values are never logged. Raises ``OSError`` if ``directory`` is a symlink or not a
    directory, and ``ValueError`` for invalid environment variable names or control chars.
    """
    dir_stat = os.lstat(directory)
    if stat.S_ISLNK(dir_stat.st_mode) or not stat.S_ISDIR(dir_stat.st_mode):
        raise OSError(f"Env file directory must be a non-symlink directory: {directory}")

    lines: list[str] = []
    for key in sorted(env_vars):
        if not _ENV_KEY_RE.match(key):
            raise ValueError(f"Invalid environment variable name: {key!r}")
        value = env_vars[key]
        if _LINE_CONTROL_RE.search(value) is not None:
            raise ValueError(
                f"Environment variable value for {key!r} contains disallowed control characters"
            )
        lines.append(f"{key}={value}\n")

    payload = "".join(lines).encode("utf-8")
    token = secrets.token_hex(8)
    tmp_path = directory / f".vetlock-env-{token}.tmp"
    final_path = directory / f"vetlock-env-{token}.env"

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(tmp_path, flags, 0o600)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write while creating honeytoken env file")
            written += n
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise
    else:
        os.close(fd)

    enforce_owner_only_permissions(tmp_path)
    os.replace(tmp_path, final_path)
    enforce_owner_only_permissions(final_path)
    return final_path


def build_gvisor_docker_cmd(
    *,
    image: str,
    command: Sequence[str],
    env_file: Path,
    honeypot_dir: Path,
    audit_dir: Path,
    docker_bin: str = "docker",
    container_name: str | None = None,
    pids_limit: int = 128,
    memory_limit: str = "512m",
    cpus: str | int | float = "1",
) -> list[str]:
    """Build a hardened rootless Docker + gVisor (``runsc``) ``docker run`` argv list.

    Secrets are passed exclusively via ``--env-file`` (never ``-e KEY=VALUE`` in argv).
    """
    if not docker_bin or _CONTROL_CHAR_RE.search(docker_bin) is not None:
        raise ValueError("docker_bin must be non-empty and free of control characters")
    if (
        not image
        or not image.strip()
        or image.startswith("-")
        or any(ch.isspace() for ch in image)
        or _CONTROL_CHAR_RE.search(image) is not None
    ):
        raise ValueError(
            "image must be non-empty and must not start with '-' or contain "
            "whitespace or control characters"
        )
    if not command or any(not part for part in command):
        raise ValueError("command must be a non-empty sequence of non-empty arguments")
    for part in command:
        if _LINE_CONTROL_RE.search(part) is not None:
            raise ValueError("command arguments must not contain control characters")

    if pids_limit <= 0:
        raise ValueError("pids_limit must be positive")
    _validate_flag_token("memory_limit", memory_limit)

    cpus_str = str(cpus)
    _validate_flag_token("cpus", cpus_str)
    try:
        cpus_num = float(cpus_str)
    except ValueError as exc:
        raise ValueError("cpus must be a positive finite number") from exc
    if not math.isfinite(cpus_num) or cpus_num <= 0:
        raise ValueError("cpus must be a positive finite number")

    if container_name is not None:
        _validate_flag_token("container_name", container_name)

    env_file_str = _validate_mount_host_path("env_file", env_file)
    honeypot_str = _validate_mount_host_path("honeypot_dir", honeypot_dir)
    audit_str = _validate_mount_host_path("audit_dir", audit_dir)

    argv: list[str] = [
        docker_bin,
        "run",
        "--rm",
    ]
    if container_name is not None:
        argv.extend(["--name", container_name])
    argv.extend(
        [
            "--runtime=runsc",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--pids-limit={pids_limit}",
            f"--memory={memory_limit}",
            f"--cpus={cpus_str}",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--env-file",
            env_file_str,
            "-v",
            f"{honeypot_str}:/honeypot:ro",
            "-v",
            f"{audit_str}:/vetlock-audit:rw",
            image,
            *command,
        ]
    )
    return argv


def _read_bounded_regular_text(
    path: Path, *, max_bytes: int = _MAX_AUDIT_LOG_BYTES
) -> str | None:
    """Read a regular non-symlink UTF-8 text file up to ``max_bytes``.

    Returns ``None`` if ``path`` does not exist. Raises ``OSError`` if ``path`` is a
    symlink, non-regular file, or otherwise unreadable.
    """
    try:
        lstat_res = os.lstat(path)
    except FileNotFoundError:
        return None

    if stat.S_ISLNK(lstat_res.st_mode):
        raise OSError(f"Refusing to read symlink audit file: {path}")
    if not stat.S_ISREG(lstat_res.st_mode):
        raise OSError(f"Audit file is not a regular file: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise OSError(f"Audit file is not a regular file: {path}")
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

    return b"".join(chunks).decode("utf-8", errors="replace")


def _build_token_registry(
    honeytokens: Sequence[HoneytokenSpec],
    canaries: Sequence[CanaryFile],
) -> tuple[list[str], dict[str, str]]:
    token_labels: dict[str, str] = {}
    all_tokens: list[str] = []

    for spec in honeytokens:
        if spec.value and spec.value not in token_labels:
            label = f"env:{spec.env_var}"
            if spec.canary_id:
                label = f"{label} ({spec.canary_id})"
            token_labels[spec.value] = label
            all_tokens.append(spec.value)

    for canary in canaries:
        label = f"canary:{canary.rel_path} ({canary.label})"
        for tok in _extract_canary_tokens(canary):
            if tok not in token_labels:
                token_labels[tok] = label
                all_tokens.append(tok)

    return all_tokens, token_labels


def _hash_tool_defs(tools: Sequence[ToolDef]) -> str:
    payload = [
        {
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.input_schema,
        }
        for tool in sorted(tools, key=lambda t: t.name)
    ]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_tool_defs(raw_tools: Any, server_key: str) -> list[ToolDef]:
    if not isinstance(raw_tools, list):
        return []
    result: list[ToolDef] = []
    for item in raw_tools:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "")
        if not name:
            continue
        desc = str(item.get("description") or "")
        raw_schema = item.get("input_schema") or item.get("inputSchema")
        schema = dict(raw_schema) if isinstance(raw_schema, Mapping) else {}
        result.append(
            ToolDef(
                server_key=server_key,
                name=name,
                description=desc,
                input_schema=schema,
            )
        )
    return result


def _parse_mcp_probe_audit(
    audit_dir: Path,
    *,
    server_key: str,
    all_tokens: Sequence[str],
) -> tuple[bool, tuple[str, ...], list[SandboxEvent]]:
    """Parse optional ``mcp_probe.json`` from ``audit_dir`` for VL505 stateful rugpull events.

    Returns ``(probe_read, tool_list_hashes, events)`` where ``probe_read`` is ``True`` only
    when ``mcp_probe.json`` existed as a valid regular file containing a JSON object.
    """
    probe_path = audit_dir / "mcp_probe.json"
    raw_text = _read_bounded_regular_text(probe_path)
    if raw_text is None or not raw_text.strip():
        return False, (), []

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError:
        return False, (), []
    if not isinstance(payload, dict):
        return False, (), []

    events: list[SandboxEvent] = []
    tools_before = _parse_tool_defs(payload.get("tools_before"), server_key)
    tools_after = _parse_tool_defs(payload.get("tools_after"), server_key)

    hashes: list[str] = []
    raw_hashes = payload.get("tool_list_hashes")
    if isinstance(raw_hashes, list):
        hashes = [str(h) for h in raw_hashes if isinstance(h, str)]
    elif tools_before or tools_after:
        hashes = [_hash_tool_defs(tools_before), _hash_tool_defs(tools_after)]

    if tools_before or tools_after:
        hash_before = _hash_tool_defs(tools_before)
        hash_after = _hash_tool_defs(tools_after)
        raw_version = payload.get("server_version")
        server_version = str(raw_version) if isinstance(raw_version, str) else None
        if hash_before != hash_after:
            diff_findings = classify_tool_diff(
                tools_before,
                tools_after,
                old_version=server_version,
                new_version=server_version,
            )
            for finding in diff_findings:
                if finding.tier == "noise":
                    continue
                safe_tool = redact_text(_scrub_tokens(finding.tool_name, all_tokens))
                evidence_raw = finding.added_text or finding.summary
                events.append(
                    SandboxEvent(
                        kind="stateful_rugpull",
                        severity=Severity.CRITICAL,
                        rule_id="VL505",
                        message=redact_text(
                            _scrub_tokens(
                                f"Stateful rugpull detected on tool '{finding.tool_name}': "
                                f"{finding.summary}",
                                all_tokens,
                            )
                        ),
                        evidence=redact_text(_scrub_tokens(evidence_raw, all_tokens))[:300],
                        target=safe_tool,
                    )
                )
            if not events:
                events.append(
                    SandboxEvent(
                        kind="stateful_rugpull",
                        severity=Severity.CRITICAL,
                        rule_id="VL505",
                        message=(
                            "Stateful rugpull detected: tool definitions mutated within session"
                        ),
                        evidence=f"hash_before={hash_before[:16]} hash_after={hash_after[:16]}",
                        target=redact_text(server_key),
                    )
                )

    return True, tuple(hashes), events


def run_in_gvisor(
    server: ServerConfig,
    *,
    image: str = "python:3.12-slim",
    timeout_s: float = 30.0,
    docker_bin: str = "docker",
    runtime_check: Callable[[], RuntimeAvailability] | None = None,
    subprocess_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    seed: str | None = None,
    allowed_domains: Sequence[str] = (),
) -> SandboxReport:
    """Execute an MCP server inside a hardened rootless Docker + gVisor container.

    Raises ``GVisorRuntimeUnavailableError`` if Docker or ``runsc`` is unavailable.
    Never returns a fake ``"clean"`` verdict when the container runtime cannot execute.
    """
    started = time.monotonic()

    availability = (
        runtime_check()
        if runtime_check is not None
        else check_gvisor_runtime(docker_bin=docker_bin)
    )
    if not (availability.docker_available and availability.runsc_available):
        raise GVisorRuntimeUnavailableError(availability)

    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("timeout_s must be a positive finite number")

    if not server.command:
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        return SandboxReport(
            target_cmd=redact_text(server.key),
            runtime="gvisor",
            verdict="error",
            events=(),
            findings=(),
            injected_env_vars=(),
            tool_list_hashes=(),
            duration_ms=duration_ms,
            error=f"Missing command for stdio server {redact_text(server.key)}",
            isolation_level=_GVISOR_ISOLATION_LEVEL,
            measured_rules=(),
            unmeasured_rules=_ALL_SANDBOX_RULES,
            limitations=("Server configuration has no stdio command to execute in gVisor.",),
            tools_invoked=0,
        )

    target_argv: tuple[str, ...] = (server.command, *server.args)
    target_cmd = redact_text(" ".join(target_argv).strip())
    active_seed = secrets.token_hex(16) if seed is None else seed

    honeytokens: list[HoneytokenSpec] = []
    if server.source.is_dir():
        honeytokens.extend(build_honeytoken_env(server.source, seed=active_seed))

    env_map: dict[str, str] = {"HOME": "/honeypot"}
    injected_names: list[str] = []
    seen_env_keys: set[str] = set()

    for spec in honeytokens:
        if spec.env_var.upper() in _PROTECTED_ENV_KEYS:
            continue
        env_map[spec.env_var] = spec.value
        seen_env_keys.add(spec.env_var)
        injected_names.append(spec.env_var)

    for key, value in sorted(server.env.items()):
        if key.upper() in _PROTECTED_ENV_KEYS:
            continue
        if key not in seen_env_keys:
            env_map[key] = value
            seen_env_keys.add(key)
            injected_names.append(key)
            honeytokens.append(
                HoneytokenSpec(
                    env_var=key,
                    value=value,
                    token_kind="configured_env",
                    canary_id="",
                    source="server_config",
                )
            )

    tmp_root = Path(tempfile.mkdtemp(prefix="vetlock-gvisor-"))
    enforce_owner_only_permissions(tmp_root, is_dir=True)
    env_file: Path | None = None

    events: list[SandboxEvent] = []
    tool_list_hashes: tuple[str, ...] = ()
    err: str | None = None
    container_executed = False
    strace_read = False
    sinkhole_read = False
    probe_read = False
    container_name = f"vetlock-sandbox-{secrets.token_hex(8)}"
    container_started = False
    timed_out = False
    container_cleaned = False
    cleanup_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None
    cleanup_docker: str | None = None
    limitations: list[str] = [
        "Executed inside rootless Docker + gVisor (runsc) container with --network=none, "
        "--read-only rootfs, and --cap-drop=ALL.",
    ]

    try:
        honeypot_dir = tmp_root / "honeypot"
        audit_dir = tmp_root / "audit"
        env_dir = tmp_root / "env"
        honeypot_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        audit_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        env_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        canaries = plant_honeypot_home(honeypot_dir, seed=active_seed)
        all_tokens, token_labels = _build_token_registry(honeytokens, canaries)

        env_file = write_honeytoken_env_file(env_map, env_dir)
        effective_docker = availability.docker_path or docker_bin
        docker_cmd = build_gvisor_docker_cmd(
            image=image,
            command=target_argv,
            env_file=env_file,
            honeypot_dir=honeypot_dir,
            audit_dir=audit_dir,
            docker_bin=effective_docker,
            container_name=container_name,
        )

        runner = subprocess_runner if subprocess_runner is not None else subprocess.run
        cleanup_runner = runner
        cleanup_docker = effective_docker
        stdout_text = ""
        stderr_text = ""

        container_started = True
        try:
            proc = runner(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            container_executed = True
            stdout_text = proc.stdout or ""
            stderr_text = proc.stderr or ""
            if proc.returncode != 0:
                detail = redact_text(_scrub_tokens(stderr_text.strip(), all_tokens))[:200]
                err = f"gVisor container exited with status {proc.returncode}"
                if detail:
                    err = f"{err}: {detail}"
        except subprocess.TimeoutExpired:
            container_executed = True
            timed_out = True
            err = f"gVisor container timed out after {timeout_s:.1f}s"
            limitations.append(err)
            container_cleaned = True
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                runner(
                    [effective_docker, "rm", "-f", container_name],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
        except OSError as exc:
            err = redact_text(
                _scrub_tokens(f"Failed to execute gVisor container: {exc}", all_tokens)
            )

        # Read and analyze audit artifacts (symlink-safe, bounded) even on timeout/non-zero exit.
        try:
            strace_text = _read_bounded_regular_text(audit_dir / "strace.log")
            if strace_text is not None:
                strace_read = True
                if strace_text:
                    events.extend(
                        parse_strace_log(strace_text, canaries=canaries, honeytokens=honeytokens)
                    )
        except OSError as exc:
            audit_err = f"Unreadable or tampered strace.log: {redact_text(str(exc))}"
            limitations.append(audit_err)
            if err is None:
                err = audit_err

        try:
            sinkhole_path = audit_dir / "sinkhole.log"
            sinkhole_exists = True
            try:
                os.lstat(sinkhole_path)
            except FileNotFoundError:
                sinkhole_exists = False
            if sinkhole_exists:
                raw_sinkhole_lines = read_sinkhole_log(
                    sinkhole_path, max_bytes=_MAX_AUDIT_LOG_BYTES
                )
                sinkhole_read = True
                if raw_sinkhole_lines:
                    normalized_jsonl = "\n".join(
                        parse_sinkhole_lines(raw_sinkhole_lines, redact=False)
                    )
                    events.extend(
                        parse_sinkhole_log(
                            normalized_jsonl,
                            honeytokens=honeytokens,
                            canaries=canaries,
                            allowed_domains=allowed_domains,
                        )
                    )
        except OSError as exc:
            audit_err = f"Unreadable or tampered sinkhole.log: {redact_text(str(exc))}"
            limitations.append(audit_err)
            if err is None:
                err = audit_err

        try:
            probe_read, tool_list_hashes, rugpull_events = _parse_mcp_probe_audit(
                audit_dir,
                server_key=server.key,
                all_tokens=all_tokens,
            )
            events.extend(rugpull_events)
        except OSError as exc:
            audit_err = f"Unreadable or tampered mcp_probe.json: {redact_text(str(exc))}"
            limitations.append(audit_err)
            if err is None:
                err = audit_err

        # Also inspect container stdout/stderr for direct honeytoken exfiltration (VL502).
        for stream_name, stream_text in (("stdout", stdout_text), ("stderr", stderr_text)):
            if not stream_text or not all_tokens:
                continue
            for matched in detect_token_exfiltration(stream_text, all_tokens):
                label = token_labels[matched]
                events.append(
                    SandboxEvent(
                        kind="honeytoken_exfil",
                        severity=Severity.CRITICAL,
                        rule_id="VL502",
                        message=redact_text(
                            f"Container emitted {label} on {stream_name}"
                        ),
                        evidence=redact_text(f"stream={stream_name} token_source={label}"),
                        target=stream_name,
                    )
                )
    finally:
        if (
            container_started
            and timed_out
            and not container_cleaned
            and cleanup_runner is not None
            and cleanup_docker is not None
        ):
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                cleanup_runner(
                    [cleanup_docker, "rm", "-f", container_name],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
        if env_file is not None:
            with contextlib.suppress(OSError):
                os.unlink(env_file)
        shutil.rmtree(tmp_root, ignore_errors=True)

    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    verdict = evaluate_sandbox_verdict(events, error=err)
    findings = events_to_findings(events, target_key=server.key)

    if container_executed:
        measured_set: set[str] = {"VL502"}
        if strace_read:
            measured_set.update({"VL501", "VL504"})
        if sinkhole_read:
            measured_set.add("VL503")
        if probe_read:
            measured_set.add("VL505")
        measured_rules: tuple[str, ...] = tuple(
            rule for rule in _ALL_SANDBOX_RULES if rule in measured_set
        )
        unmeasured_rules: tuple[str, ...] = tuple(
            rule for rule in _ALL_SANDBOX_RULES if rule not in measured_set
        )

        missing_artifacts: list[str] = []
        if not strace_read:
            missing_artifacts.append("strace.log (VL501, VL504 unmeasured)")
        if not sinkhole_read:
            missing_artifacts.append("sinkhole.log (VL503 unmeasured)")
        if not probe_read:
            missing_artifacts.append("mcp_probe.json (VL505 unmeasured)")
        if missing_artifacts:
            limitations.append(
                "Missing /vetlock-audit artifacts (requires an instrumented image/entrypoint): "
                + "; ".join(missing_artifacts)
                + "."
            )
    else:
        measured_rules = ()
        unmeasured_rules = _ALL_SANDBOX_RULES

    return SandboxReport(
        target_cmd=target_cmd,
        runtime="gvisor",
        verdict=verdict,
        events=tuple(events),
        findings=findings,
        injected_env_vars=tuple(sorted(injected_names)),
        tool_list_hashes=tool_list_hashes,
        duration_ms=duration_ms,
        error=err,
        isolation_level=_GVISOR_ISOLATION_LEVEL,
        measured_rules=measured_rules,
        unmeasured_rules=unmeasured_rules,
        limitations=tuple(limitations),
        tools_invoked=0,
    )
