from __future__ import annotations

import json
import os
import queue
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Literal

import yaml
from pydantic import ValidationError

from vetlock.agents.base import MAX_CONFIG_FILE_BYTES
from vetlock.checks.heuristics import check_server_inspection_heuristics
from vetlock.models import Finding, ServerConfig, ServerInspection, Severity
from vetlock.pins import _parse_store_data, project_pin_key
from vetlock.policy.evaluator import evaluate_policy
from vetlock.policy.schema import PolicyLoadError, VetLockPolicy
from vetlock.redaction import (
    enforce_owner_only_permissions,
    redact_json_value,
    redact_text,
)

__all__ = [
    "AuditLogError",
    "GuardDecision",
    "GuardEvent",
    "HookInputError",
    "HookTimeoutError",
    "append_audit_log",
    "evaluate_guard_event",
    "evaluate_hook_stream",
    "parse_hook_event",
    "read_hook_payload",
]

FailMode = Literal["closed", "open"]
DecisionKind = Literal["allow", "deny"]

_DEFAULT_TIMEOUT_SECONDS = 5.0
_DEFAULT_MAX_BYTES = 1_048_576
_READ_CHUNK_SIZE = 65_536
_MAX_HEURISTIC_TEXT_CHARS = 16_384


class HookInputError(ValueError):
    """Raised when a hook payload is empty, oversized, unreadable, or malformed."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))


class HookTimeoutError(TimeoutError):
    """Raised when reading a hook payload from stdin exceeds the configured timeout."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))


class AuditLogError(OSError):
    """Raised when an audit log path is unsafe (e.g., a symlink) or unwritable."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))


@dataclass(frozen=True)
class GuardEvent:
    """Normalized IDE hook event for offline VetLock guard evaluation."""

    client: str
    event_type: str
    server_name: str | None
    tool_name: str | None
    arguments: dict[str, Any]
    cwd: str | None
    session_id: str | None
    raw_keys: tuple[str, ...]
    tool_hash: str | None = None
    server_url: str | None = None


@dataclass(frozen=True)
class GuardDecision:
    """Offline allow/deny decision produced by the VetLock guard evaluator."""

    decision: DecisionKind
    reason: str
    rule_ids: tuple[str, ...]
    findings_count: int
    fail_mode: FailMode
    degraded: bool = False
    degraded_reason: str | None = None
    elapsed_ms: float = 0.0
    event: GuardEvent | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a redacted, JSON-serializable representation of this decision."""
        event_summary: dict[str, Any] | None = None
        if self.event is not None:
            event_summary = {
                "client": self.event.client,
                "event_type": self.event.event_type,
                "server_name": self.event.server_name,
                "tool_name": self.event.tool_name,
                "cwd": self.event.cwd,
                "session_id": self.event.session_id,
                "raw_keys": list(self.event.raw_keys),
                "argument_keys": sorted(str(k) for k in self.event.arguments),
            }
        raw_payload: dict[str, Any] = {
            "decision": self.decision,
            "reason": self.reason,
            "rule_ids": list(self.rule_ids),
            "findings_count": self.findings_count,
            "fail_mode": self.fail_mode,
            "degraded": self.degraded,
            "degraded_reason": self.degraded_reason,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "event": event_summary,
        }
        redacted = redact_json_value(raw_payload)
        if isinstance(redacted, dict):
            return {str(k): v for k, v in redacted.items()}
        return {}

    def to_hook_output(self, client: str) -> dict[str, Any]:
        """Format this decision into the client-specific hook protocol JSON object."""
        normalized = _normalize_client(client)
        safe_reason = redact_text(self.reason)

        if normalized == "claude_code":
            hook_event_name = (
                self.event.event_type
                if self.event is not None and self.event.event_type != "unknown"
                else "PreToolUse"
            )
            return {
                "hookSpecificOutput": {
                    "hookEventName": hook_event_name,
                    "permissionDecision": self.decision,
                    "permissionDecisionReason": safe_reason,
                }
            }

        if normalized == "cursor":
            return {
                "permission": self.decision,
                "user_message": safe_reason,
                "agent_message": safe_reason,
            }

        if normalized == "copilot":
            return {
                "decision": self.decision,
                "continue": self.decision == "allow",
                "reason": safe_reason,
                "permissionDecision": self.decision,
                "permissionDecisionReason": safe_reason,
                "rule_ids": list(self.rule_ids),
            }

        # Codex and generic clients share the decision/continue/reason envelope.
        return {
            "decision": self.decision,
            "continue": self.decision == "allow",
            "reason": safe_reason,
            "rule_ids": list(self.rule_ids),
        }


def _normalize_client(client: str) -> str:
    cleaned = client.strip().lower().replace("-", "_").replace(" ", "_")
    if cleaned in {"claude", "claude_code"}:
        return "claude_code"
    if cleaned in {"cursor"}:
        return "cursor"
    if cleaned in {"codex", "openai_codex"}:
        return "codex"
    if cleaned in {"copilot", "github_copilot", "vscode_copilot"}:
        return "copilot"
    return cleaned or "generic"


def read_hook_payload(
    stream: IO[str] | None = None,
    *,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> str:
    """Read a bounded UTF-8 hook payload from stream with a hard timeout and byte cap."""
    if timeout_seconds <= 0:
        raise HookInputError("timeout_seconds must be positive")
    if max_bytes <= 0:
        raise HookInputError("max_bytes must be positive")

    target_stream: IO[str] = sys.stdin if stream is None else stream
    result_queue: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

    def _reader() -> None:
        chunks: list[str] = []
        total_bytes = 0
        try:
            while True:
                to_read = min(_READ_CHUNK_SIZE, max_bytes - total_bytes + 1)
                chunk = target_stream.read(to_read)
                if not chunk:
                    break
                total_bytes += len(chunk.encode("utf-8"))
                if total_bytes > max_bytes:
                    result_queue.put(("oversize", total_bytes))
                    return
                chunks.append(chunk)
            result_queue.put(("ok", "".join(chunks)))
        except Exception as exc:  # pragma: no cover - defensive stream error path
            result_queue.put(("error", exc))

    worker = threading.Thread(target=_reader, name="vetlock-guard-stdin", daemon=True)
    worker.start()

    try:
        status, payload = result_queue.get(timeout=timeout_seconds)
    except queue.Empty:
        raise HookTimeoutError(
            f"Timed out reading hook payload after {timeout_seconds:.2f}s"
        ) from None

    if status == "oversize":
        raise HookInputError(f"Hook payload exceeded maximum size of {max_bytes} bytes")
    if status == "error":
        raise HookInputError(f"Failed to read hook payload: {payload}")

    assert isinstance(payload, str)
    if not payload.strip():
        raise HookInputError("Hook payload is empty")
    return payload


def _first_str(mapping: Mapping[str, Any], keys: Sequence[str]) -> str | None:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _parse_mcp_tool_name(
    server_name: str | None,
    tool_name: str | None,
) -> tuple[str | None, str | None]:
    """Split Claude Code / MCP qualified tool names like 'mcp__<server>__<tool>'."""
    if tool_name is not None and tool_name.startswith("mcp__"):
        remainder = tool_name[5:]
        if "__" in remainder:
            parsed_server, parsed_tool = remainder.split("__", 1)
            if parsed_server and parsed_tool:
                return (server_name or parsed_server, parsed_tool)
    return (server_name, tool_name)


def _extract_arguments(data: Mapping[str, Any]) -> dict[str, Any]:
    for key in (
        "tool_input",
        "toolInput",
        "arguments",
        "tool_arguments",
        "toolArguments",
        "input",
        "params",
    ):
        if key not in data or data[key] is None:
            continue
        raw_val = data[key]
        if isinstance(raw_val, dict):
            return dict(raw_val)
        if isinstance(raw_val, str):
            stripped = raw_val.strip()
            if not stripped:
                return {}
            try:
                decoded = json.loads(stripped)
            except json.JSONDecodeError:
                return {"_raw": raw_val}
            if isinstance(decoded, dict):
                return dict(decoded)
            return {"_value": decoded}
        return {"_value": raw_val}
    return {}


def parse_hook_event(
    raw_json: str,
    *,
    client: str = "generic",
    default_event: str | None = None,
) -> GuardEvent:
    """Parse a raw IDE hook JSON payload into a normalized GuardEvent."""
    if not raw_json or not raw_json.strip():
        raise HookInputError("Hook payload is empty")

    try:
        parsed: object = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise HookInputError(f"Malformed JSON hook payload: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise HookInputError("Hook payload must be a JSON object")

    raw_keys = tuple(sorted(str(k) for k in parsed))
    fallback_event = (
        default_event.strip()
        if default_event is not None and default_event.strip()
        else "unknown"
    )
    event_type = (
        _first_str(
            parsed,
            ("hook_event_name", "hookEventName", "event", "event_type", "eventName"),
        )
        or fallback_event
    )

    cwd = _first_str(
        parsed,
        ("cwd", "workspace_root", "workspaceRoot", "project_dir", "projectDir"),
    )
    if cwd is None:
        roots = parsed.get("workspace_roots")
        if isinstance(roots, list) and roots and isinstance(roots[0], str) and roots[0].strip():
            cwd = roots[0].strip()

    session_id = _first_str(
        parsed,
        ("session_id", "sessionId", "conversation_id", "conversationId"),
    )

    server_name = _first_str(
        parsed,
        ("server_name", "mcp_server", "mcpServer", "serverName", "server"),
    )
    server_url = _first_str(parsed, ("server_url", "serverUrl", "url"))
    raw_server = parsed.get("server")
    if isinstance(raw_server, Mapping):
        if server_name is None:
            server_name = _first_str(raw_server, ("name", "server_name"))
        if server_url is None:
            server_url = _first_str(raw_server, ("url", "server_url"))

    tool_name = _first_str(
        parsed,
        ("tool_name", "toolName", "tool", "command_name"),
    )
    raw_tool = parsed.get("tool")
    if tool_name is None and isinstance(raw_tool, Mapping):
        tool_name = _first_str(raw_tool, ("name", "tool_name"))

    server_name, tool_name = _parse_mcp_tool_name(server_name, tool_name)
    arguments = _extract_arguments(parsed)

    tool_hash = _first_str(
        parsed,
        ("tool_hash", "toolHash", "tool_sha256", "toolSha256"),
    )
    if tool_hash is None:
        tool_hash = _first_str(arguments, ("tool_hash", "toolHash"))

    return GuardEvent(
        client=_normalize_client(client),
        event_type=event_type,
        server_name=server_name,
        tool_name=tool_name,
        arguments=arguments,
        cwd=cwd,
        session_id=session_id,
        raw_keys=raw_keys,
        tool_hash=tool_hash,
        server_url=server_url,
    )


def _degraded_decision(
    *,
    fail_mode: FailMode,
    reason: str,
    elapsed_ms: float,
    event: GuardEvent | None = None,
) -> GuardDecision:
    safe_reason = redact_text(reason)
    decision: DecisionKind = "deny" if fail_mode == "closed" else "allow"
    return GuardDecision(
        decision=decision,
        reason=f"Guard evaluation degraded (fail_{fail_mode}): {safe_reason}",
        rule_ids=(),
        findings_count=0,
        fail_mode=fail_mode,
        degraded=True,
        degraded_reason=safe_reason,
        elapsed_ms=elapsed_ms,
        event=event,
    )


def _resolve_policy_path(event: GuardEvent, policy_path: Path | None) -> tuple[Path | None, bool]:
    """Return (resolved_path, explicit) for vetlock.yaml discovery."""
    if policy_path is not None:
        return (policy_path, True)
    if event.cwd:
        candidate = Path(event.cwd) / "vetlock.yaml"
        if candidate.is_file() or candidate.is_symlink():
            return (candidate, False)
    return (None, False)


def _resolve_pins_path(event: GuardEvent, pins_path: Path | None) -> tuple[Path | None, bool]:
    """Return (resolved_path, explicit) for pins.json discovery."""
    if pins_path is not None:
        return (pins_path, True)
    if event.cwd:
        candidate = Path(event.cwd) / ".vetlock" / "pins.json"
        if candidate.is_file() or candidate.is_symlink():
            return (candidate, False)
    return (None, False)


def _read_safe_config_text(path: Path, *, label: str) -> str:
    """Read a regular non-symlink UTF-8 config file with O_NOFOLLOW and size cap."""
    if path.is_symlink():
        raise HookInputError(f"Refusing to read symlink {label}: {path}")
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise HookInputError(f"{label.capitalize()} not found: {path}") from exc
    except OSError as exc:
        raise HookInputError(f"Unable to inspect {label} {path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise HookInputError(f"Refusing to read symlink {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise HookInputError(f"Refusing to read non-regular {label}: {path}")
    if st.st_size > MAX_CONFIG_FILE_BYTES:
        raise HookInputError(
            f"{label.capitalize()} exceeds maximum size ({MAX_CONFIG_FILE_BYTES} bytes): {path}"
        )

    flags = (
        os.O_RDONLY
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_BINARY", 0))
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise HookInputError(f"Unable to open {label} {path}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise HookInputError(f"Refusing to read non-regular {label}: {path}")
        if fst.st_size > MAX_CONFIG_FILE_BYTES:
            raise HookInputError(
                f"{label.capitalize()} exceeds maximum size ({MAX_CONFIG_FILE_BYTES} bytes): {path}"
            )
        chunks: list[bytes] = []
        total = 0
        limit = MAX_CONFIG_FILE_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(_READ_CHUNK_SIZE, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_CONFIG_FILE_BYTES:
            raise HookInputError(
                f"{label.capitalize()} exceeds maximum size ({MAX_CONFIG_FILE_BYTES} bytes): {path}"
            )
        raw = b"".join(chunks)
    except HookInputError:
        raise
    except OSError as exc:
        raise HookInputError(f"Failed to read {label} {path}: {exc}") from exc
    finally:
        os.close(fd)

    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HookInputError(f"{label.capitalize()} is not valid UTF-8 ({path}): {exc}") from exc


def _load_safe_policy(policy_file: Path) -> VetLockPolicy:
    """Load and validate a vetlock.yaml file safely (no symlinks, bounded size)."""
    try:
        raw_text = _read_safe_config_text(policy_file, label="policy file")
    except HookInputError as exc:
        raise PolicyLoadError(str(exc)) from exc

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"Failed to parse YAML in {policy_file}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise PolicyLoadError(f"Policy file {policy_file} must contain a top-level YAML mapping")

    try:
        return VetLockPolicy.model_validate(parsed)
    except ValidationError as exc:
        raise PolicyLoadError(f"Invalid policy schema in {policy_file}: {exc}") from exc


def _load_validated_server_pins(pins_file: Path) -> dict[str, dict[str, str]]:
    """Read pins.json once with O_NOFOLLOW + size cap, validate schema, return server tools."""
    text = _read_safe_config_text(pins_file, label="pins file")
    try:
        parsed: object = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HookInputError(f"Corrupt or unreadable pin store at {pins_file}: {exc.msg}") from exc

    validated = _parse_store_data(parsed)
    if validated is None:
        raise HookInputError(f"Unsupported or invalid pin store schema at {pins_file}")

    servers, _skills = validated
    return {pin_key: dict(entry["tools"]) for pin_key, entry in servers.items()}


def _match_pinned_server_tools(
    server_pins: Mapping[str, Mapping[str, str]],
    *,
    client: str,
    server_name: str,
    cwd: str | None = None,
    require_pin: bool = False,
) -> Mapping[str, str] | None:
    """Find pinned tools for server_name, preferring exact project + client matches."""
    client_key = f"{client}:{server_name}"
    if cwd:
        cwd_pin_key = project_pin_key(client_key, Path(cwd))
        if cwd_pin_key in server_pins:
            return server_pins[cwd_pin_key]
    if client_key in server_pins:
        return server_pins[client_key]
    client_suffix = f":{client_key}"
    for pin_key, tools in server_pins.items():
        if pin_key.endswith(client_suffix):
            return tools
    if server_name in server_pins:
        return server_pins[server_name]
    if not require_pin:
        generic_suffix = f":{server_name}"
        for pin_key, tools in server_pins.items():
            if pin_key.endswith(generic_suffix):
                return tools
    return None


def _check_pins(
    event: GuardEvent,
    pins_file: Path,
    *,
    require_pin: bool,
) -> list[Finding]:
    """Check event server/tool against a validated pins.json baseline."""
    if event.server_name is None:
        return []

    server_pins = _load_validated_server_pins(pins_file)
    pinned_tools = _match_pinned_server_tools(
        server_pins,
        client=event.client,
        server_name=event.server_name,
        cwd=event.cwd,
        require_pin=require_pin,
    )
    target_key = redact_text(f"{event.client}:{event.server_name}")

    if pinned_tools is None:
        if require_pin:
            return [
                Finding(
                    rule_id="VL300",
                    severity=Severity.HIGH,
                    target_key=target_key,
                    tool=redact_text(event.tool_name) if event.tool_name else None,
                    message=redact_text(
                        f"MCP server '{event.server_name}' is not pinned in {pins_file.name}"
                    ),
                    source=pins_file,
                )
            ]
        return []

    if event.tool_name is None:
        return []

    if event.tool_name not in pinned_tools:
        return [
            Finding(
                rule_id="VL302",
                severity=Severity.HIGH,
                target_key=target_key,
                tool=redact_text(event.tool_name),
                message=redact_text(
                    f"Tool '{event.tool_name}' on pinned MCP server '{event.server_name}' "
                    "is not present in approved pin baseline"
                ),
                source=pins_file,
            )
        ]

    expected_hash = pinned_tools[event.tool_name]
    if event.tool_hash is not None and event.tool_hash != expected_hash:
        return [
            Finding(
                rule_id="VL301",
                severity=Severity.CRITICAL,
                target_key=target_key,
                tool=redact_text(event.tool_name),
                message=redact_text(
                    f"Pinned MCP tool '{event.tool_name}' on '{event.server_name}' "
                    "hash mismatch (possible rug pull)"
                ),
                evidence=redact_text(
                    f"expected={expected_hash[:12]} actual={event.tool_hash[:12]}"
                ),
                source=pins_file,
            )
        ]

    return []


def _collect_bounded_text(event: GuardEvent, *, max_chars: int = _MAX_HEURISTIC_TEXT_CHARS) -> str:
    """Extract bounded text from tool_name and arguments without JSON escape distortion."""
    parts: list[str] = []
    total_chars = 0

    def _append(text: str) -> bool:
        nonlocal total_chars
        if not text:
            return True
        remaining = max_chars - total_chars
        if remaining <= 0:
            return False
        if len(text) > remaining:
            parts.append(text[:remaining])
            total_chars = max_chars
            return False
        parts.append(text)
        total_chars += len(text) + 1
        return total_chars < max_chars

    if event.tool_name and not _append(event.tool_name):
        return "\n".join(parts)

    stack: list[object] = [event.arguments]
    while stack and total_chars < max_chars:
        current = stack.pop()
        if isinstance(current, str):
            if not _append(current):
                break
        elif isinstance(current, Mapping):
            items = list(current.items())
            for key, value in reversed(items):
                stack.append(value)
                if isinstance(key, str):
                    stack.append(key)
        elif isinstance(current, Sequence) and not isinstance(current, (bytes, bytearray)):
            for item in reversed(current):
                stack.append(item)

    return "\n".join(parts)


def _check_lexical_heuristics(event: GuardEvent) -> list[Finding]:
    """Run VetLock's offline lexical heuristics over tool name and bounded arguments."""
    text = _collect_bounded_text(event)
    if not text:
        return []
    server_key = redact_text(f"{event.client}:{event.server_name or 'local'}")
    inspection = ServerInspection(
        server_key=server_key,
        tools=(),
        instructions=text,
    )
    all_findings = check_server_inspection_heuristics(inspection)
    return [f for f in all_findings if f.severity >= Severity.HIGH]


def _iter_audit_ancestors(audit_log_path: Path) -> list[Path]:
    """Return non-system ancestor directories of audit_log_path from shallowest to deepest."""
    parent = audit_log_path.parent
    candidate_roots: list[Path] = []
    for base in (Path.home(), Path(tempfile.gettempdir()), Path.cwd()):
        candidate_roots.append(base)
        try:
            resolved = base.resolve()
        except OSError:
            continue
        if resolved != base:
            candidate_roots.append(resolved)

    best_root: Path | None = None
    best_depth = -1
    for root in candidate_roots:
        try:
            parent.relative_to(root)
        except ValueError:
            continue
        depth = len(root.parts)
        if depth > best_depth:
            best_depth = depth
            best_root = root

    if best_root is not None:
        rel_parent = parent.relative_to(best_root)
        ancestors: list[Path] = []
        current = best_root
        for part in rel_parent.parts:
            current = current / part
            ancestors.append(current)
        return ancestors

    # Fallback when outside home/temp/cwd: check all ancestors below top-level system dirs.
    min_parts = 2 if os.name != "nt" else 1
    chain = [p for p in reversed(audit_log_path.parents) if len(p.parts) > min_parts]
    return chain or [parent]


def _assert_audit_ancestors_safe(audit_log_path: Path) -> None:
    """Refuse symlinked ancestor directories for an audit log path."""
    for ancestor in _iter_audit_ancestors(audit_log_path):
        if ancestor.is_symlink():
            raise AuditLogError(f"Refusing to write audit log inside symlink directory: {ancestor}")
        try:
            st = ancestor.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise AuditLogError(f"Unable to inspect audit log parent {ancestor}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise AuditLogError(f"Refusing to write audit log inside symlink directory: {ancestor}")
        if not stat.S_ISDIR(st.st_mode):
            raise AuditLogError(f"Audit log parent is not a directory: {ancestor}")


def append_audit_log(audit_log_path: Path, decision: GuardDecision) -> None:
    """Append a single redacted JSONL audit entry, refusing symlinks and enforcing 0o600."""
    _assert_audit_ancestors_safe(audit_log_path)
    if audit_log_path.is_symlink():
        raise AuditLogError(f"Refusing to write audit log to symlink: {audit_log_path}")

    parent = audit_log_path.parent
    parent_existed = parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed:
        enforce_owner_only_permissions(parent, is_dir=True)
    _assert_audit_ancestors_safe(audit_log_path)

    record: dict[str, Any] = {
        "timestamp": datetime.now(UTC).isoformat(),
        "decision": decision.decision,
        "reason": decision.reason,
        "rule_ids": list(decision.rule_ids),
        "findings_count": decision.findings_count,
        "fail_mode": decision.fail_mode,
        "degraded": decision.degraded,
        "degraded_reason": decision.degraded_reason,
        "elapsed_ms": round(decision.elapsed_ms, 3),
    }
    if decision.event is not None:
        record["client"] = decision.event.client
        record["event_type"] = decision.event.event_type
        record["server_name"] = decision.event.server_name
        record["tool_name"] = decision.event.tool_name
        record["cwd"] = decision.event.cwd
        record["session_id"] = decision.event.session_id
        record["argument_keys"] = sorted(str(k) for k in decision.event.arguments)

    redacted_record = redact_json_value(record)
    line = json.dumps(redacted_record, ensure_ascii=False, separators=(",", ":")) + "\n"
    encoded = line.encode("utf-8")

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    nofollow: int = int(getattr(os, "O_NOFOLLOW", 0))
    flags |= nofollow
    flags |= int(getattr(os, "O_BINARY", 0))

    try:
        fd = os.open(os.fspath(audit_log_path), flags, 0o600)
    except OSError as exc:
        raise AuditLogError(f"Unable to open audit log {audit_log_path}: {exc}") from exc

    used_fchmod = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuditLogError(
                f"Refusing to write audit log to non-regular file: {audit_log_path}"
            )
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise AuditLogError(f"Short write to audit log {audit_log_path}")
            written += n
        if os.name != "nt" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
            used_fchmod = True
    except AuditLogError:
        raise
    except OSError as exc:
        raise AuditLogError(f"Failed writing audit log {audit_log_path}: {exc}") from exc
    finally:
        os.close(fd)

    if not used_fchmod:
        enforce_owner_only_permissions(audit_log_path)


def _finalize_with_audit(
    decision: GuardDecision,
    *,
    audit_log_path: Path | None,
    start: float,
) -> GuardDecision:
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    finalized = replace(decision, elapsed_ms=elapsed_ms)
    if audit_log_path is None:
        return finalized

    try:
        append_audit_log(audit_log_path, finalized)
    except AuditLogError as exc:
        safe_err = redact_text(str(exc))
        degraded_decision: DecisionKind = (
            "deny"
            if finalized.decision == "deny" or finalized.fail_mode == "closed"
            else "allow"
        )
        return replace(
            finalized,
            decision=degraded_decision,
            degraded=True,
            degraded_reason=safe_err,
            reason=(
                finalized.reason
                if finalized.decision == "deny"
                else f"Audit log refused (fail_{finalized.fail_mode}): {safe_err}"
            ),
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
        )
    return finalized


def evaluate_guard_event(
    event: GuardEvent,
    *,
    policy_path: Path | None = None,
    pins_path: Path | None = None,
    fail_mode: FailMode = "closed",
    audit_log_path: Path | None = None,
    require_pin: bool = False,
) -> GuardDecision:
    """Evaluate a normalized GuardEvent offline against policy, pins, and lexical heuristics."""
    start = time.perf_counter()
    findings: list[Finding] = []

    # 1. Policy check (vetlock.yaml)
    resolved_policy, _explicit_policy = _resolve_policy_path(event, policy_path)
    if resolved_policy is not None:
        try:
            policy = _load_safe_policy(resolved_policy)
        except PolicyLoadError as exc:
            degraded = _degraded_decision(
                fail_mode=fail_mode,
                reason=str(exc),
                elapsed_ms=(time.perf_counter() - start) * 1000.0,
                event=event,
            )
            return _finalize_with_audit(degraded, audit_log_path=audit_log_path, start=start)

        if event.server_name is not None or event.server_url is not None:
            cfg = ServerConfig(
                client=event.client,
                name=event.server_name or "",
                source=resolved_policy,
                url=event.server_url,
            )
            tools_by_server: dict[str, list[str]] | None = (
                {cfg.key: [event.tool_name]} if event.tool_name is not None else None
            )
            findings.extend(
                evaluate_policy(
                    policy,
                    configs=[cfg],
                    tools_by_server=tools_by_server,
                )
            )

    # 2. Pin baseline check (pins.json)
    resolved_pins, explicit_pins = _resolve_pins_path(event, pins_path)
    if resolved_pins is not None:
        try:
            if explicit_pins and not resolved_pins.exists() and not resolved_pins.is_symlink():
                raise HookInputError(f"Explicit pins file not found: {resolved_pins}")
            findings.extend(
                _check_pins(event, resolved_pins, require_pin=require_pin)
            )
        except (HookInputError, OSError, json.JSONDecodeError) as exc:
            degraded = _degraded_decision(
                fail_mode=fail_mode,
                reason=str(exc),
                elapsed_ms=(time.perf_counter() - start) * 1000.0,
                event=event,
            )
            return _finalize_with_audit(degraded, audit_log_path=audit_log_path, start=start)
    elif require_pin and event.server_name is not None:
        findings.append(
            Finding(
                rule_id="VL300",
                severity=Severity.HIGH,
                target_key=redact_text(f"{event.client}:{event.server_name}"),
                tool=redact_text(event.tool_name) if event.tool_name else None,
                message=redact_text(
                    f"MCP server '{event.server_name}' is not pinned (no pins.json found)"
                ),
            )
        )

    # 3. Fast offline lexical heuristics check (VL1xx)
    findings.extend(_check_lexical_heuristics(event))

    if findings:
        unique_rule_ids = tuple(dict.fromkeys(f.rule_id for f in findings))
        primary_message = redact_text(findings[0].message)
        reason = (
            primary_message
            if len(findings) == 1
            else f"{primary_message} (+{len(findings) - 1} more)"
        )
        decision = GuardDecision(
            decision="deny",
            reason=reason,
            rule_ids=unique_rule_ids,
            findings_count=len(findings),
            fail_mode=fail_mode,
            event=event,
        )
    else:
        decision = GuardDecision(
            decision="allow",
            reason="Allowed by VetLock offline guard",
            rule_ids=(),
            findings_count=0,
            fail_mode=fail_mode,
            event=event,
        )

    return _finalize_with_audit(decision, audit_log_path=audit_log_path, start=start)


def evaluate_hook_stream(
    stream: IO[str] | None = None,
    *,
    client: str = "generic",
    default_event: str | None = None,
    policy_path: Path | None = None,
    pins_path: Path | None = None,
    fail_mode: FailMode = "closed",
    audit_log_path: Path | None = None,
    require_pin: bool = False,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> GuardDecision:
    """Read, parse, and evaluate a hook JSON stream with fail-closed/fail-open semantics."""
    start = time.perf_counter()
    try:
        raw_payload = read_hook_payload(
            stream,
            timeout_seconds=timeout_seconds,
            max_bytes=max_bytes,
        )
        event = parse_hook_event(raw_payload, client=client, default_event=default_event)
    except (HookTimeoutError, HookInputError) as exc:
        fallback_event: GuardEvent | None = None
        if default_event is not None and default_event.strip():
            fallback_event = GuardEvent(
                client=_normalize_client(client),
                event_type=default_event.strip(),
                server_name=None,
                tool_name=None,
                arguments={},
                cwd=None,
                session_id=None,
                raw_keys=(),
            )
        degraded = _degraded_decision(
            fail_mode=fail_mode,
            reason=str(exc),
            elapsed_ms=(time.perf_counter() - start) * 1000.0,
            event=fallback_event,
        )
        return _finalize_with_audit(degraded, audit_log_path=audit_log_path, start=start)

    return evaluate_guard_event(
        event,
        policy_path=policy_path,
        pins_path=pins_path,
        fail_mode=fail_mode,
        audit_log_path=audit_log_path,
        require_pin=require_pin,
    )
