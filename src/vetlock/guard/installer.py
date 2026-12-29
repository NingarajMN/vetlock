from __future__ import annotations

import contextlib
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from vetlock.agents.base import MAX_CONFIG_FILE_BYTES
from vetlock.guard.toml_editor import (
    VETLOCK_MANAGED_TAG,
    GuardTomlError,
    TomlHookEntry,
    inspect_codex_requirements_toml,
    remove_codex_requirements_toml,
    upsert_codex_requirements_toml,
)
from vetlock.redaction import (
    enforce_owner_only_permissions,
    redact_json_value,
    redact_text,
)

__all__ = [
    "SUPPORTED_CLIENTS",
    "ClientName",
    "FailMode",
    "GuardClientStatus",
    "GuardInstallError",
    "HookInstallResult",
    "Scope",
    "build_guard_command",
    "compute_tightened_policy_mode",
    "guard_status",
    "install_client_hooks",
    "install_hooks",
    "resolve_hook_path",
    "tighten_copilot_policy_permissions",
    "uninstall_client_hooks",
    "uninstall_hooks",
]

ClientName = Literal["claude_code", "cursor", "codex", "copilot"]
FailMode = Literal["closed", "open"]
Scope = Literal["user", "managed"]
InstallAction = Literal[
    "installed",
    "updated",
    "unchanged",
    "uninstalled",
    "not_installed",
    "error",
]

SUPPORTED_CLIENTS: tuple[ClientName, ...] = (
    "claude_code",
    "cursor",
    "codex",
    "copilot",
)

_UTF8_BOM_BYTES: bytes = b"\xef\xbb\xbf"
_CONTROL_CHARS: frozenset[str] = frozenset({"\x00", "\r", "\n"})
_WINDOWS_SHELL_META_CHARS: frozenset[str] = frozenset(
    {"&", "|", "<", ">", "%", "^", "!", '"', "`"}
)

_CLIENT_EVENTS: dict[ClientName, tuple[str, ...]] = {
    "claude_code": ("PreToolUse", "SessionStart"),
    "cursor": ("beforeMCPExecution", "SessionStart"),
    "codex": ("PreToolUse", "SessionStart"),
    "copilot": ("PreToolUse", "SessionStart"),
}


class GuardInstallError(RuntimeError):
    """Raised when installing, uninstalling, or inspecting VetLock guard hooks fails safely."""


@dataclass(frozen=True)
class HookInstallResult:
    """Result of installing or uninstalling VetLock guard hooks for a single client."""

    client: str
    scope: Scope
    target_path: Path
    action: InstallAction
    changed: bool
    events: tuple[str, ...] = ()
    backup_path: Path | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "client": self.client,
            "scope": self.scope,
            "target_path": str(self.target_path),
            "action": self.action,
            "changed": self.changed,
            "events": list(self.events),
            "backup_path": str(self.backup_path) if self.backup_path is not None else None,
            "error": self.error,
        }


@dataclass(frozen=True)
class GuardClientStatus:
    """Current VetLock guard hook installation status for a single client."""

    client: str
    scope: Scope
    target_path: Path
    exists: bool
    installed: bool
    events: tuple[str, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "client": self.client,
            "scope": self.scope,
            "target_path": str(self.target_path),
            "exists": self.exists,
            "installed": self.installed,
            "events": list(self.events),
            "error": self.error,
        }


def _validate_client(client: str) -> ClientName:
    if client not in SUPPORTED_CLIENTS:
        supported = ", ".join(SUPPORTED_CLIENTS)
        raise ValueError(f"Unsupported guard client {client!r}; expected one of: {supported}")
    return client  # type: ignore[return-value]


def _resolve_clients(clients: Sequence[str] | None) -> tuple[ClientName, ...]:
    if clients is None:
        return SUPPORTED_CLIENTS
    resolved: list[ClientName] = []
    seen: set[ClientName] = set()
    for raw in clients:
        name = _validate_client(raw)
        if name not in seen:
            seen.add(name)
            resolved.append(name)
    return tuple(resolved)


def _reject_control_chars(value: str) -> None:
    if any(ch in _CONTROL_CHARS for ch in value):
        raise GuardInstallError(
            "Refusing to embed CLI argument containing control characters (NUL/CR/LF)"
        )


def _quote_cli_arg_posix(value: str) -> str:
    _reject_control_chars(value)
    return shlex.quote(value)


def _quote_cli_arg_windows(value: str) -> str:
    _reject_control_chars(value)
    bad_chars = sorted({ch for ch in value if ch in _WINDOWS_SHELL_META_CHARS})
    if bad_chars:
        joined = "".join(bad_chars)
        raise GuardInstallError(
            "Refusing to embed CLI argument containing unsafe Windows shell metacharacters: "
            f"{joined}"
        )
    return subprocess.list2cmdline([value])


def _quote_cli_arg(value: str) -> str:
    if os.name == "nt":
        return _quote_cli_arg_windows(value)
    return _quote_cli_arg_posix(value)


def build_guard_command(
    client: str,
    *,
    event: str | None = None,
    vetlock_command: str = "vetlock",
    policy_path: Path | None = None,
    pins_path: Path | None = None,
    fail_mode: FailMode = "closed",
) -> str:
    """Construct the offline CLI command invoked by an IDE/agent hook."""
    client_name = _validate_client(client)
    parts: list[str] = [
        _quote_cli_arg(vetlock_command),
        "guard",
        "eval",
        "--client",
        client_name,
        "--fail-mode",
        fail_mode,
    ]
    if event is not None:
        parts.extend(["--event", _quote_cli_arg(event)])
    if policy_path is not None:
        parts.extend(["--policy", _quote_cli_arg(str(policy_path))])
    if pins_path is not None:
        parts.extend(["--pins", _quote_cli_arg(str(pins_path))])
    return " ".join(parts)


def resolve_hook_path(
    client: str,
    *,
    managed: bool = False,
    home: Path | None = None,
    managed_root: Path | None = None,
) -> Path:
    """Resolve the user-scope or OS-level managed hook config path for a client."""
    client_name = _validate_client(client)
    if not managed:
        base_home = home if home is not None else Path.home()
        if client_name == "claude_code":
            return base_home / ".claude" / "settings.json"
        if client_name == "cursor":
            return base_home / ".cursor" / "hooks.json"
        if client_name == "codex":
            return base_home / ".codex" / "hooks.json"
        return base_home / ".copilot" / "hooks" / "vetlock-guard.json"

    if managed_root is not None:
        if client_name == "claude_code":
            return managed_root / "claude" / "managed-settings.json"
        if client_name == "cursor":
            return managed_root / "cursor" / "hooks.json"
        if client_name == "codex":
            return managed_root / "codex" / "requirements.toml"
        return managed_root / "copilot" / "hooks" / "vetlock-guard.json"

    if sys.platform == "darwin":
        app_support = Path("/Library/Application Support")
        if client_name == "claude_code":
            return app_support / "ClaudeCode" / "managed-settings.json"
        if client_name == "cursor":
            return app_support / "Cursor" / "hooks.json"
        if client_name == "codex":
            return app_support / "Codex" / "requirements.toml"
        return app_support / "GitHubCopilot" / "hooks" / "vetlock-guard.json"

    if sys.platform == "win32":
        program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        if client_name == "claude_code":
            return program_data / "ClaudeCode" / "managed-settings.json"
        if client_name == "cursor":
            return program_data / "Cursor" / "hooks.json"
        if client_name == "codex":
            return program_data / "Codex" / "requirements.toml"
        return program_data / "GitHubCopilot" / "hooks" / "vetlock-guard.json"

    # Linux and other POSIX systems
    etc = Path("/etc")
    if client_name == "claude_code":
        return etc / "claude-code" / "managed-settings.json"
    if client_name == "cursor":
        return etc / "cursor" / "hooks.json"
    if client_name == "codex":
        return etc / "codex" / "requirements.toml"
    return etc / "github-copilot" / "hooks" / "vetlock-guard.json"


def compute_tightened_policy_mode(mode: int) -> int:
    """Strip group/other write bits from a POSIX file mode (mode & ~0o022)."""
    return (mode & 0o777) & ~0o022


def tighten_copilot_policy_permissions(path: Path) -> int | None:
    """Ensure a Copilot hook policy file is not group- or world-writable on POSIX."""
    if os.name == "nt":
        return None
    try:
        st = path.lstat()
    except OSError as exc:
        raise GuardInstallError(f"Failed to stat Copilot policy file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise GuardInstallError(f"Refusing to modify permissions on symlink target: {path}")
    new_mode = compute_tightened_policy_mode(stat.S_IMODE(st.st_mode))
    if stat.S_IMODE(st.st_mode) != new_mode:
        os.chmod(path, new_mode)
    return new_mode


def _resolve_trusted_root(
    *,
    managed: bool = False,
    home: Path | None = None,
    managed_root: Path | None = None,
) -> Path:
    """Return the trusted root directory beneath which ancestor symlinks are rejected."""
    if not managed:
        return home if home is not None else Path.home()
    if managed_root is not None:
        return managed_root
    if sys.platform == "darwin":
        return Path("/Library/Application Support")
    if sys.platform == "win32":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    return Path("/etc")


def _iter_ancestors_under_root(path: Path, trusted_root: Path | None) -> list[Path]:
    """Return ancestor directories from shallowest to deepest beneath trusted_root."""
    if trusted_root is not None:
        try:
            rel_parent = path.parent.relative_to(trusted_root)
        except ValueError:
            rel_parent = None
        if rel_parent is not None:
            ancestors: list[Path] = []
            current = trusted_root
            for part in rel_parent.parts:
                current = current / part
                ancestors.append(current)
            return ancestors
    return [path.parent]


def _assert_not_symlink_target(
    path: Path,
    *,
    trusted_root: Path | None = None,
) -> os.stat_result | None:
    """Refuse symlink targets and symlink ancestor dirs; return lstat if target exists."""
    for ancestor in _iter_ancestors_under_root(path, trusted_root):
        if ancestor.is_symlink():
            raise GuardInstallError(f"Refusing to operate inside symlink directory: {ancestor}")
        try:
            ancestor_st = ancestor.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise GuardInstallError(f"Cannot inspect parent directory {ancestor}: {exc}") from exc

        if stat.S_ISLNK(ancestor_st.st_mode):
            raise GuardInstallError(f"Refusing to operate inside symlink directory: {ancestor}")
        if not stat.S_ISDIR(ancestor_st.st_mode):
            raise GuardInstallError(f"Parent path is not a directory: {ancestor}")

    if path.is_symlink():
        raise GuardInstallError(f"Refusing to operate on symlink target: {path}")

    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise GuardInstallError(f"Cannot inspect target file {path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise GuardInstallError(f"Refusing to operate on symlink target: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise GuardInstallError(f"Refusing to operate on non-regular file target: {path}")
    if st.st_size > MAX_CONFIG_FILE_BYTES:
        raise GuardInstallError(
            f"Target file exceeds maximum supported size ({MAX_CONFIG_FILE_BYTES} bytes): {path}"
        )
    return st


def _read_text_with_bom(path: Path) -> tuple[str, bool]:
    """Read a regular non-symlink UTF-8 file using O_NOFOLLOW + fstat size cap."""
    flags = (
        os.O_RDONLY
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_BINARY", 0))
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise GuardInstallError(f"Unable to open target file {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GuardInstallError(f"Refusing to read non-regular file target: {path}")
        if st.st_size > MAX_CONFIG_FILE_BYTES:
            raise GuardInstallError(
                f"Target file exceeds maximum supported size ({MAX_CONFIG_FILE_BYTES} bytes): "
                f"{path}"
            )
        chunks: list[bytes] = []
        total = 0
        limit = MAX_CONFIG_FILE_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(65_536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_CONFIG_FILE_BYTES:
            raise GuardInstallError(
                f"Target file exceeds maximum supported size ({MAX_CONFIG_FILE_BYTES} bytes): "
                f"{path}"
            )
        raw = b"".join(chunks)
    except GuardInstallError:
        raise
    except OSError as exc:
        raise GuardInstallError(f"Failed to read target file {path}: {exc}") from exc
    finally:
        os.close(fd)

    has_bom = raw.startswith(_UTF8_BOM_BYTES)
    payload = raw[len(_UTF8_BOM_BYTES) :] if has_bom else raw
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GuardInstallError(f"File is not valid UTF-8 ({path}): {exc}") from exc
    return text, has_bom


def _atomic_write_text(
    path: Path,
    text: str,
    *,
    has_bom: bool = False,
    mode: int | None = None,
    trusted_root: Path | None = None,
) -> None:
    """Atomically write UTF-8 text (optionally with BOM) via temp file + os.replace."""
    _assert_not_symlink_target(path, trusted_root=trusted_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Re-verify neither ancestors nor target became a symlink before replacing.
    _assert_not_symlink_target(path, trusted_root=trusted_root)

    encoded = text.encode("utf-8")
    if has_bom:
        encoded = _UTF8_BOM_BYTES + encoded

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())

        if mode is not None and os.name != "nt":
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def _choose_backup_path(target_path: Path) -> Path:
    candidate = target_path.with_name(f"{target_path.name}.vetlock.bak")
    if not candidate.exists() and not candidate.is_symlink():
        return candidate
    for idx in range(1, 1000):
        numbered = target_path.with_name(f"{target_path.name}.vetlock.{idx}.bak")
        if not numbered.exists() and not numbered.is_symlink():
            return numbered
    raise GuardInstallError(f"Unable to allocate backup filename for {target_path}")


def _write_redacted_json_backup(
    target_path: Path,
    existing_data: dict[str, Any],
    *,
    has_bom: bool,
    trusted_root: Path | None = None,
) -> Path:
    backup_path = _choose_backup_path(target_path)
    redacted = redact_json_value(existing_data)
    serialized = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
    _atomic_write_text(
        backup_path,
        serialized,
        has_bom=has_bom,
        mode=0o600 if os.name != "nt" else None,
        trusted_root=trusted_root,
    )
    enforce_owner_only_permissions(backup_path)
    return backup_path


def _write_redacted_toml_backup(
    target_path: Path,
    existing_text: str,
    *,
    has_bom: bool,
    trusted_root: Path | None = None,
) -> Path:
    backup_path = _choose_backup_path(target_path)
    redacted_text = redact_text(existing_text)
    _atomic_write_text(
        backup_path,
        redacted_text,
        has_bom=has_bom,
        mode=0o600 if os.name != "nt" else None,
        trusted_root=trusted_root,
    )
    enforce_owner_only_permissions(backup_path)
    return backup_path


def _is_vetlock_hook_dict(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get("managed_by") == VETLOCK_MANAGED_TAG:
        return True
    cmd = obj.get("command")
    return isinstance(cmd, str) and "vetlock guard eval" in cmd


def _parse_json_object(text: str, path: Path) -> dict[str, Any]:
    if text.strip() == "":
        return {}
    try:
        parsed: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise GuardInstallError(f"Malformed JSON in {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GuardInstallError(f"Expected JSON object at root of {path}")
    return parsed


def _make_claude_matcher_entry(command: str) -> dict[str, Any]:
    return {
        "matcher": "*",
        "hooks": [
            {
                "type": "command",
                "command": command,
                "managed_by": VETLOCK_MANAGED_TAG,
            }
        ],
    }


def _make_cursor_hook_entry(command: str) -> dict[str, Any]:
    return {
        "command": command,
        "managed_by": VETLOCK_MANAGED_TAG,
    }


def _make_codex_json_hook_entry(command: str) -> dict[str, Any]:
    return {
        "matcher": "*",
        "command": command,
        "managed_by": VETLOCK_MANAGED_TAG,
    }


def _make_copilot_hook_entry(command: str) -> dict[str, Any]:
    return {
        "type": "command",
        "command": command,
        "managed_by": VETLOCK_MANAGED_TAG,
    }


def _upsert_claude_event_list(entries: list[Any], command: str) -> list[Any]:
    desired = _make_claude_matcher_entry(command)
    updated: list[Any] = []
    replaced = False

    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("hooks"), list):
            inner_hooks = item["hooks"]
            has_vetlock = any(_is_vetlock_hook_dict(h) for h in inner_hooks)
            if has_vetlock:
                non_vetlock = [h for h in inner_hooks if not _is_vetlock_hook_dict(h)]
                if not non_vetlock:
                    if not replaced:
                        updated.append(desired)
                        replaced = True
                    continue
                new_item = dict(item)
                if not replaced:
                    new_item["hooks"] = [
                        *non_vetlock,
                        {
                            "type": "command",
                            "command": command,
                            "managed_by": VETLOCK_MANAGED_TAG,
                        },
                    ]
                    replaced = True
                else:
                    new_item["hooks"] = non_vetlock
                updated.append(new_item)
                continue
        elif _is_vetlock_hook_dict(item):
            if not replaced:
                updated.append(desired)
                replaced = True
            continue
        updated.append(item)

    if not replaced:
        updated.append(desired)
    return updated


def _remove_claude_event_list(entries: list[Any]) -> list[Any]:
    kept: list[Any] = []
    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("hooks"), list):
            inner_hooks = item["hooks"]
            if any(_is_vetlock_hook_dict(h) for h in inner_hooks):
                remaining = [h for h in inner_hooks if not _is_vetlock_hook_dict(h)]
                if remaining:
                    new_item = dict(item)
                    new_item["hooks"] = remaining
                    kept.append(new_item)
                continue
        elif _is_vetlock_hook_dict(item):
            continue
        kept.append(item)
    return kept


def _claude_event_has_vetlock(entries: list[Any]) -> bool:
    for item in entries:
        if _is_vetlock_hook_dict(item):
            return True
        if (
            isinstance(item, dict)
            and isinstance(item.get("hooks"), list)
            and any(_is_vetlock_hook_dict(h) for h in item["hooks"])
        ):
            return True
    return False


def _upsert_flat_event_list(entries: list[Any], desired: dict[str, Any]) -> list[Any]:
    updated: list[Any] = []
    replaced = False
    for item in entries:
        if _is_vetlock_hook_dict(item):
            if not replaced:
                updated.append(desired)
                replaced = True
            continue
        updated.append(item)
    if not replaced:
        updated.append(desired)
    return updated


def _remove_flat_event_list(entries: list[Any]) -> list[Any]:
    return [item for item in entries if not _is_vetlock_hook_dict(item)]


def _upsert_json_hooks(
    client: ClientName,
    data: dict[str, Any],
    *,
    vetlock_command: str,
    policy_path: Path | None,
    pins_path: Path | None,
    fail_mode: FailMode,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Return a new JSON dict with VetLock hooks installed/updated for client."""
    result: dict[str, Any] = dict(data)
    if client in ("cursor", "copilot") and "version" not in result:
        result["version"] = 1

    raw_hooks = result.get("hooks")
    if raw_hooks is None:
        hooks: dict[str, Any] = {}
    elif isinstance(raw_hooks, dict):
        hooks = dict(raw_hooks)
    else:
        raise GuardInstallError(f"Expected 'hooks' to be a JSON object for {client}")

    events = _CLIENT_EVENTS[client]
    for event in events:
        raw_list = hooks.get(event)
        if raw_list is None:
            current_list: list[Any] = []
        elif isinstance(raw_list, list):
            current_list = list(raw_list)
        else:
            raise GuardInstallError(f"Expected 'hooks.{event}' to be a JSON array for {client}")

        cmd = build_guard_command(
            client,
            event=event,
            vetlock_command=vetlock_command,
            policy_path=policy_path,
            pins_path=pins_path,
            fail_mode=fail_mode,
        )

        if client == "claude_code":
            hooks[event] = _upsert_claude_event_list(current_list, cmd)
        elif client == "cursor":
            hooks[event] = _upsert_flat_event_list(current_list, _make_cursor_hook_entry(cmd))
        elif client == "codex":
            hooks[event] = _upsert_flat_event_list(current_list, _make_codex_json_hook_entry(cmd))
        else:
            hooks[event] = _upsert_flat_event_list(current_list, _make_copilot_hook_entry(cmd))

    result["hooks"] = hooks
    return result, events


def _remove_json_hooks(
    client: ClientName,
    data: dict[str, Any],
) -> tuple[dict[str, Any], bool, bool]:
    """Return (new_data, removed_any, should_delete_file)."""
    raw_hooks = data.get("hooks")
    if raw_hooks is None:
        return dict(data), False, False
    if not isinstance(raw_hooks, dict):
        raise GuardInstallError(f"Expected 'hooks' to be a JSON object for {client}")

    hooks: dict[str, Any] = dict(raw_hooks)
    removed_any = False

    for event in list(hooks.keys()):
        raw_list = hooks[event]
        if not isinstance(raw_list, list):
            continue
        if client == "claude_code":
            cleaned = _remove_claude_event_list(raw_list)
        else:
            cleaned = _remove_flat_event_list(raw_list)

        if cleaned != raw_list:
            removed_any = True
            if cleaned:
                hooks[event] = cleaned
            else:
                del hooks[event]

    if not removed_any:
        return dict(data), False, False

    new_data = dict(data)
    if hooks:
        new_data["hooks"] = hooks
    else:
        new_data.pop("hooks", None)

    # Remove VetLock-owned empty scaffolding/files when no unrelated user/admin keys remain.
    remaining_keys = set(new_data.keys())
    should_delete = not remaining_keys or (
        client in ("cursor", "copilot") and remaining_keys == {"version"}
    )

    return new_data, True, should_delete


def _inspect_json_hooks(client: ClientName, data: dict[str, Any]) -> tuple[bool, tuple[str, ...]]:
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return False, ()

    found: list[str] = []
    for event_name, raw_list in hooks.items():
        if not isinstance(raw_list, list):
            continue
        if client == "claude_code":
            if _claude_event_has_vetlock(raw_list):
                found.append(str(event_name))
        else:
            if any(_is_vetlock_hook_dict(item) for item in raw_list):
                found.append(str(event_name))
    return bool(found), tuple(sorted(found))


def install_client_hooks(
    client: str,
    *,
    managed: bool = False,
    home: Path | None = None,
    managed_root: Path | None = None,
    policy_path: Path | None = None,
    pins_path: Path | None = None,
    fail_mode: FailMode = "closed",
    vetlock_command: str = "vetlock",
    create_backup: bool = True,
) -> HookInstallResult:
    """Install or update VetLock guard hooks for a single client."""
    client_name = _validate_client(client)
    scope: Scope = "managed" if managed else "user"
    target_path = resolve_hook_path(
        client_name,
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    trusted_root = _resolve_trusted_root(
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    existing_st = _assert_not_symlink_target(target_path, trusted_root=trusted_root)
    existed = existing_st is not None
    existing_mode: int | None = (
        stat.S_IMODE(existing_st.st_mode) if existing_st is not None else None
    )

    if client_name == "codex" and managed:
        existing_text, has_bom = _read_text_with_bom(target_path) if existed else ("", False)
        entries = tuple(
            TomlHookEntry(
                event=event,
                command=build_guard_command(
                    client_name,
                    event=event,
                    vetlock_command=vetlock_command,
                    policy_path=policy_path,
                    pins_path=pins_path,
                    fail_mode=fail_mode,
                ),
            )
            for event in _CLIENT_EVENTS[client_name]
        )
        # Validate and transform in memory first; GuardTomlError leaves file untouched.
        edit_res = upsert_codex_requirements_toml(existing_text, entries)
        if not edit_res.changed and existed:
            return HookInstallResult(
                client=client_name,
                scope=scope,
                target_path=target_path,
                action="unchanged",
                changed=False,
                events=_CLIENT_EVENTS[client_name],
            )
        backup_path: Path | None = None
        if existed and create_backup:
            backup_path = _write_redacted_toml_backup(
                target_path,
                existing_text,
                has_bom=has_bom,
                trusted_root=trusted_root,
            )
        _atomic_write_text(
            target_path,
            edit_res.content,
            has_bom=has_bom,
            mode=existing_mode,
            trusted_root=trusted_root,
        )
        return HookInstallResult(
            client=client_name,
            scope=scope,
            target_path=target_path,
            action="updated" if existed else "installed",
            changed=True,
            events=_CLIENT_EVENTS[client_name],
            backup_path=backup_path,
        )

    # JSON targets (claude_code, cursor, codex user, copilot)
    existing_text, has_bom = _read_text_with_bom(target_path) if existed else ("", False)
    existing_data = _parse_json_object(existing_text, target_path) if existed else {}
    new_data, events = _upsert_json_hooks(
        client_name,
        existing_data,
        vetlock_command=vetlock_command,
        policy_path=policy_path,
        pins_path=pins_path,
        fail_mode=fail_mode,
    )

    if existed and new_data == existing_data:
        if client_name == "copilot":
            tighten_copilot_policy_permissions(target_path)
        return HookInstallResult(
            client=client_name,
            scope=scope,
            target_path=target_path,
            action="unchanged",
            changed=False,
            events=events,
        )

    backup_path = None
    if existed and create_backup:
        backup_path = _write_redacted_json_backup(
            target_path,
            existing_data,
            has_bom=has_bom,
            trusted_root=trusted_root,
        )

    serialized = json.dumps(new_data, indent=2, ensure_ascii=False) + "\n"
    write_mode: int | None = existing_mode
    if client_name == "copilot":
        base_mode = existing_mode if existing_mode is not None else 0o644
        write_mode = compute_tightened_policy_mode(base_mode)

    _atomic_write_text(
        target_path,
        serialized,
        has_bom=has_bom,
        mode=write_mode,
        trusted_root=trusted_root,
    )
    if client_name == "copilot":
        tighten_copilot_policy_permissions(target_path)

    return HookInstallResult(
        client=client_name,
        scope=scope,
        target_path=target_path,
        action="updated" if existed else "installed",
        changed=True,
        events=events,
        backup_path=backup_path,
    )


def uninstall_client_hooks(
    client: str,
    *,
    managed: bool = False,
    home: Path | None = None,
    managed_root: Path | None = None,
    create_backup: bool = True,
) -> HookInstallResult:
    """Remove only VetLock-managed guard hooks for a single client."""
    client_name = _validate_client(client)
    scope: Scope = "managed" if managed else "user"
    target_path = resolve_hook_path(
        client_name,
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    trusted_root = _resolve_trusted_root(
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    existing_st = _assert_not_symlink_target(target_path, trusted_root=trusted_root)
    if existing_st is None:
        return HookInstallResult(
            client=client_name,
            scope=scope,
            target_path=target_path,
            action="not_installed",
            changed=False,
        )

    existing_mode = stat.S_IMODE(existing_st.st_mode)
    existing_text, has_bom = _read_text_with_bom(target_path)

    if client_name == "codex" and managed:
        edit_res = remove_codex_requirements_toml(existing_text)
        if not edit_res.changed:
            return HookInstallResult(
                client=client_name,
                scope=scope,
                target_path=target_path,
                action="not_installed",
                changed=False,
            )
        backup_path: Path | None = None
        if create_backup:
            backup_path = _write_redacted_toml_backup(
                target_path,
                existing_text,
                has_bom=has_bom,
                trusted_root=trusted_root,
            )
        if edit_res.is_empty:
            target_path.unlink(missing_ok=True)
        else:
            _atomic_write_text(
                target_path,
                edit_res.content,
                has_bom=has_bom,
                mode=existing_mode,
                trusted_root=trusted_root,
            )
        return HookInstallResult(
            client=client_name,
            scope=scope,
            target_path=target_path,
            action="uninstalled",
            changed=True,
            backup_path=backup_path,
        )

    existing_data = _parse_json_object(existing_text, target_path)
    new_data, removed_any, should_delete = _remove_json_hooks(client_name, existing_data)
    if not removed_any:
        return HookInstallResult(
            client=client_name,
            scope=scope,
            target_path=target_path,
            action="not_installed",
            changed=False,
        )

    backup_path = None
    if create_backup:
        backup_path = _write_redacted_json_backup(
            target_path,
            existing_data,
            has_bom=has_bom,
            trusted_root=trusted_root,
        )

    if should_delete:
        target_path.unlink(missing_ok=True)
    else:
        serialized = json.dumps(new_data, indent=2, ensure_ascii=False) + "\n"
        write_mode = (
            compute_tightened_policy_mode(existing_mode)
            if client_name == "copilot"
            else existing_mode
        )
        _atomic_write_text(
            target_path,
            serialized,
            has_bom=has_bom,
            mode=write_mode,
            trusted_root=trusted_root,
        )
        if client_name == "copilot":
            tighten_copilot_policy_permissions(target_path)

    return HookInstallResult(
        client=client_name,
        scope=scope,
        target_path=target_path,
        action="uninstalled",
        changed=True,
        backup_path=backup_path,
    )


def install_hooks(
    clients: Sequence[str] | None = None,
    *,
    managed: bool = False,
    home: Path | None = None,
    managed_root: Path | None = None,
    policy_path: Path | None = None,
    pins_path: Path | None = None,
    fail_mode: FailMode = "closed",
    vetlock_command: str = "vetlock",
    create_backup: bool = True,
) -> list[HookInstallResult]:
    """Install VetLock guard hooks for one or more clients with per-client error isolation."""
    selected = _resolve_clients(clients)
    scope: Scope = "managed" if managed else "user"
    results: list[HookInstallResult] = []
    for client in selected:
        target_path = resolve_hook_path(
            client,
            managed=managed,
            home=home,
            managed_root=managed_root,
        )
        try:
            results.append(
                install_client_hooks(
                    client,
                    managed=managed,
                    home=home,
                    managed_root=managed_root,
                    policy_path=policy_path,
                    pins_path=pins_path,
                    fail_mode=fail_mode,
                    vetlock_command=vetlock_command,
                    create_backup=create_backup,
                )
            )
        except (GuardInstallError, GuardTomlError, OSError, ValueError) as exc:
            results.append(
                HookInstallResult(
                    client=client,
                    scope=scope,
                    target_path=target_path,
                    action="error",
                    changed=False,
                    error=redact_text(str(exc)),
                )
            )
    return results


def uninstall_hooks(
    clients: Sequence[str] | None = None,
    *,
    managed: bool = False,
    home: Path | None = None,
    managed_root: Path | None = None,
    create_backup: bool = True,
) -> list[HookInstallResult]:
    """Uninstall VetLock guard hooks for one or more clients with per-client error isolation."""
    selected = _resolve_clients(clients)
    scope: Scope = "managed" if managed else "user"
    results: list[HookInstallResult] = []
    for client in selected:
        target_path = resolve_hook_path(
            client,
            managed=managed,
            home=home,
            managed_root=managed_root,
        )
        try:
            results.append(
                uninstall_client_hooks(
                    client,
                    managed=managed,
                    home=home,
                    managed_root=managed_root,
                    create_backup=create_backup,
                )
            )
        except (GuardInstallError, GuardTomlError, OSError, ValueError) as exc:
            results.append(
                HookInstallResult(
                    client=client,
                    scope=scope,
                    target_path=target_path,
                    action="error",
                    changed=False,
                    error=redact_text(str(exc)),
                )
            )
    return results


def guard_status(
    clients: Sequence[str] | None = None,
    *,
    managed: bool = False,
    home: Path | None = None,
    managed_root: Path | None = None,
) -> list[GuardClientStatus]:
    """Inspect current VetLock guard hook installation status for one or more clients."""
    selected = _resolve_clients(clients)
    scope: Scope = "managed" if managed else "user"
    statuses: list[GuardClientStatus] = []

    for client in selected:
        target_path = resolve_hook_path(
            client,
            managed=managed,
            home=home,
            managed_root=managed_root,
        )
        trusted_root = _resolve_trusted_root(
            managed=managed,
            home=home,
            managed_root=managed_root,
        )
        try:
            existing_st = _assert_not_symlink_target(target_path, trusted_root=trusted_root)
            if existing_st is None:
                statuses.append(
                    GuardClientStatus(
                        client=client,
                        scope=scope,
                        target_path=target_path,
                        exists=False,
                        installed=False,
                    )
                )
                continue

            text, _ = _read_text_with_bom(target_path)
            if client == "codex" and managed:
                installed, events = inspect_codex_requirements_toml(text)
            else:
                data = _parse_json_object(text, target_path)
                installed, events = _inspect_json_hooks(client, data)

            statuses.append(
                GuardClientStatus(
                    client=client,
                    scope=scope,
                    target_path=target_path,
                    exists=True,
                    installed=installed,
                    events=events,
                )
            )
        except (GuardInstallError, GuardTomlError, OSError, ValueError) as exc:
            statuses.append(
                GuardClientStatus(
                    client=client,
                    scope=scope,
                    target_path=target_path,
                    exists=target_path.exists() or target_path.is_symlink(),
                    installed=False,
                    error=redact_text(str(exc)),
                )
            )

    return statuses
