from __future__ import annotations

import os
import plistlib
import stat
import sys
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from vetlock.atomic_io import os_is_symlink, os_read_bytes
from vetlock.redaction import redact_text

__all__ = [
    "DEFAULT_MDM_ORG_ID",
    "WINDOWS_MDM_REGISTRY_SUBKEY",
    "ManagedMdmSettings",
    "MdmPermFinding",
    "MdmPermFindingCode",
    "load_managed_mdm_settings",
    "render_intune_oma_uri",
    "render_macos_mobileconfig",
    "render_windows_gpo_reg",
    "verify_mdm_permissions",
]

DEFAULT_MDM_ORG_ID: str = "dev.vetlock.managed"
WINDOWS_MDM_REGISTRY_SUBKEY: str = r"SOFTWARE\Policies\VetLock"
_MAX_MDM_PLIST_BYTES: int = 1_048_576

MdmPermFindingCode = Literal[
    "symlink",
    "non_regular_file",
    "group_or_world_writable",
    "missing",
    "stat_error",
]

_CONTROL_CHARS: frozenset[str] = frozenset({"\x00", "\r", "\n"})
_VALID_FAIL_MODES: frozenset[str] = frozenset({"closed", "open"})
_MACOS_SYSTEM_SYMLINKS: dict[str, str] = {
    "/etc": "private/etc",
    "/var": "private/var",
    "/tmp": "private/tmp",
}


@dataclass(frozen=True)
class ManagedMdmSettings:
    """Managed VetLock settings ingested read-only from OS MDM configuration."""

    policy_path: Path | None = None
    fail_mode: Literal["closed", "open"] | None = None
    managed_by: str | None = None
    source: str | None = None
    warnings: tuple[str, ...] = ()

    @property
    def is_configured(self) -> bool:
        return self.policy_path is not None or self.fail_mode is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_path": (
                redact_text(str(self.policy_path)) if self.policy_path is not None else None
            ),
            "fail_mode": self.fail_mode,
            "managed_by": redact_text(self.managed_by) if self.managed_by is not None else None,
            "source": redact_text(self.source) if self.source is not None else None,
            "warnings": [redact_text(w) for w in self.warnings],
        }


def _extract_mdm_mapping(
    raw_mapping: Mapping[str, Any],
    *,
    source: str,
) -> ManagedMdmSettings:
    """Validate and extract PolicyPath / FailMode / ManagedBy from a raw MDM mapping."""
    warnings: list[str] = []
    policy_path: Path | None = None
    fail_mode: Literal["closed", "open"] | None = None
    managed_by: str | None = None

    raw_policy = raw_mapping.get("PolicyPath")
    if raw_policy is not None:
        if isinstance(raw_policy, str):
            try:
                policy_path = Path(_validate_policy_path(raw_policy))
            except ValueError as exc:
                warnings.append(f"Ignoring invalid MDM PolicyPath in {source}: {exc}")
        else:
            warnings.append(f"Ignoring non-string MDM PolicyPath in {source}")

    raw_mode = raw_mapping.get("FailMode")
    if raw_mode is not None:
        if isinstance(raw_mode, str):
            normalized = raw_mode.strip().lower()
            if normalized == "closed":
                fail_mode = "closed"
            elif normalized == "open":
                fail_mode = "open"
            else:
                warnings.append(
                    f"Ignoring unsupported MDM FailMode {raw_mode!r} in {source}; "
                    "expected 'closed' or 'open'"
                )
        else:
            warnings.append(f"Ignoring non-string MDM FailMode in {source}")

    raw_managed_by = raw_mapping.get("ManagedBy")
    if isinstance(raw_managed_by, str) and raw_managed_by.strip():
        managed_by = raw_managed_by.strip()

    return ManagedMdmSettings(
        policy_path=policy_path,
        fail_mode=fail_mode,
        managed_by=managed_by,
        source=source if (policy_path is not None or fail_mode is not None or warnings) else None,
        warnings=tuple(redact_text(w) for w in warnings),
    )


def _read_windows_mdm_registry() -> Mapping[str, Any] | None:
    """Read HKLM\\SOFTWARE\\Policies\\VetLock read-only on Windows (returns None if absent)."""
    if sys.platform != "win32":
        return None
    import winreg

    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            WINDOWS_MDM_REGISTRY_SUBKEY,
            0,
            winreg.KEY_READ,
        )
    except OSError:
        return None

    result: dict[str, Any] = {}
    try:
        for name in ("PolicyPath", "FailMode", "ManagedBy"):
            try:
                value, _reg_type = winreg.QueryValueEx(key, name)
                result[name] = value
            except FileNotFoundError:
                continue
    finally:
        winreg.CloseKey(key)
    return result or None


def _parse_mdm_plist_payload(parsed: object) -> dict[str, Any] | None:
    """Extract VetLock keys from either a macOS Managed Preferences plist or a .mobileconfig."""
    if not isinstance(parsed, Mapping):
        return None
    if any(k in parsed for k in ("PolicyPath", "FailMode", "ManagedBy")):
        return {k: v for k, v in parsed.items() if isinstance(k, str)}
    content = parsed.get("PayloadContent")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, Mapping) and any(
                k in item for k in ("PolicyPath", "FailMode", "ManagedBy")
            ):
                return {k: v for k, v in item.items() if isinstance(k, str)}
    return None


def load_managed_mdm_settings(
    *,
    org_identifier: str = DEFAULT_MDM_ORG_ID,
    plist_path: Path | None = None,
    registry_reader: Callable[[], Mapping[str, Any] | None] | None = None,
) -> ManagedMdmSettings:
    """Load read-only managed MDM settings (PolicyPath, FailMode) when present on the host.

    Checks:
    1. Explicit ``plist_path`` or macOS ``/Library/Managed Preferences/<org_identifier>.plist``
       (refusing symlinks via ``O_NOFOLLOW`` and enforcing a 1 MiB size cap).
    2. Explicit ``registry_reader`` or Windows ``HKLM\\SOFTWARE\\Policies\\VetLock``
       (read-only ``KEY_READ``).

    Returns an empty ``ManagedMdmSettings()`` when no managed configuration is present.
    Never modifies OS configuration or registry entries.
    """
    valid_org = _validate_org_identifier(org_identifier)
    if "/" in valid_org or "\\" in valid_org or ".." in valid_org:
        raise ValueError(f"org_identifier must not contain path traversal segments: {valid_org!r}")

    target_plist: Path | None = plist_path
    if target_plist is None and sys.platform == "darwin" and registry_reader is None:
        target_plist = Path("/Library/Managed Preferences") / f"{valid_org}.plist"

    if target_plist is not None:
        source_label = f"macos_plist:{target_plist}"
        if os_is_symlink(target_plist):
            return ManagedMdmSettings(
                source=source_label,
                warnings=(redact_text(f"Refusing symlinked MDM plist: {target_plist}"),),
            )
        try:
            raw_bytes = os_read_bytes(
                target_plist,
                max_bytes=_MAX_MDM_PLIST_BYTES,
                check_regular=True,
            )
        except FileNotFoundError:
            return ManagedMdmSettings()
        except OSError as exc:
            return ManagedMdmSettings(
                source=source_label,
                warnings=(redact_text(f"Unable to read MDM plist {target_plist}: {exc}"),),
            )

        try:
            parsed: object = plistlib.loads(raw_bytes)
        except Exception as exc:
            return ManagedMdmSettings(
                source=source_label,
                warnings=(redact_text(f"Malformed MDM plist {target_plist}: {exc}"),),
            )

        extracted = _parse_mdm_plist_payload(parsed)
        if extracted is None:
            return ManagedMdmSettings()
        return _extract_mdm_mapping(extracted, source=source_label)

    if registry_reader is not None or sys.platform == "win32":
        reader = registry_reader if registry_reader is not None else _read_windows_mdm_registry
        source_label = f"windows_registry:HKLM\\{WINDOWS_MDM_REGISTRY_SUBKEY}"
        try:
            reg_values = reader()
        except OSError as exc:
            return ManagedMdmSettings(
                source=source_label,
                warnings=(redact_text(f"Unable to read Windows MDM registry key: {exc}"),),
            )
        if not reg_values:
            return ManagedMdmSettings()
        return _extract_mdm_mapping(reg_values, source=source_label)

    return ManagedMdmSettings()


@dataclass(frozen=True)
class MdmPermFinding:
    """Permission or symlink integrity issue detected on a managed MDM file or directory."""

    path: str
    code: MdmPermFindingCode
    severity: Literal["high", "medium", "low"]
    message: str
    mode: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "mode": self.mode,
        }


def _validate_policy_path(policy_path: str) -> str:
    cleaned = policy_path.strip()
    if not cleaned:
        raise ValueError("policy_path must be a non-empty string")
    if any(ch in _CONTROL_CHARS for ch in cleaned):
        raise ValueError("policy_path must not contain control characters (NUL/CR/LF)")
    return cleaned


def _validate_fail_mode(fail_mode: str) -> str:
    if fail_mode not in _VALID_FAIL_MODES:
        raise ValueError(f"Unsupported fail_mode {fail_mode!r}; expected 'closed' or 'open'")
    return fail_mode


def _validate_org_identifier(org_identifier: str) -> str:
    cleaned = org_identifier.strip()
    if not cleaned:
        raise ValueError("org_identifier must be a non-empty string")
    if any(ch in _CONTROL_CHARS for ch in cleaned):
        raise ValueError("org_identifier must not contain control characters (NUL/CR/LF)")
    return cleaned


def render_macos_mobileconfig(
    *,
    policy_path: str,
    fail_mode: str = "closed",
    org_identifier: str = "dev.vetlock.managed",
) -> str:
    """Render a valid Apple MDM .mobileconfig XML plist for VetLock managed policy."""
    valid_path = _validate_policy_path(policy_path)
    valid_mode = _validate_fail_mode(fail_mode)
    valid_org = _validate_org_identifier(org_identifier)

    profile_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{valid_org}.profile")).upper()
    payload_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{valid_org}.policy")).upper()

    payload: dict[str, Any] = {
        "PayloadContent": [
            {
                "PayloadDescription": "Configures VetLock offline policy enforcement settings.",
                "PayloadDisplayName": "VetLock Policy Preferences",
                "PayloadIdentifier": f"{valid_org}.policy",
                "PayloadOrganization": "VetLock",
                "PayloadType": valid_org,
                "PayloadUUID": payload_uuid,
                "PayloadVersion": 1,
                "PolicyPath": valid_path,
                "FailMode": valid_mode,
                "ManagedBy": "vetlock",
            }
        ],
        "PayloadDescription": "Enterprise managed configuration for VetLock AI security guard.",
        "PayloadDisplayName": "VetLock Managed Policy",
        "PayloadIdentifier": valid_org,
        "PayloadOrganization": "VetLock",
        "PayloadRemovalDisallowed": True,
        "PayloadScope": "System",
        "PayloadType": "Configuration",
        "PayloadUUID": profile_uuid,
        "PayloadVersion": 1,
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")


def render_intune_oma_uri(
    *,
    policy_path: str,
    fail_mode: str = "closed",
) -> dict[str, Any]:
    """Render a Microsoft Intune custom OMA-URI configuration profile JSON payload."""
    valid_path = _validate_policy_path(policy_path)
    valid_mode = _validate_fail_mode(fail_mode)

    base_uri = "./Device/Vendor/MSFT/Registry/HKLM/SOFTWARE/Policies/VetLock"
    return {
        "schema_version": 1,
        "profile_name": "VetLock Managed Policy",
        "platform": "windows10AndLater",
        "oma_settings": [
            {
                "displayName": "VetLock Policy Path",
                "description": "Path to the managed VetLock policy file.",
                "omaUri": f"{base_uri}/PolicyPath",
                "dataType": "String",
                "value": valid_path,
            },
            {
                "displayName": "VetLock Fail Mode",
                "description": "Fail-closed or fail-open behavior for VetLock guard hooks.",
                "omaUri": f"{base_uri}/FailMode",
                "dataType": "String",
                "value": valid_mode,
            },
            {
                "displayName": "VetLock Managed Marker",
                "description": "Identifies configuration managed by VetLock MDM templates.",
                "omaUri": f"{base_uri}/ManagedBy",
                "dataType": "String",
                "value": "vetlock",
            },
        ],
    }


def _escape_reg_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def render_windows_gpo_reg(
    *,
    policy_path: str,
    fail_mode: str = "closed",
) -> str:
    """Render a Windows Registry (.reg) GPO template for VetLock managed policy."""
    valid_path = _validate_policy_path(policy_path)
    valid_mode = _validate_fail_mode(fail_mode)

    lines = [
        "Windows Registry Editor Version 5.00",
        "",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\VetLock]",
        f'"PolicyPath"="{_escape_reg_string(valid_path)}"',
        f'"FailMode"="{_escape_reg_string(valid_mode)}"',
        '"ManagedBy"="vetlock"',
        "",
    ]
    return "\n".join(lines)


def _is_macos_system_symlink(path: Path) -> bool:
    """Return True for standard macOS top-level system symlinks (/etc, /var, /tmp -> private/*)."""
    if sys.platform != "darwin":
        return False
    expected = _MACOS_SYSTEM_SYMLINKS.get(path.as_posix())
    if expected is None:
        return False
    try:
        target = os.readlink(path)
    except OSError:
        return False
    return target.lstrip("/") == expected


def _iter_ancestors_to_check(path: Path, trusted_root: Path | None) -> list[Path]:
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

    target_parent = (
        path.parent if (path.is_absolute() or path.root) else (Path.cwd() / path.parent)
    )
    chain: list[Path] = []
    current = target_parent
    while True:
        chain.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    chain.reverse()
    return chain


def verify_mdm_permissions(
    paths: Sequence[Path],
    *,
    trusted_root: Path | None = None,
) -> list[MdmPermFinding]:
    """Verify managed policy/hook files and ancestor directories for symlink and write-bit risks."""
    findings: list[MdmPermFinding] = []
    checked_ancestors: set[Path] = set()

    for target in paths:
        for ancestor in _iter_ancestors_to_check(target, trusted_root):
            if ancestor in checked_ancestors:
                continue
            checked_ancestors.add(ancestor)
            redacted_ancestor = redact_text(str(ancestor))
            try:
                ancestor_st = ancestor.lstat()
            except FileNotFoundError:
                findings.append(
                    MdmPermFinding(
                        path=redacted_ancestor,
                        code="missing",
                        severity="medium",
                        message="Managed ancestor directory does not exist",
                    )
                )
                continue
            except OSError as exc:
                findings.append(
                    MdmPermFinding(
                        path=redacted_ancestor,
                        code="stat_error",
                        severity="medium",
                        message=redact_text(f"Unable to inspect ancestor directory: {exc}"),
                    )
                )
                continue

            if stat.S_ISLNK(ancestor_st.st_mode):
                if _is_macos_system_symlink(ancestor):
                    continue
                findings.append(
                    MdmPermFinding(
                        path=redacted_ancestor,
                        code="symlink",
                        severity="high",
                        message="Managed ancestor directory must not be a symlink",
                    )
                )
            elif not stat.S_ISDIR(ancestor_st.st_mode):
                findings.append(
                    MdmPermFinding(
                        path=redacted_ancestor,
                        code="non_regular_file",
                        severity="high",
                        message="Managed ancestor path is not a directory",
                    )
                )
            elif os.name != "nt":
                mode_bits = stat.S_IMODE(ancestor_st.st_mode)
                if (mode_bits & 0o022) != 0:
                    findings.append(
                        MdmPermFinding(
                            path=redacted_ancestor,
                            code="group_or_world_writable",
                            severity="high",
                            message=(
                                "Managed ancestor directory is group- or world-writable "
                                f"(mode {oct(mode_bits)})"
                            ),
                            mode=oct(mode_bits),
                        )
                    )

        redacted_target = redact_text(str(target))
        try:
            st = target.lstat()
        except FileNotFoundError:
            findings.append(
                MdmPermFinding(
                    path=redacted_target,
                    code="missing",
                    severity="medium",
                    message="Managed file does not exist",
                )
            )
            continue
        except OSError as exc:
            findings.append(
                MdmPermFinding(
                    path=redacted_target,
                    code="stat_error",
                    severity="medium",
                    message=redact_text(f"Unable to inspect managed file: {exc}"),
                )
            )
            continue

        if stat.S_ISLNK(st.st_mode):
            findings.append(
                MdmPermFinding(
                    path=redacted_target,
                    code="symlink",
                    severity="high",
                    message="Managed file must not be a symlink",
                )
            )
        elif not stat.S_ISREG(st.st_mode):
            findings.append(
                MdmPermFinding(
                    path=redacted_target,
                    code="non_regular_file",
                    severity="high",
                    message="Managed path must be a regular file",
                )
            )
        elif os.name != "nt":
            mode_bits = stat.S_IMODE(st.st_mode)
            if (mode_bits & 0o022) != 0:
                findings.append(
                    MdmPermFinding(
                        path=redacted_target,
                        code="group_or_world_writable",
                        severity="high",
                        message=(
                            "Managed file is group- or world-writable "
                            f"(mode {oct(mode_bits)})"
                        ),
                        mode=oct(mode_bits),
                    )
                )

    return findings
