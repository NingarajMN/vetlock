from __future__ import annotations

import os
import plistlib
import stat
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from vetlock.redaction import redact_text

__all__ = [
    "MdmPermFinding",
    "MdmPermFindingCode",
    "render_intune_oma_uri",
    "render_macos_mobileconfig",
    "render_windows_gpo_reg",
    "verify_mdm_permissions",
]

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
