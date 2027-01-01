from __future__ import annotations

import hashlib
import hmac
import json
import stat
from pathlib import Path
from typing import Any

from vetlock import __version__
from vetlock.atomic_io import atomic_write_bytes, os_is_symlink, os_lstat
from vetlock.inventory.collector import FleetInventoryReport
from vetlock.redaction import redact_json_value

__all__ = [
    "INVENTORY_SCHEMA_URL",
    "INVENTORY_SCHEMA_VERSION",
    "build_inventory_bundle",
    "sign_inventory_bundle",
    "verify_inventory_bundle",
    "write_inventory_bundle",
]

INVENTORY_SCHEMA_VERSION: int = 1
INVENTORY_SCHEMA_URL: str = "https://vetlock.dev/schemas/inventory-v1.json"


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize payload to deterministic sorted-keys UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_inventory_bundle(
    bundle: dict[str, Any],
    hmac_key: bytes,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Return a copy of bundle signed with HMAC-SHA256 over canonical JSON without signature."""
    if not isinstance(hmac_key, bytes) or not hmac_key:
        raise ValueError("hmac_key must be a non-empty bytes value")

    unsigned = {k: v for k, v in bundle.items() if k != "signature"}
    digest = hmac.new(hmac_key, _canonical_json_bytes(unsigned), hashlib.sha256).hexdigest()

    signed = dict(unsigned)
    signed["signature"] = {
        "algorithm": "hmac-sha256",
        "key_id": key_id,
        "digest": digest,
    }
    return signed


def verify_inventory_bundle(bundle: dict[str, Any], hmac_key: bytes) -> bool:
    """Verify a signed inventory bundle using constant-time HMAC-SHA256 comparison."""
    if not isinstance(hmac_key, bytes) or not hmac_key:
        return False

    sig = bundle.get("signature")
    if not isinstance(sig, dict):
        return False
    if sig.get("algorithm") != "hmac-sha256":
        return False
    actual_digest = sig.get("digest")
    if not isinstance(actual_digest, str) or not actual_digest:
        return False

    unsigned = {k: v for k, v in bundle.items() if k != "signature"}
    try:
        expected_digest = hmac.new(
            hmac_key,
            _canonical_json_bytes(unsigned),
            hashlib.sha256,
        ).hexdigest()
    except (TypeError, ValueError):
        return False

    return hmac.compare_digest(expected_digest, actual_digest)


def build_inventory_bundle(
    report: FleetInventoryReport,
    *,
    hmac_key: bytes | None = None,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Build a $schema-versioned, redacted, optionally HMAC-signed inventory bundle."""
    total_servers = sum(len(user.servers) for user in report.users)
    total_skills = sum(len(user.skills) for user in report.users)
    total_errors = len(report.errors) + sum(len(user.errors) for user in report.users)

    raw_bundle: dict[str, Any] = {
        "$schema": INVENTORY_SCHEMA_URL,
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "vetlock_version": __version__,
        "generated_at": report.generated_at,
        "hostname": report.hostname,
        "platform": report.platform,
        "all_users": report.all_users,
        "verify_signatures": report.verify_signatures,
        "summary": {
            "users": len(report.users),
            "servers": total_servers,
            "skills": total_skills,
            "errors": total_errors,
        },
        "users": [user.to_dict() for user in report.users],
        "errors": list(report.errors),
    }

    redacted: dict[str, Any] = redact_json_value(raw_bundle)
    if hmac_key is not None:
        return sign_inventory_bundle(redacted, hmac_key, key_id=key_id)
    return redacted


def _assert_safe_output_path(out_path: Path) -> None:
    """Refuse symlink target paths, symlink parent dirs, and non-regular existing files."""
    parent = out_path.parent
    if os_is_symlink(parent):
        raise ValueError(f"Refusing to write inventory bundle inside symlink directory: {parent}")
    try:
        parent_st = os_lstat(parent)
    except FileNotFoundError:
        parent_st = None
    if parent_st is not None:
        if stat.S_ISLNK(parent_st.st_mode):
            raise ValueError(
                f"Refusing to write inventory bundle inside symlink directory: {parent}"
            )
        if not stat.S_ISDIR(parent_st.st_mode):
            raise ValueError(f"Output parent path is not a directory: {parent}")

    if os_is_symlink(out_path):
        raise ValueError(f"Refusing to write inventory bundle to symlink target: {out_path}")
    try:
        st = os_lstat(out_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing to write inventory bundle to symlink target: {out_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing to write inventory bundle to non-regular file: {out_path}")


def write_inventory_bundle(bundle: dict[str, Any], out_path: Path) -> Path:
    """Atomically write an inventory bundle with 0o600 permissions, refusing symlinks."""
    _assert_safe_output_path(out_path)
    serialized = (
        json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    return atomic_write_bytes(
        out_path,
        serialized,
        owner_only=True,
        pre_replace_check=_assert_safe_output_path,
    )
