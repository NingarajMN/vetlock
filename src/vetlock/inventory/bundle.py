from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import stat
from pathlib import Path
from typing import Any

from vetlock import __version__
from vetlock.inventory.collector import FleetInventoryReport
from vetlock.redaction import enforce_owner_only_permissions, redact_json_value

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
    if parent.is_symlink():
        raise ValueError(f"Refusing to write inventory bundle inside symlink directory: {parent}")
    try:
        parent_st = parent.lstat()
    except FileNotFoundError:
        parent_st = None
    if parent_st is not None:
        if stat.S_ISLNK(parent_st.st_mode):
            raise ValueError(
                f"Refusing to write inventory bundle inside symlink directory: {parent}"
            )
        if not stat.S_ISDIR(parent_st.st_mode):
            raise ValueError(f"Output parent path is not a directory: {parent}")

    if out_path.is_symlink():
        raise ValueError(f"Refusing to write inventory bundle to symlink target: {out_path}")
    try:
        st = out_path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing to write inventory bundle to symlink target: {out_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing to write inventory bundle to non-regular file: {out_path}")


def write_inventory_bundle(bundle: dict[str, Any], out_path: Path) -> Path:
    """Atomically write an inventory bundle with 0o600 permissions, refusing symlinks."""
    _assert_safe_output_path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _assert_safe_output_path(out_path)

    serialized = (
        json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_BINARY", 0))
    )

    tmp_path: Path | None = None
    fd: int | None = None
    try:
        for _ in range(32):
            candidate = out_path.parent / f".{out_path.name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(os.fspath(candidate), flags, 0o600)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if fd is None or tmp_path is None:
            raise OSError(f"Unable to allocate unique temporary file in {out_path.parent}")

        fchmod = getattr(os, "fchmod", None)
        if os.name != "nt" and fchmod is not None:
            fchmod(fd, 0o600)

        view = memoryview(serialized)
        written = 0
        while written < len(view):
            chunk_written = os.write(fd, view[written:])
            if chunk_written <= 0:
                raise OSError(f"Short write while saving inventory bundle to {out_path}")
            written += chunk_written

        os.fsync(fd)
        os.close(fd)
        fd = None

        _assert_safe_output_path(out_path)
        os.replace(tmp_path, out_path)
        tmp_path = None
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)

    enforce_owner_only_permissions(out_path)
    return out_path
