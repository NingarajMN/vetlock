from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
import sys
from collections.abc import Callable
from pathlib import Path

from vetlock.redaction import enforce_owner_only_permissions, redact_text

__all__ = [
    "MAX_PATH_COMPONENT_BYTES",
    "WINDOWS_EXTENDED_PATH_LIMIT",
    "WINDOWS_EXTENDED_PATH_THRESHOLD",
    "atomic_write_bytes",
    "atomic_write_text",
    "os_exists",
    "os_is_symlink",
    "os_lstat",
    "os_makedirs",
    "os_open_read",
    "os_read_bytes",
    "os_replace",
    "os_scandir_names",
    "os_stat",
    "os_unlink",
    "to_os_path",
]

WINDOWS_EXTENDED_PATH_THRESHOLD: int = 200
WINDOWS_EXTENDED_PATH_LIMIT: int = 32_700
MAX_PATH_COMPONENT_BYTES: int = 255
_UTF8_BOM_BYTES: bytes = b"\xef\xbb\xbf"
_TEMP_ALLOC_ATTEMPTS: int = 32


def _validate_path_limits(path: Path) -> None:
    """Reject NUL bytes and individual path components exceeding filesystem limits."""
    raw = os.fspath(path)
    if "\x00" in raw:
        raise OSError(
            errno.EINVAL,
            f"Path contains disallowed NUL byte: {redact_text(raw)}",
        )

    anchor = path.anchor
    for part in path.parts:
        if not part or part == anchor:
            continue
        encoded_len = len(os.fsencode(part))
        if encoded_len > MAX_PATH_COMPONENT_BYTES:
            raise OSError(
                errno.ENAMETOOLONG,
                (
                    f"Path component exceeds {MAX_PATH_COMPONENT_BYTES}-byte filesystem limit "
                    f"({encoded_len} bytes): {redact_text(str(path))}"
                ),
            )

    if os.name == "nt":
        abs_path = os.path.abspath(raw)
        if len(abs_path) > WINDOWS_EXTENDED_PATH_LIMIT:
            raise OSError(
                errno.ENAMETOOLONG,
                (
                    f"Windows path exceeds maximum extended-length limit "
                    f"({len(abs_path)} > {WINDOWS_EXTENDED_PATH_LIMIT} chars): "
                    f"{redact_text(str(path))}"
                ),
            )


def to_os_path(path: Path | str, *, force_extended: bool = False) -> str:
    """Return an OS-ready path string, applying Windows ``\\\\?\\`` prefix when needed.

    Uses ``os.path.abspath`` (which normalizes separators and ``.``/``..`` without
    following symlinks) so symlink detection via ``lstat`` and ``O_NOFOLLOW`` stays intact.
    """
    raw = os.fspath(path)
    if os.name != "nt":
        return raw
    if raw.startswith(("\\\\?\\", "\\\\.\\")):
        return raw

    abs_path = os.path.abspath(raw)
    if abs_path.startswith(("\\\\?\\", "\\\\.\\")):
        return abs_path
    if not force_extended and len(abs_path) < WINDOWS_EXTENDED_PATH_THRESHOLD:
        return raw

    if abs_path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_path[2:]
    return "\\\\?\\" + abs_path


def _translate_path_os_error(exc: OSError, path: Path, operation: str) -> OSError:
    """Return a redacted, actionable OSError when filesystem path limits are hit."""
    winerror: int | None = getattr(exc, "winerror", None)
    if exc.errno == errno.ENAMETOOLONG or winerror == 206:
        return OSError(
            errno.ENAMETOOLONG,
            (
                f"Failed to {operation} path (filesystem path or filename length limit exceeded, "
                f"path_len={len(os.fspath(path))}): {redact_text(str(path))}"
            ),
        )
    if winerror == 123:
        return OSError(
            errno.EINVAL,
            (
                f"Failed to {operation} path (invalid path syntax or unsupported characters on "
                f"Windows): {redact_text(str(path))}"
            ),
        )
    return exc


def os_lstat(path: Path) -> os.stat_result:
    """Run ``lstat`` with transparent Windows long-path fallback."""
    try:
        return path.lstat()
    except OSError:
        if os.name == "nt":
            ext = to_os_path(path)
            if ext != os.fspath(path):
                return os.lstat(ext)
        raise


def os_stat(path: Path) -> os.stat_result:
    """Run ``stat`` with transparent Windows long-path fallback."""
    try:
        return path.stat()
    except OSError:
        if os.name == "nt":
            ext = to_os_path(path)
            if ext != os.fspath(path):
                return os.stat(ext)
        raise


def os_exists(path: Path) -> bool:
    """Return True if ``path`` exists, supporting long paths on Windows."""
    try:
        os_stat(path)
        return True
    except OSError:
        return False


def os_is_symlink(path: Path) -> bool:
    """Return True if ``path`` is a symbolic link, supporting long paths on Windows."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    try:
        return stat.S_ISLNK(os_lstat(path).st_mode)
    except OSError:
        return False


def os_makedirs(path: Path) -> None:
    """Create ``path`` and any missing parents, supporting Windows long paths."""
    _validate_path_limits(path)
    try:
        os.makedirs(to_os_path(path), exist_ok=True)
    except OSError as exc:
        translated = _translate_path_os_error(exc, path, "create directory for")
        if translated is not exc:
            raise translated from exc
        raise


def os_replace(src: Path, dst: Path) -> None:
    """Atomically replace ``dst`` with ``src``, supporting Windows long paths."""
    _validate_path_limits(dst)
    try:
        os.replace(to_os_path(src), to_os_path(dst))
    except OSError as exc:
        translated = _translate_path_os_error(exc, dst, "replace")
        if translated is not exc:
            raise translated from exc
        raise


def os_unlink(path: Path, *, missing_ok: bool = True) -> None:
    """Unlink ``path`` with Windows long-path support."""
    try:
        os.unlink(to_os_path(path))
    except FileNotFoundError:
        if not missing_ok:
            raise


def os_scandir_names(path: Path) -> list[str]:
    """Return filenames inside ``path`` with Windows long-path support."""
    with os.scandir(to_os_path(path)) as entries:
        return [entry.name for entry in entries]


def os_open_read(path: Path) -> int:
    """Open ``path`` read-only with ``O_NOFOLLOW`` (or symlink guard on Windows)."""
    if not hasattr(os, "O_NOFOLLOW") and os_is_symlink(path):
        raise OSError(
            errno.ELOOP,
            f"Refusing to follow symlink: {redact_text(str(path))}",
        )
    flags = (
        os.O_RDONLY
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_BINARY", 0))
    )
    return os.open(to_os_path(path), flags)


def os_read_bytes(
    path: Path,
    *,
    max_bytes: int | None = None,
    check_regular: bool = True,
) -> bytes:
    """Read bytes from ``path`` via ``O_NOFOLLOW``, optional regular-file & size checks."""
    fd = os_open_read(path)
    try:
        st = os.fstat(fd)
        if check_regular and not stat.S_ISREG(st.st_mode):
            raise OSError(
                errno.EINVAL,
                f"Refusing to read non-regular file: {redact_text(str(path))}",
            )
        if max_bytes is not None and st.st_size > max_bytes:
            raise OSError(
                errno.EFBIG,
                f"File exceeds {max_bytes}-byte limit: {redact_text(str(path))}",
            )
        chunks: list[bytes] = []
        total = 0
        limit = (max_bytes + 1) if max_bytes is not None else None
        while True:
            read_size = 65_536 if limit is None else min(65_536, limit - total)
            if read_size <= 0:
                break
            chunk = os.read(fd, read_size)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise OSError(
                errno.EFBIG,
                f"File exceeds {max_bytes}-byte limit: {redact_text(str(path))}",
            )
        return b"".join(chunks)
    finally:
        os.close(fd)


def atomic_write_bytes(
    path: Path,
    payload: bytes,
    *,
    mode: int | None = None,
    owner_only: bool = False,
    check_symlink: bool = False,
    create_parent_owner_only: bool = False,
    pre_replace_check: Callable[[Path], None] | None = None,
) -> Path:
    """Atomically write ``payload`` to ``path`` using a compact sibling temp file.

    Preserves:
    - Windows long paths (>= 247..300+ chars) without modifying OS settings via
      compact temporary filenames (``.vl_<12hex>.tmp``) and ``\\\\?\\`` extended paths.
    - Atomic replacement via ``fsync`` + ``os.replace``.
    - Optional symlink refusal, POSIX permission handling, and guaranteed temp cleanup.
    """
    _validate_path_limits(path)
    if check_symlink and os_is_symlink(path):
        raise OSError(
            errno.ELOOP,
            f"Refusing to overwrite symlink target: {redact_text(str(path))}",
        )

    parent = path.parent
    parent_existed = os_exists(parent)
    os_makedirs(parent)
    if create_parent_owner_only and not parent_existed:
        enforce_owner_only_permissions(parent, is_dir=True)

    effective_mode: int | None = 0o600 if owner_only else mode
    open_mode = effective_mode if effective_mode is not None else 0o666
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
        for _ in range(_TEMP_ALLOC_ATTEMPTS):
            candidate = parent / f".vl_{secrets.token_hex(6)}.tmp"
            try:
                fd = os.open(to_os_path(candidate), flags, open_mode)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
            except OSError as exc:
                translated = _translate_path_os_error(exc, candidate, "create temporary file for")
                if translated is not exc:
                    raise translated from exc
                raise

        if fd is None or tmp_path is None:
            raise OSError(
                errno.EEXIST,
                f"Unable to allocate unique temporary file in {redact_text(str(parent))}",
            )

        if sys.platform != "win32" and effective_mode is not None:
            os.fchmod(fd, effective_mode)

        view = memoryview(payload)
        written = 0
        while written < len(view):
            chunk_written = os.write(fd, view[written:])
            if chunk_written <= 0:
                raise OSError(
                    errno.EIO,
                    f"Short write while saving file {redact_text(str(path))}",
                )
            written += chunk_written

        os.fsync(fd)
        fd_to_close = fd
        fd = None
        os.close(fd_to_close)

        if check_symlink and os_is_symlink(path):
            raise OSError(
                errno.ELOOP,
                f"Refusing to overwrite symlink target: {redact_text(str(path))}",
            )
        if pre_replace_check is not None:
            pre_replace_check(path)

        os_replace(tmp_path, path)
        tmp_path = None
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os_unlink(tmp_path, missing_ok=True)

    if owner_only:
        enforce_owner_only_permissions(path)
    return path


def atomic_write_text(
    path: Path,
    text: str,
    *,
    has_bom: bool = False,
    mode: int | None = None,
    owner_only: bool = False,
    check_symlink: bool = False,
    create_parent_owner_only: bool = False,
    pre_replace_check: Callable[[Path], None] | None = None,
) -> Path:
    """Atomically write UTF-8 text (optionally with UTF-8 BOM) to ``path``."""
    encoded = text.encode("utf-8")
    if has_bom:
        encoded = _UTF8_BOM_BYTES + encoded
    return atomic_write_bytes(
        path,
        encoded,
        mode=mode,
        owner_only=owner_only,
        check_symlink=check_symlink,
        create_parent_owner_only=create_parent_owner_only,
        pre_replace_check=pre_replace_check,
    )
