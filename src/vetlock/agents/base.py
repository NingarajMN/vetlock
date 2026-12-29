from __future__ import annotations

import os
import stat
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, ClassVar

from vetlock.models import ServerConfig, TargetError
from vetlock.redaction import redact_text

__all__ = [
    "MAX_CONFIG_FILE_BYTES",
    "MAX_PLUGIN_WALK_DEPTH",
    "AgentDiscoverer",
    "DiscoveryResult",
    "escapes_root",
    "is_own_home",
    "is_safe_dir",
    "is_safe_regular_file",
    "iter_ancestor_dirs",
]

MAX_CONFIG_FILE_BYTES: int = 20 * 1024 * 1024
MAX_PLUGIN_WALK_DEPTH: int = 10


def is_own_home(home: Path) -> bool:
    """Return True if home resolves to the current user's home directory, failing closed."""
    try:
        resolved = home.resolve()
    except (OSError, RuntimeError):
        return False

    try:
        if resolved == Path.home().resolve():
            return True
    except (OSError, RuntimeError):
        pass

    if sys.platform != "win32":
        try:
            import pwd

            getuid = getattr(os, "getuid", None)
            if getuid is not None:
                pw_dir = pwd.getpwuid(getuid()).pw_dir
                if pw_dir and resolved == Path(pw_dir).resolve():
                    return True
        except (ImportError, KeyError, OSError, RuntimeError):
            return False

    return False


def is_safe_regular_file(path: Path, *, max_bytes: int = MAX_CONFIG_FILE_BYTES) -> bool:
    """Return True iff path is a non-symlink regular file within max_bytes."""
    if max_bytes < 0:
        return False
    try:
        st = path.lstat()
    except OSError:
        return False
    mode = st.st_mode
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        return False
    return st.st_size <= max_bytes


def is_safe_dir(path: Path) -> bool:
    """Return True iff path is a non-symlink directory."""
    try:
        st = path.lstat()
    except OSError:
        return False
    mode = st.st_mode
    return not stat.S_ISLNK(mode) and stat.S_ISDIR(mode)


def escapes_root(rel_path: str) -> bool:
    """Return True if rel_path is absolute, drive-qualified, or traverses above root."""
    if "\x00" in rel_path:
        return True
    if not rel_path:
        return False
    for pure_cls in (PurePosixPath, PureWindowsPath):
        pure = pure_cls(rel_path)
        if pure.is_absolute() or pure.root or pure.drive or ".." in pure.parts:
            return True
    return False


def iter_ancestor_dirs(start: Path) -> tuple[Path, ...]:
    """Return start followed by its ancestor directories, deduplicated in order."""
    result: list[Path] = []
    seen: set[Path] = set()
    for candidate in (start, *start.parents):
        if candidate not in seen:
            seen.add(candidate)
            result.append(candidate)
    return tuple(result)


@dataclass(frozen=True)
class DiscoveryResult:
    """Aggregated discovery output produced by an AgentDiscoverer."""

    client: str
    configs: tuple[ServerConfig, ...] = ()
    skill_dirs: tuple[Path, ...] = ()
    errors: tuple[TargetError, ...] = ()


class AgentDiscoverer(ABC):
    """Abstract base class for pluggable AI client configuration and skill discoverers."""

    name: ClassVar[str]

    def __init_subclass__(cls, *, abstract: bool = False, **kwargs: Any) -> None:
        super().__init_subclass__()
        _ = kwargs
        if abstract:
            return
        cls_name = getattr(cls, "name", None)
        if not isinstance(cls_name, str) or not cls_name.strip():
            raise TypeError(
                f"{cls.__name__} must define a non-empty class attribute 'name'"
            )

    def __init__(self, *, home: Path | None = None, cwd: Path | None = None) -> None:
        self.home: Path = home if home is not None else Path.home()
        self.cwd: Path = cwd if cwd is not None else Path.cwd()

    @abstractmethod
    def discover_configs(self) -> tuple[list[ServerConfig], list[TargetError]]:
        """Discover MCP server configurations and config errors for this client."""

    def discover_skill_dirs(self) -> list[Path]:
        """Discover skill directories associated with this client."""
        return []

    def discover(self) -> DiscoveryResult:
        """Run config and skill discovery with independent failure isolation."""
        configs: list[ServerConfig] = []
        skill_dirs: list[Path] = []
        errors: list[TargetError] = []

        try:
            cfg_list, cfg_errors = self.discover_configs()
            configs.extend(cfg_list)
            errors.extend(cfg_errors)
        except Exception as exc:
            errors.append(
                TargetError(
                    target_kind="config",
                    path=self.cwd,
                    message=redact_text(f"{self.name} config discovery failed: {exc}"),
                )
            )

        try:
            skill_dirs.extend(self.discover_skill_dirs())
        except Exception as exc:
            errors.append(
                TargetError(
                    target_kind="skill",
                    path=self.cwd,
                    message=redact_text(f"{self.name} skill discovery failed: {exc}"),
                )
            )

        return DiscoveryResult(
            client=self.name,
            configs=tuple(configs),
            skill_dirs=tuple(skill_dirs),
            errors=tuple(errors),
        )
