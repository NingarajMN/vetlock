from __future__ import annotations

import stat
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Literal

from vetlock.models import SkillArtifact, TargetError
from vetlock.redaction import redact_text

__all__ = [
    "IGNORED_DIRS",
    "MAX_SKILL_FILE_BYTES",
    "discover_skills",
    "load_skill_file",
]

IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".worktrees"}
)

MAX_SKILL_FILE_BYTES = 10 * 1024 * 1024

_MAX_DISCOVERY_DEPTH = 4
_MAX_SCRIPTS_DEPTH = 3
_SKILL_FILENAME = "SKILL.md"
_CLAUDE_RULE_FILENAME = "CLAUDE.md"
_COMPANION_SCRIPT_DIRS: tuple[str, ...] = ("scripts", "bin", "hooks", "lib", "tools")
_RULE_SUFFIXES: frozenset[str] = frozenset({".md", ".mdc"})

_KindMatcher = Callable[[Path], Literal["skill", "rule"] | None]


def _match_skill_file(path: Path) -> Literal["skill", "rule"] | None:
    return "skill" if path.name == _SKILL_FILENAME else None


def _always_skill(_path: Path) -> Literal["skill", "rule"]:
    return "skill"


def _match_rule_file(path: Path) -> Literal["skill", "rule"] | None:
    return "rule" if path.suffix.lower() in _RULE_SUFFIXES else None


def _match_extra_file(path: Path) -> Literal["skill", "rule"] | None:
    if path.name == _SKILL_FILENAME:
        return "skill"
    if path.name == _CLAUDE_RULE_FILENAME or path.suffix.lower() in _RULE_SUFFIXES:
        return "rule"
    return None


def _read_utf8_text(path: Path) -> str:
    """Read a text file as strict UTF-8 without stripping BOM and reject NUL or oversized files."""
    size: int | None = None
    try:
        size = path.lstat().st_size
    except OSError:
        size = None
    if size is not None and size > MAX_SKILL_FILE_BYTES:
        raise ValueError(
            f"Skill file {path.name} exceeds {MAX_SKILL_FILE_BYTES} byte limit ({size} bytes)"
        )
    raw = path.read_bytes()
    if len(raw) > MAX_SKILL_FILE_BYTES:
        raise ValueError(
            f"Skill file {path.name} exceeds {MAX_SKILL_FILE_BYTES} byte limit ({len(raw)} bytes)"
        )
    if b"\x00" in raw:
        raise ValueError(f"Binary file contains NUL bytes: {path.name}")
    return raw.decode("utf-8")


def _is_real_dir(path: Path) -> bool:
    """Return True if path is a directory and not a symlink (Python 3.12-compatible)."""
    st_mode = path.lstat().st_mode
    return not stat.S_ISLNK(st_mode) and stat.S_ISDIR(st_mode)


def _is_real_file(path: Path) -> bool:
    """Return True if path is a regular file and not a symlink (Python 3.12-compatible)."""
    st_mode = path.lstat().st_mode
    return not stat.S_ISLNK(st_mode) and stat.S_ISREG(st_mode)


def _walk_directory(
    root: Path,
    *,
    max_depth: int,
    match_fn: _KindMatcher,
    errors: list[TargetError] | None,
) -> list[tuple[Path, Literal["skill", "rule"]]]:
    """Walk root up to max_depth skipping IGNORED_DIRS and symlinks."""
    results: list[tuple[Path, Literal["skill", "rule"]]] = []
    stack: list[tuple[Path, int]] = [(root, 0)]

    while stack:
        current, depth = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except (OSError, ValueError) as exc:
            if errors is not None:
                errors.append(
                    TargetError(
                        target_kind="skill",
                        path=current,
                        message=redact_text(str(exc)),
                    )
                )
            continue

        subdirs: list[Path] = []
        for entry in entries:
            try:
                st_mode = entry.lstat().st_mode
                if stat.S_ISDIR(st_mode):
                    if entry.name not in IGNORED_DIRS and depth < max_depth:
                        subdirs.append(entry)
                    continue
                if stat.S_ISREG(st_mode):
                    kind = match_fn(entry)
                    if kind is not None:
                        results.append((entry, kind))
            except (OSError, ValueError) as exc:
                if errors is not None:
                    errors.append(
                        TargetError(
                            target_kind="skill",
                            path=entry,
                            message=redact_text(str(exc)),
                        )
                    )

        # Push in reverse sorted order so LIFO traversal preserves alphabetical order.
        for subdir in reversed(subdirs):
            stack.append((subdir, depth + 1))

    return results


def _collect_companion_scripts(
    skill_dir: Path,
    errors: list[TargetError] | None = None,
) -> tuple[Path, ...]:
    """Collect regular files under sibling companion script directories up to depth 3."""
    seen: dict[Path, Path] = {}
    for dirname in _COMPANION_SCRIPT_DIRS:
        candidate_dir = skill_dir / dirname
        try:
            st = candidate_dir.lstat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError) as exc:
            if errors is not None:
                errors.append(
                    TargetError(
                        target_kind="skill",
                        path=candidate_dir,
                        message=redact_text(str(exc)),
                    )
                )
            continue

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue

        matches = _walk_directory(
            candidate_dir,
            max_depth=_MAX_SCRIPTS_DEPTH,
            match_fn=_always_skill,
            errors=errors,
        )
        for script_path, _ in matches:
            try:
                seen.setdefault(script_path.resolve(), script_path)
            except (OSError, ValueError) as exc:
                if errors is not None:
                    errors.append(
                        TargetError(
                            target_kind="skill",
                            path=script_path,
                            message=redact_text(str(exc)),
                        )
                    )
    return tuple(seen.values())


def _artifact_name(path: Path, kind: Literal["skill", "rule"]) -> str:
    if kind == "skill" and path.name == _SKILL_FILENAME:
        return path.parent.name or path.stem
    if kind == "skill":
        return path.stem
    return path.name


def _load_skill_with_errors(
    path: Path,
    kind: Literal["skill", "rule"],
    errors: list[TargetError] | None,
) -> SkillArtifact:
    content = _read_utf8_text(path)
    companion_scripts = (
        _collect_companion_scripts(path.parent, errors=errors)
        if path.name == _SKILL_FILENAME
        else ()
    )
    return SkillArtifact(
        kind=kind,
        name=_artifact_name(path, kind),
        path=path,
        content=content,
        companion_scripts=companion_scripts,
    )


def load_skill_file(path: Path, kind: Literal["skill", "rule"]) -> SkillArtifact:
    """Load a skill or instruction/rule file and collect sibling companion scripts for SKILL.md."""
    return _load_skill_with_errors(path, kind, errors=None)


def _record_candidate(
    path: Path,
    kind: Literal["skill", "rule"],
    candidates: dict[Path, tuple[Path, Literal["skill", "rule"]]],
    errors: list[TargetError],
) -> None:
    try:
        resolved = path.resolve()
        candidates.setdefault(resolved, (path, kind))
    except (OSError, ValueError) as exc:
        errors.append(
            TargetError(
                target_kind="skill",
                path=path,
                message=redact_text(str(exc)),
            )
        )


def _scan_optional_dir(
    directory: Path,
    match_fn: _KindMatcher,
    candidates: dict[Path, tuple[Path, Literal["skill", "rule"]]],
    errors: list[TargetError],
) -> None:
    try:
        st = directory.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return
    except (OSError, ValueError) as exc:
        errors.append(
            TargetError(
                target_kind="skill",
                path=directory,
                message=redact_text(str(exc)),
            )
        )
        return

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return

    for file_path, kind in _walk_directory(
        directory,
        max_depth=_MAX_DISCOVERY_DEPTH,
        match_fn=match_fn,
        errors=errors,
    ):
        _record_candidate(file_path, kind, candidates, errors)


def discover_skills(
    home: Path,
    cwd: Path,
    extra_dirs: Sequence[Path] = (),
) -> tuple[list[SkillArtifact], list[TargetError]]:
    """Discover project, user, and extra-dir skills and rule files without executing scripts."""
    candidates: dict[Path, tuple[Path, Literal["skill", "rule"]]] = {}
    missing_seen: set[Path] = set()
    errors: list[TargetError] = []

    explicit_files: tuple[tuple[Path, Literal["skill", "rule"]], ...] = (
        (cwd / "CLAUDE.md", "rule"),
        (cwd / "AGENTS.md", "rule"),
        (cwd / "GEMINI.md", "rule"),
        (cwd / ".cursorrules", "rule"),
        (cwd / ".github" / "copilot-instructions.md", "rule"),
    )
    for file_path, kind in explicit_files:
        try:
            if _is_real_file(file_path):
                _record_candidate(file_path, kind, candidates, errors)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="skill",
                    path=file_path,
                    message=redact_text(str(exc)),
                )
            )

    optional_dirs: tuple[tuple[Path, _KindMatcher], ...] = (
        (cwd / ".cursor" / "rules", _match_rule_file),
        (cwd / ".claude" / "skills", _match_skill_file),
        (cwd / ".agents" / "skills", _match_skill_file),
        (cwd / "skills", _match_skill_file),
        (home / ".claude" / "skills", _match_skill_file),
        (home / ".gemini" / "antigravity" / "skills", _match_skill_file),
    )
    for directory, match_fn in optional_dirs:
        _scan_optional_dir(directory, match_fn, candidates, errors)

    for extra_dir in extra_dirs:
        try:
            st = extra_dir.lstat()
        except (FileNotFoundError, NotADirectoryError):
            try:
                resolved = extra_dir.resolve()
            except (OSError, ValueError):
                resolved = extra_dir
            if resolved not in missing_seen:
                missing_seen.add(resolved)
                errors.append(
                    TargetError(
                        target_kind="skill",
                        path=extra_dir,
                        message=redact_text(f"Skill directory does not exist: {extra_dir}"),
                    )
                )
            continue
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="skill",
                    path=extra_dir,
                    message=redact_text(str(exc)),
                )
            )
            continue

        if stat.S_ISLNK(st.st_mode):
            errors.append(
                TargetError(
                    target_kind="skill",
                    path=extra_dir,
                    message=redact_text(
                        f"Refusing to follow symlinked skill directory: {extra_dir}"
                    ),
                    failure_code="VL_E002",
                )
            )
            continue

        if not stat.S_ISDIR(st.st_mode):
            errors.append(
                TargetError(
                    target_kind="skill",
                    path=extra_dir,
                    message=redact_text(f"Skill path is not a directory: {extra_dir}"),
                    failure_code="VL_E002",
                )
            )
            continue

        for file_path, kind in _walk_directory(
            extra_dir,
            max_depth=_MAX_DISCOVERY_DEPTH,
            match_fn=_match_extra_file,
            errors=errors,
        ):
            _record_candidate(file_path, kind, candidates, errors)

    artifacts: list[SkillArtifact] = []
    for file_path, kind in candidates.values():
        try:
            artifacts.append(_load_skill_with_errors(file_path, kind, errors=errors))
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="skill",
                    path=file_path,
                    message=redact_text(str(exc)),
                    failure_code="VL_E002",
                )
            )

    return artifacts, errors
