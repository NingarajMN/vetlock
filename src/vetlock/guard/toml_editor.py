from __future__ import annotations

import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

__all__ = [
    "TOML_BEGIN_MARKER",
    "TOML_END_MARKER",
    "VETLOCK_MANAGED_TAG",
    "GuardTomlError",
    "TomlEditResult",
    "TomlHookEntry",
    "inspect_codex_requirements_toml",
    "remove_codex_requirements_toml",
    "upsert_codex_requirements_toml",
    "validate_toml",
]

TOML_BEGIN_MARKER: str = "# vetlock-guard:begin"
TOML_END_MARKER: str = "# vetlock-guard:end"
VETLOCK_MANAGED_TAG: str = "vetlock-guard"
_UTF8_BOM: str = "\ufeff"


class GuardTomlError(ValueError):
    """Raised when a Codex requirements.toml document cannot be safely parsed or edited."""


@dataclass(frozen=True)
class TomlHookEntry:
    """A single VetLock-managed hook entry to render into Codex requirements.toml."""

    event: str
    command: str
    matcher: str = "*"


@dataclass(frozen=True)
class TomlEditResult:
    """Result of editing a Codex requirements.toml document in memory."""

    content: str
    changed: bool
    has_vetlock_hooks: bool
    is_empty: bool


def _strip_bom(content: str) -> tuple[str, bool]:
    if content.startswith(_UTF8_BOM):
        return content[1:], True
    return content, False


def _detect_newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _escape_toml_basic_string(value: str) -> str:
    """Encode a Python str as a TOML basic string literal."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\u{code:04X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _validate_event_name(event: str) -> None:
    if not event or not all(ch.isalnum() or ch in ("_", "-") for ch in event):
        raise GuardTomlError(f"Invalid TOML hook event name: {event!r}")


def validate_toml(content: str) -> dict[str, Any]:
    """Parse and validate TOML text via stdlib tomllib, raising GuardTomlError on failure."""
    body, _ = _strip_bom(content)
    try:
        parsed = tomllib.loads(body)
    except tomllib.TOMLDecodeError as exc:
        raise GuardTomlError(f"Malformed TOML document: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GuardTomlError("TOML document root must be a table")
    return parsed


def _is_vetlock_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    if entry.get("managed_by") == VETLOCK_MANAGED_TAG:
        return True
    command = entry.get("command")
    return isinstance(command, str) and "vetlock guard eval" in command


def _validate_hooks_layout(parsed: dict[str, Any], target_events: Sequence[str]) -> None:
    """Verify the existing TOML structure is compatible with [[hooks.<event>]] array-of-tables."""
    hooks = parsed.get("hooks")
    if hooks is None:
        return
    if not isinstance(hooks, dict):
        raise GuardTomlError("Unsupported requirements.toml layout: 'hooks' must be a table")
    for event in target_events:
        if event not in hooks:
            continue
        event_val = hooks[event]
        if not isinstance(event_val, list):
            raise GuardTomlError(
                f"Unsupported requirements.toml layout: 'hooks.{event}' must be an array of tables"
            )
        for item in event_val:
            if not isinstance(item, dict):
                raise GuardTomlError(
                    f"Unsupported requirements.toml layout: 'hooks.{event}' contains non-table item"
                )


def _find_marker_span(lines: list[str]) -> tuple[int, int] | None:
    """Locate the (start_idx, end_idx) inclusive line indices of the VetLock managed block."""
    begin_indices: list[int] = []
    end_indices: list[int] = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped == TOML_BEGIN_MARKER:
            begin_indices.append(idx)
        elif stripped == TOML_END_MARKER:
            end_indices.append(idx)

    if not begin_indices and not end_indices:
        return None
    if len(begin_indices) != 1 or len(end_indices) != 1 or begin_indices[0] >= end_indices[0]:
        raise GuardTomlError(
            "Unsupported requirements.toml layout: mismatched or duplicate VetLock markers"
        )
    return begin_indices[0], end_indices[0]


def _render_managed_block(entries: Sequence[TomlHookEntry], newline: str) -> list[str]:
    """Render the VetLock managed block as lines (each terminated with newline)."""
    block: list[str] = [f"{TOML_BEGIN_MARKER}{newline}"]
    for idx, entry in enumerate(entries):
        _validate_event_name(entry.event)
        if idx > 0:
            block.append(newline)
        block.append(f"[[hooks.{entry.event}]]{newline}")
        block.append(f"matcher = {_escape_toml_basic_string(entry.matcher)}{newline}")
        block.append(f"command = {_escape_toml_basic_string(entry.command)}{newline}")
        block.append(f"managed_by = {_escape_toml_basic_string(VETLOCK_MANAGED_TAG)}{newline}")
    block.append(f"{TOML_END_MARKER}{newline}")
    return block


def _remove_unmarked_vetlock_sections(lines: list[str]) -> list[str]:
    """Remove any unmarked [[hooks.<event>]] array-of-tables blocks owned by VetLock."""
    if not lines:
        return lines

    # Partition lines into header-delimited sections (index 0 may be pre-header lines).
    sections: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        stripped = line.strip()
        is_header = stripped.startswith("[") and not stripped.startswith("#")
        if is_header and current:
            sections.append(current)
            current = [line]
        else:
            current.append(line)
    if current:
        sections.append(current)

    kept: list[str] = []
    for sec in sections:
        first_stripped = sec[0].strip()
        if first_stripped.startswith("[[hooks.") and first_stripped.endswith("]]"):
            sec_text = "".join(sec)
            try:
                sec_parsed = tomllib.loads(sec_text)
            except tomllib.TOMLDecodeError:
                kept.extend(sec)
                continue
            hooks_table = sec_parsed.get("hooks")
            if isinstance(hooks_table, dict) and len(hooks_table) == 1:
                only_val = next(iter(hooks_table.values()))
                if isinstance(only_val, list) and len(only_val) == 1 and _is_vetlock_entry(
                    only_val[0]
                ):
                    continue
        kept.extend(sec)

    return kept


def inspect_codex_requirements_toml(content: str) -> tuple[bool, tuple[str, ...]]:
    """Inspect requirements.toml and return (has_vetlock_hooks, sorted_event_names)."""
    parsed = validate_toml(content)
    hooks = parsed.get("hooks")
    if not isinstance(hooks, dict):
        return False, ()

    events: list[str] = []
    for event_name, items in hooks.items():
        if isinstance(items, list) and any(_is_vetlock_entry(item) for item in items):
            events.append(str(event_name))

    return bool(events), tuple(sorted(events))


def upsert_codex_requirements_toml(
    content: str,
    entries: Sequence[TomlHookEntry],
) -> TomlEditResult:
    """Insert or update VetLock-managed hook entries while preserving all unrelated bytes."""
    if not entries:
        raise GuardTomlError("At least one TomlHookEntry is required for upsert")

    for entry in entries:
        _validate_event_name(entry.event)

    body, has_bom = _strip_bom(content)
    parsed = validate_toml(body)
    target_events = tuple(entry.event for entry in entries)
    _validate_hooks_layout(parsed, target_events)

    newline = _detect_newline(body)
    lines = body.splitlines(keepends=True)
    marker_span = _find_marker_span(lines)
    rendered_block = _render_managed_block(entries, newline)

    if marker_span is not None:
        start_idx, end_idx = marker_span
        new_lines = lines[:start_idx] + rendered_block + lines[end_idx + 1 :]
    else:
        # Remove any legacy unmarked VetLock sections before appending the canonical marked block.
        cleaned_lines = _remove_unmarked_vetlock_sections(lines)
        new_lines = list(cleaned_lines)
        if new_lines:
            if not new_lines[-1].endswith(("\n", "\r")):
                new_lines[-1] = f"{new_lines[-1]}{newline}"
            if new_lines[-1].strip() != "":
                new_lines.append(newline)
        new_lines.extend(rendered_block)

    new_body = "".join(new_lines)
    # Validate the resulting TOML document before returning; catches any inline-table /
    # inline-array / multi-line string / table-redefinition conflicts automatically.
    validate_toml(new_body)

    final_content = f"{_UTF8_BOM}{new_body}" if has_bom else new_body
    installed, _ = inspect_codex_requirements_toml(final_content)
    return TomlEditResult(
        content=final_content,
        changed=final_content != content,
        has_vetlock_hooks=installed,
        is_empty=new_body.strip() == "",
    )


def remove_codex_requirements_toml(content: str) -> TomlEditResult:
    """Remove only VetLock-managed hook entries, preserving all unrelated admin TOML verbatim."""
    body, has_bom = _strip_bom(content)
    validate_toml(body)

    lines = body.splitlines(keepends=True)
    marker_span = _find_marker_span(lines)

    if marker_span is not None:
        start_idx, end_idx = marker_span
        prefix = lines[:start_idx]
        suffix = lines[end_idx + 1 :]
        # Trim the single blank separator line inserted directly before the managed block
        # when nothing follows or when removing the block leaves trailing whitespace.
        if prefix and prefix[-1].strip() == "" and not suffix:
            prefix = prefix[:-1]
        new_lines = prefix + suffix
    else:
        new_lines = _remove_unmarked_vetlock_sections(lines)

    new_body = "".join(new_lines)
    if new_body.strip() == "":
        new_body = ""
    else:
        validate_toml(new_body)

    final_content = f"{_UTF8_BOM}{new_body}" if (has_bom and new_body) else new_body
    installed, _ = inspect_codex_requirements_toml(final_content) if new_body else (False, ())
    return TomlEditResult(
        content=final_content,
        changed=final_content != content,
        has_vetlock_hooks=installed,
        is_empty=new_body.strip() == "",
    )
