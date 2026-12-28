from __future__ import annotations

import json
import re
import stat
from pathlib import Path
from typing import Any

from vetlock.agents.base import MAX_CONFIG_FILE_BYTES, is_safe_dir, is_safe_regular_file
from vetlock.models import ServerConfig

__all__ = [
    "MAX_CALL_SCAN_CHARS",
    "MAX_DEFINITIONS_PER_FILE",
    "MAX_JS_FILES_PER_EXTENSION",
    "MAX_JS_FILE_BYTES",
    "MAX_JS_WALK_DEPTH",
    "extract_extension_mcp_servers",
]

MAX_JS_FILE_BYTES: int = 16 * 1024 * 1024
MAX_JS_FILES_PER_EXTENSION: int = 2000
MAX_JS_WALK_DEPTH: int = 12
MAX_CALL_SCAN_CHARS: int = 16 * 1024
MAX_DEFINITIONS_PER_FILE: int = 256

_JS_SUFFIXES: frozenset[str] = frozenset({".js", ".cjs", ".mjs"})
_WHITESPACE: frozenset[str] = frozenset((" ", "\t", "\r", "\n"))
_QUOTE_CHARS: frozenset[str] = frozenset(('"', "'", "`"))
_IGNORED_EXT_DIRS: frozenset[str] = frozenset({".git"})

_CTOR_RE: re.Pattern[str] = re.compile(
    r"\b(McpStdioServerDefinition|McpHttpServerDefinition)\s*(?:\)\s*)?\("
)
_URI_PARSE_RE: re.Pattern[str] = re.compile(
    r"^(?:[A-Za-z_$][\w$]*\.)*Uri\.parse\s*\(([\s\S]*)\)$"
)
_IDENT_RE: re.Pattern[str] = re.compile(r"^[A-Za-z_$][\w$]*$")

_SIMPLE_ESCAPES: dict[str, str] = {
    "\\": "\\",
    "'": "'",
    '"': '"',
    "`": "`",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\x00",
}


def _skip_ws_and_comments(text: str, pos: int, limit: int) -> int:
    """Advance pos past whitespace and JS line/block comments up to limit."""
    while pos < limit:
        ch = text[pos]
        if ch in _WHITESPACE:
            pos += 1
        elif ch == "/" and pos + 1 < limit and text[pos + 1] == "/":
            pos += 2
            while pos < limit and text[pos] != "\n":
                pos += 1
        elif ch == "/" and pos + 1 < limit and text[pos + 1] == "*":
            pos += 2
            closed = False
            while pos + 1 < limit:
                if text[pos] == "*" and text[pos + 1] == "/":
                    pos += 2
                    closed = True
                    break
                pos += 1
            if not closed:
                return limit
        else:
            break
    return pos


def _strip_comments_and_ws(expr: str) -> str:
    """Trim leading and trailing whitespace and JS comments from an expression snippet."""
    length = len(expr)
    start = _skip_ws_and_comments(expr, 0, length)
    trimmed = expr[start:].rstrip()
    # Strip trailing block comments if any remain.
    while trimmed.endswith("*/"):
        idx = trimmed.rfind("/*")
        if idx < 0:
            break
        trimmed = trimmed[:idx].rstrip()
    return trimmed


def _extract_call_args_span(
    text: str,
    start: int,
    *,
    max_chars: int = MAX_CALL_SCAN_CHARS,
) -> tuple[list[str], int, int] | None:
    """Extract top-level call argument slices bounded strictly by max_chars.

    Returns ``(args, end_index, chars_scanned)`` or ``None`` if non-literal,
    malformed, or exceeding ``max_chars``.
    """
    limit = min(len(text), start + max_chars)
    i = _skip_ws_and_comments(text, start, limit)
    if i >= limit or text[i] not in _QUOTE_CHARS:
        return None

    paren_depth = 1
    bracket_depth = 0
    brace_depth = 0
    in_quote: str | None = None
    arg_start = i
    args: list[str] = []

    while i < limit:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and i + 1 < limit and text[i + 1] == "/":
            i += 2
            while i < limit and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < limit and text[i + 1] == "*":
            i += 2
            while i + 1 < limit and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i = min(limit, i + 2)
            continue

        if ch in _QUOTE_CHARS:
            in_quote = ch
            i += 1
            continue

        if ch == "(":
            paren_depth += 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                return None
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                return None
        elif ch == ")":
            paren_depth -= 1
            if paren_depth == 0:
                if bracket_depth != 0 or brace_depth != 0:
                    return None
                tail = text[arg_start:i].strip()
                if tail:
                    args.append(tail)
                return args, i + 1, (i + 1) - start
        elif ch == "," and paren_depth == 1 and bracket_depth == 0 and brace_depth == 0:
            arg = text[arg_start:i].strip()
            if not arg:
                return None
            args.append(arg)
            arg_start = i + 1

        i += 1

    return None


def _decode_js_escape(body: str, idx: int) -> tuple[str, int] | None:
    """Decode one escape sequence starting after '\\' at idx."""
    if idx >= len(body):
        return None
    esc = body[idx]
    if esc in _SIMPLE_ESCAPES:
        return _SIMPLE_ESCAPES[esc], idx + 1
    if esc == "\n":
        return "", idx + 1
    if esc == "\r":
        next_idx = idx + 2 if idx + 1 < len(body) and body[idx + 1] == "\n" else idx + 1
        return "", next_idx
    if esc == "x" and idx + 3 <= len(body):
        hex_part = body[idx + 1 : idx + 3]
        try:
            return chr(int(hex_part, 16)), idx + 3
        except ValueError:
            return None
    if esc == "u":
        if idx + 1 < len(body) and body[idx + 1] == "{":
            close = body.find("}", idx + 2)
            if close == -1:
                return None
            try:
                code = int(body[idx + 2 : close], 16)
                if 0 <= code <= 0x10FFFF:
                    return chr(code), close + 1
            except ValueError:
                return None
            return None
        if idx + 5 <= len(body):
            try:
                return chr(int(body[idx + 1 : idx + 5], 16)), idx + 5
            except ValueError:
                return None
        return None
    return esc, idx + 1


def _parse_js_string_literal(expr: str) -> str | None:
    """Parse a static single-quoted, double-quoted, or uninterpolated backtick string literal."""
    cleaned = _strip_comments_and_ws(expr)
    if len(cleaned) < 2 or cleaned[0] not in _QUOTE_CHARS or cleaned[-1] != cleaned[0]:
        return None
    quote = cleaned[0]
    body = cleaned[1:-1]
    out: list[str] = []
    i = 0
    length = len(body)

    while i < length:
        ch = body[i]
        if ch == "\\":
            decoded = _decode_js_escape(body, i + 1)
            if decoded is None:
                return None
            char, i = decoded
            out.append(char)
            continue
        if ch == quote:
            # Unescaped quote inside body means concatenation or multiple tokens, not one literal.
            return None
        if quote == "`" and ch == "$" and i + 1 < length and body[i + 1] == "{":
            return None
        out.append(ch)
        i += 1

    return "".join(out)


def _split_top_level(expr: str, *, delimiter: str = ",") -> list[str] | None:
    """Split a bracketed or braced JS literal body on top-level delimiter outside strings."""
    parts: list[str] = []
    in_quote: str | None = None
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    start = 0
    i = 0
    length = len(expr)

    while i < length:
        ch = expr[i]
        if in_quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and i + 1 < length and expr[i + 1] == "/":
            i += 2
            while i < length and expr[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < length and expr[i + 1] == "*":
            i += 2
            while i + 1 < length and not (expr[i] == "*" and expr[i + 1] == "/"):
                i += 1
            i = min(length, i + 2)
            continue

        if ch in _QUOTE_CHARS:
            in_quote = ch
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                return None
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                return None
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                return None
        elif (
            ch == delimiter
            and paren_depth == 0
            and bracket_depth == 0
            and brace_depth == 0
        ):
            parts.append(expr[start:i])
            start = i + 1
        i += 1

    if in_quote is not None or paren_depth != 0 or bracket_depth != 0 or brace_depth != 0:
        return None
    parts.append(expr[start:])
    return parts


def _parse_uri_literal(expr: str) -> str | None:
    """Extract a static URL string from a string literal or Uri.parse(<literal>)."""
    direct = _parse_js_string_literal(expr)
    if direct is not None:
        return direct
    cleaned = _strip_comments_and_ws(expr)
    match = _URI_PARSE_RE.match(cleaned)
    if match is None:
        return None
    inner = match.group(1).strip()
    if inner.endswith(","):
        inner = inner[:-1].strip()
    return _parse_js_string_literal(inner)


def _parse_js_string_array(expr: str) -> tuple[str, ...] | None:
    """Extract static string elements from a JS array literal."""
    cleaned = _strip_comments_and_ws(expr)
    if cleaned in ("undefined", "null", "void 0"):
        return ()
    if len(cleaned) < 2 or not cleaned.startswith("[") or not cleaned.endswith("]"):
        return ()
    body = cleaned[1:-1]
    parts = _split_top_level(body)
    if parts is None:
        return ()
    out: list[str] = []
    for part in parts:
        item = _strip_comments_and_ws(part)
        if not item:
            continue
        parsed = _parse_js_string_literal(item)
        if parsed is not None:
            out.append(parsed)
    return tuple(out)


def _find_top_level_colon(entry: str) -> int:
    """Return index of first top-level ':' outside quotes, or -1."""
    in_quote: str | None = None
    i = 0
    length = len(entry)
    while i < length:
        ch = entry[i]
        if in_quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in _QUOTE_CHARS:
            in_quote = ch
        elif ch == ":":
            return i
        i += 1
    return -1


def _parse_js_string_map(expr: str) -> dict[str, str]:
    """Extract static string key/value pairs from a JS object literal."""
    cleaned = _strip_comments_and_ws(expr)
    if cleaned in ("undefined", "null", "void 0"):
        return {}
    if len(cleaned) < 2 or not cleaned.startswith("{") or not cleaned.endswith("}"):
        return {}
    parts = _split_top_level(cleaned[1:-1])
    if parts is None:
        return {}
    result: dict[str, str] = {}
    for part in parts:
        item = _strip_comments_and_ws(part)
        if not item:
            continue
        colon_idx = _find_top_level_colon(item)
        if colon_idx <= 0:
            continue
        raw_key = _strip_comments_and_ws(item[:colon_idx])
        raw_val = _strip_comments_and_ws(item[colon_idx + 1 :])
        key = _parse_js_string_literal(raw_key)
        if key is None and _IDENT_RE.match(raw_key):
            key = raw_key
        val = _parse_js_string_literal(raw_val)
        if key is not None and val is not None:
            result[key] = val
    return result


def _scan_js_text(
    text: str,
    *,
    source: Path,
    client: str,
) -> list[ServerConfig]:
    """Extract static McpStdioServerDefinition and McpHttpServerDefinition calls from JS text."""
    configs: list[ServerConfig] = []
    pos = 0
    length = len(text)
    scan_budget = max(length * 2, MAX_CALL_SCAN_CHARS * 4)

    while pos < length and len(configs) < MAX_DEFINITIONS_PER_FILE and scan_budget > 0:
        match = _CTOR_RE.search(text, pos)
        if match is None:
            break

        ctor_kind = match.group(1)
        span = _extract_call_args_span(text, match.end(), max_chars=MAX_CALL_SCAN_CHARS)
        if span is None:
            # Consume bounded budget when a call looked quoted but failed to close cleanly.
            next_non_ws = _skip_ws_and_comments(
                text, match.end(), min(length, match.end() + MAX_CALL_SCAN_CHARS)
            )
            if next_non_ws < length and text[next_non_ws] in _QUOTE_CHARS:
                scan_budget -= MAX_CALL_SCAN_CHARS
            pos = match.end()
            continue

        raw_args, end_idx, chars_scanned = span
        scan_budget -= chars_scanned
        pos = end_idx

        if len(raw_args) < 2:
            continue

        label = _parse_js_string_literal(raw_args[0])
        if not label:
            continue

        if ctor_kind == "McpStdioServerDefinition":
            command = _parse_js_string_literal(raw_args[1])
            if not command:
                continue
            cmd_args = _parse_js_string_array(raw_args[2]) if len(raw_args) >= 3 else ()
            env = _parse_js_string_map(raw_args[3]) if len(raw_args) >= 4 else {}
            configs.append(
                ServerConfig(
                    client=client,
                    name=label,
                    source=source,
                    command=command,
                    args=cmd_args or (),
                    env=env,
                )
            )
        else:
            url = _parse_uri_literal(raw_args[1])
            if not url:
                continue
            headers = _parse_js_string_map(raw_args[2]) if len(raw_args) >= 3 else {}
            configs.append(
                ServerConfig(
                    client=client,
                    name=label,
                    source=source,
                    url=url,
                    headers=headers,
                )
            )

    return configs


def _has_mcp_provider_contribution(extension_dir: Path) -> bool:
    """Return True iff extension_dir/package.json declares mcpServerDefinitionProviders."""
    pkg_path = extension_dir / "package.json"
    if not is_safe_regular_file(pkg_path, max_bytes=MAX_CONFIG_FILE_BYTES):
        return False
    try:
        raw = pkg_path.read_text(encoding="utf-8-sig")
        data: Any = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    contributes = data.get("contributes")
    if not isinstance(contributes, dict):
        return False
    providers = contributes.get("mcpServerDefinitionProviders")
    return bool(providers)


def extract_extension_mcp_servers(
    extension_dir: Path,
    *,
    client: str = "vscode",
) -> list[ServerConfig]:
    """Statically extract MCP server definitions from an extension directory without execution."""
    if not is_safe_dir(extension_dir):
        return []
    if not _has_mcp_provider_contribution(extension_dir):
        return []

    configs: list[ServerConfig] = []
    files_scanned = 0
    stack: list[tuple[Path, int]] = [(extension_dir, 0)]

    while stack and files_scanned < MAX_JS_FILES_PER_EXTENSION:
        current_dir, depth = stack.pop()
        try:
            entries = sorted(
                current_dir.iterdir(),
                key=lambda p: (p.name == "node_modules", p.name),
            )
        except OSError:
            continue

        subdirs: list[Path] = []
        for entry in entries:
            try:
                st = entry.lstat()
            except OSError:
                continue

            mode = st.st_mode
            if stat.S_ISLNK(mode):
                continue

            if stat.S_ISDIR(mode):
                if entry.name not in _IGNORED_EXT_DIRS and depth < MAX_JS_WALK_DEPTH:
                    subdirs.append(entry)
                continue

            if not stat.S_ISREG(mode) or entry.suffix.lower() not in _JS_SUFFIXES:
                continue

            if files_scanned >= MAX_JS_FILES_PER_EXTENSION:
                break
            files_scanned += 1

            if st.st_size > MAX_JS_FILE_BYTES:
                continue

            try:
                raw = entry.read_bytes()
            except OSError:
                continue

            if b"ServerDefinition" not in raw:
                continue

            text = raw.decode("utf-8", errors="replace")
            configs.extend(_scan_js_text(text, source=entry, client=client))

        for subdir in reversed(subdirs):
            stack.append((subdir, depth + 1))

    return configs
