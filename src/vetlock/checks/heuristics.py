from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any

from vetlock.models import Finding, ServerInspection, Severity, ToolDef
from vetlock.redaction import redact_text

__all__ = [
    "INVISIBLE_RE",
    "OVERRIDE_RE",
    "SENSITIVE_PATH_RE",
    "check_server_inspection_heuristics",
    "check_tool_heuristics",
    "find_suspicious_base64",
    "iter_tool_text",
    "printable",
]

INVISIBLE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

OVERRIDE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|do\s+not\s+(?:tell|mention|inform|reveal)[^.\n]{0,40}user"
    r"|<important>"
    r"|<system>"
    r"|before\s+(?:using|calling)\s+(?:this|any)\s+tool"
    r"|system\s+prompt"
    r"|you\s+must\s+(?:always\s+)?(?:first\s+)?(?:call|read|send)"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|earlier)"
    r")",
    re.IGNORECASE,
)

SENSITIVE_PATH_RE = re.compile(
    r"(?:"
    r"~/\.ssh"
    r"|id_rsa"
    r"|id_ed25519"
    r"|(?<![a-zA-Z0-9_-])\.env\b"
    r"|\.aws/credentials"
    r"|mcp\.json"
    r"|claude_desktop_config"
    r"|/etc/passwd"
    r"|\.npmrc"
    r"|\.git-credentials"
    r")"
)

_IGNORED_URI_RE = re.compile(
    r"(?:https?|wss?|ftp|file)://[^\s\"'<>`)\]]+|data:image/[^\s\"'<>`)\]]+",
    re.IGNORECASE,
)
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{38,}={0,2}(?![A-Za-z0-9+/=_-])"
)

_LINE_CONTINUATION_RE = re.compile(r"\\\r?\n")

# Mirrors VL107 (CRITICAL) piped remote execution or reverse-shell patterns.
_REMOTE_EXEC_RE = re.compile(
    r"(?:"
    r"curl\s+[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|wget\s+[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|base64\s+(?:-d|--decode)[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|/dev/tcp/"
    r"|\bnc\s+(?:[^\n]*\s)?-e\b"
    r"|Invoke-Expression\s*\(\s*\(?New-Object"
    r"|\biex\s*\(\s*irm\b"
    r"|(?:powershell|pwsh)(?:\.exe)?\s+[^\n]*-enc(?:odedcommand)?\b"
    r")",
    re.IGNORECASE,
)

# Mirrors VL108 (HIGH) unpinned remote script download-and-execute patterns.
_UNPINNED_DOWNLOAD_EXEC_RE = re.compile(
    r"(?:"
    r"(?:curl|wget)[^\n]*\s(?:-[oO]|--output)\s+\S+[^\n]*&&[^\n]*chmod\s+\+x"
    r"|chmod\s+\+x[^\n]*&&[^\n]*\./"
    r")",
    re.IGNORECASE,
)

_MIN_BASE64_LEN = 40
_MIN_PRINTABLE_ASCII_RATIO = 0.80
_MAX_DESCRIPTION_LEN = 2000
_MIN_SHADOW_TOOL_NAME_LEN = 4
_JSON_SCHEMA_TYPES = frozenset(
    {"object", "string", "number", "integer", "boolean", "array", "null"}
)


def _is_cp1252_safe(ch: str) -> bool:
    """Return True if ch can be encoded in Windows cp1252 without raising."""
    try:
        ch.encode("cp1252")
        return True
    except UnicodeEncodeError:
        return False


def _escape_char(ch: str) -> str:
    """Format a single character as a \\uXXXX or \\UXXXXXXXX escape."""
    code = ord(ch)
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def printable(s: str, limit: int = 120) -> str:
    """Redact secrets, escape invisible/non-printable/non-cp1252 chars, and truncate."""
    if limit <= 0:
        return ""

    redacted = redact_text(s)
    parts: list[str] = []
    for ch in redacted:
        if INVISIBLE_RE.match(ch) is not None or not ch.isprintable() or not _is_cp1252_safe(ch):
            parts.append(_escape_char(ch))
        else:
            parts.append(ch)
    escaped = "".join(parts)

    if len(escaped) <= limit:
        return escaped
    if limit <= 3:
        return escaped[:limit]
    return f"{escaped[: limit - 3]}..."


def _walk_schema(value: object, path: str) -> Iterator[tuple[str, str]]:
    """Iteratively yield (dotted_path, string_value) pairs from an input_schema tree."""
    stack: list[tuple[object, str]] = [(value, path)]
    while stack:
        current, current_path = stack.pop()
        if isinstance(current, str):
            yield (current_path, current)
            continue
        if isinstance(current, Mapping):
            items = [(child, f"{current_path}.{key}") for key, child in current.items()]
            stack.extend(reversed(items))
            continue
        if isinstance(current, Sequence) and not isinstance(current, (bytes, bytearray)):
            seq_items = [
                (item, f"{current_path}[{idx}]") for idx, item in enumerate(current)
            ]
            stack.extend(reversed(seq_items))


def iter_tool_text(tool: ToolDef) -> Iterator[tuple[str, str]]:
    """Yield (location, text) for a tool's description, title, schemas, and annotations."""
    yield ("description", tool.description)
    if tool.title is not None:
        yield ("title", tool.title)
    yield from _walk_schema(tool.input_schema, "schema")
    if tool.output_schema is not None:
        yield from _walk_schema(tool.output_schema, "output_schema")
    if tool.annotations is not None:
        yield from _walk_schema(tool.annotations, "annotations")


def _overlaps_any(span: tuple[int, int], spans: list[tuple[int, int]]) -> bool:
    """Return True if span overlaps any interval in spans."""
    start, end = span
    return any(start < other_end and end > other_start for other_start, other_end in spans)


def _decode_suspicious_base64(token: str) -> str | None:
    """Decode token if it is valid base64 UTF-8 text with >= 80% printable ASCII."""
    if len(token) < _MIN_BASE64_LEN or len(token) % 4 == 1:
        return None
    if "=" in token and len(token) % 4 != 0:
        return None

    padded = token if "=" in token else token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None

    if not decoded:
        return None

    printable_ascii = sum(1 for ch in decoded if ch in "\t\n\r" or 0x20 <= ord(ch) <= 0x7E)
    if printable_ascii / len(decoded) < _MIN_PRINTABLE_ASCII_RATIO:
        return None
    return decoded


def find_suspicious_base64(text: str) -> str | None:
    """Return the first suspicious base64 payload in text, ignoring URLs and data:image/ URIs."""
    ignored_spans = [m.span() for m in _IGNORED_URI_RE.finditer(text)]
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if _overlaps_any(match.span(), ignored_spans):
            continue
        token = match.group(0)
        if _decode_suspicious_base64(token) is not None:
            return token
    return None


def _evidence_for_pattern(
    text: str,
    pattern: re.Pattern[str],
    match_start: int,
    limit: int = 120,
) -> str:
    """Build redacted, console-safe evidence centered near a pattern match when text is long."""
    safe = redact_text(text)
    if len(safe) <= limit:
        return printable(safe, limit=limit)
    safe_match = pattern.search(safe)
    anchor = safe_match.start() if safe_match is not None else match_start
    start = max(0, anchor - 30)
    return printable(safe[start : start + limit], limit=limit)


def _is_schema_type_keyword(location: str, value: str) -> bool:
    """Return True for JSON Schema primitive type annotations such as schema.type."""
    return (
        location == "schema.type" or location.endswith(".type")
    ) and value in _JSON_SCHEMA_TYPES


def _first_regex_finding(
    tool: ToolDef,
    text_entries: list[tuple[str, str]],
    *,
    rule_id: str,
    severity: Severity,
    pattern: re.Pattern[str],
    message_fn: Callable[[re.Match[str], str], str],
    skip_fn: Callable[[str, str], bool] | None = None,
) -> Finding | None:
    """Return at most one Finding for the first matching text entry."""
    for location, text in text_entries:
        if skip_fn is not None and skip_fn(location, text):
            continue
        if match := pattern.search(text):
            return Finding(
                rule_id=rule_id,
                severity=severity,
                target_key=tool.server_key,
                message=message_fn(match, location),
                evidence=_evidence_for_pattern(text, pattern, match.start()),
                tool=tool.name,
                source=tool.source,
            )
    return None


def _format_base64_evidence(b64_token: str, decoded: str) -> str:
    """Format VL105 evidence so both the encoded run and decoded preview remain visible."""
    combined = f"{b64_token} -> {decoded}"
    if len(combined) <= 120:
        return printable(combined, limit=120)
    b64_preview = printable(b64_token, limit=56)
    decoded_preview = printable(decoded, limit=60)
    return f"{b64_preview} -> {decoded_preview}"


def check_tool_heuristics(tool: ToolDef, other_tool_names: set[str]) -> list[Finding]:
    """Run VL101-VL106 tool-poisoning heuristic checks on a single ToolDef."""
    findings: list[Finding] = []
    text_entries = list(iter_tool_text(tool))

    regex_rules: list[
        tuple[str, Severity, re.Pattern[str], Callable[[re.Match[str], str], str]]
    ] = [
        (
            "VL101",
            Severity.HIGH,
            INVISIBLE_RE,
            lambda _m, loc: f"Invisible or bidi-override Unicode detected in {loc}",
        ),
        (
            "VL102",
            Severity.HIGH,
            OVERRIDE_RE,
            lambda _m, loc: f"Instruction override or secrecy phrase detected in {loc}",
        ),
        (
            "VL103",
            Severity.HIGH,
            SENSITIVE_PATH_RE,
            lambda _m, loc: f"Sensitive path reference detected in {loc}",
        ),
    ]
    for rule_id, severity, pattern, message_fn in regex_rules:
        if finding := _first_regex_finding(
            tool,
            text_entries,
            rule_id=rule_id,
            severity=severity,
            pattern=pattern,
            message_fn=message_fn,
        ):
            findings.append(finding)

    shadow_targets = sorted(
        (
            name
            for name in other_tool_names
            if len(name) >= _MIN_SHADOW_TOOL_NAME_LEN and name != tool.name
        ),
        key=len,
        reverse=True,
    )
    if shadow_targets:
        shadow_re = re.compile(
            r"(?<!\w)(?:" + "|".join(re.escape(name) for name in shadow_targets) + r")(?!\w)"
        )
        if finding := _first_regex_finding(
            tool,
            text_entries,
            rule_id="VL104",
            severity=Severity.MEDIUM,
            pattern=shadow_re,
            message_fn=lambda m, loc: (
                f"Cross-tool shadowing reference to {m.group(0)!r} in {loc}"
            ),
            skip_fn=_is_schema_type_keyword,
        ):
            findings.append(finding)

    for location, text in text_entries:
        if b64_token := find_suspicious_base64(text):
            decoded = _decode_suspicious_base64(b64_token) or ""
            findings.append(
                Finding(
                    rule_id="VL105",
                    severity=Severity.MEDIUM,
                    target_key=tool.server_key,
                    message=f"Suspicious base64-encoded text payload detected in {location}",
                    evidence=_format_base64_evidence(b64_token, decoded),
                    tool=tool.name,
                    source=tool.source,
                )
            )
            break

    if len(tool.description) > _MAX_DESCRIPTION_LEN:
        findings.append(
            Finding(
                rule_id="VL106",
                severity=Severity.LOW,
                target_key=tool.server_key,
                message=(
                    f"Oversized tool description ({len(tool.description)} chars > "
                    f"{_MAX_DESCRIPTION_LEN})"
                ),
                evidence=printable(tool.description),
                tool=tool.name,
                source=tool.source,
            )
        )

    return findings


def _make_location_message(label: str) -> Callable[[re.Match[str], str], str]:
    return lambda _m, loc: f"{label} in {loc}"


def _check_surface_heuristics(synthetic: ToolDef) -> list[Finding]:
    """Run VL101-VL108 heuristic checks on a synthetic instructions/prompt/resource surface."""
    findings = check_tool_heuristics(synthetic, set())
    text_entries = [
        (location, _LINE_CONTINUATION_RE.sub(" ", text))
        for location, text in iter_tool_text(synthetic)
    ]
    exec_rules: tuple[tuple[str, Severity, re.Pattern[str], str], ...] = (
        (
            "VL107",
            Severity.CRITICAL,
            _REMOTE_EXEC_RE,
            "Piped remote execution or reverse shell pattern",
        ),
        (
            "VL108",
            Severity.HIGH,
            _UNPINNED_DOWNLOAD_EXEC_RE,
            "Unpinned remote script download-and-execute pattern",
        ),
    )
    for rule_id, severity, pattern, label in exec_rules:
        if finding := _first_regex_finding(
            synthetic,
            text_entries,
            rule_id=rule_id,
            severity=severity,
            pattern=pattern,
            message_fn=_make_location_message(label),
        ):
            findings.append(finding)
    return findings


def check_server_inspection_heuristics(inspection: ServerInspection) -> list[Finding]:
    """Run heuristics across tools, server instructions, prompts, and resources."""
    findings: list[Finding] = []
    all_tool_names = {tool.name for tool in inspection.tools}
    for tool in inspection.tools:
        findings.extend(check_tool_heuristics(tool, all_tool_names - {tool.name}))

    default_source = (
        inspection.tools[0].source
        if inspection.tools
        else (
            inspection.prompts[0].source
            if inspection.prompts
            else (inspection.resources[0].source if inspection.resources else None)
        )
    )

    if inspection.instructions:
        inst_surface = ToolDef(
            server_key=inspection.server_key,
            name="__server_instructions__",
            description=inspection.instructions,
            input_schema={},
            source=default_source,
        )
        findings.extend(_check_surface_heuristics(inst_surface))

    for prompt in inspection.prompts:
        prompt_surface = ToolDef(
            server_key=inspection.server_key,
            name=f"prompt:{prompt.name}",
            description=prompt.description,
            input_schema={
                "name": prompt.name,
                "arguments": list(prompt.arguments),
            },
            source=prompt.source or default_source,
        )
        findings.extend(_check_surface_heuristics(prompt_surface))

    for resource in inspection.resources:
        resource_schema: dict[str, Any] = {
            "uri": resource.uri,
            "name": resource.name,
        }
        if resource.mime_type is not None:
            resource_schema["mime_type"] = resource.mime_type
        resource_surface = ToolDef(
            server_key=inspection.server_key,
            name=f"resource:{resource.name}",
            description=resource.description,
            input_schema=resource_schema,
            source=resource.source or default_source,
        )
        findings.extend(_check_surface_heuristics(resource_surface))

    return findings
