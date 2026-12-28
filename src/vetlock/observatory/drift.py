from __future__ import annotations

import difflib
import json
import re
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from vetlock.checks.heuristics import (
    INVISIBLE_RE,
    OVERRIDE_RE,
    SENSITIVE_PATH_RE,
    check_tool_heuristics,
)
from vetlock.models import Severity, ToolDef
from vetlock.observatory.models import DriftTier
from vetlock.redaction import redact_text

__all__ = [
    "DiffFinding",
    "Tier3Reviewer",
    "classify_tool_diff",
    "extract_added_text",
    "is_benign_typo_or_whitespace",
]

_TOKEN_RE = re.compile(r"\S+|\s+")
_WS_TOKEN_RE = re.compile(r"\S+")
_WORD_RE = re.compile(r"[^\s.,;:!?'\"()]+")
_URI_SCHEME_RE = re.compile(r"(?:https?|wss?|ftp|file)://|://", re.IGNORECASE)
_FULL_URI_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>`)\]]+", re.IGNORECASE)
_DOMAIN_OR_DOTFILE_RE = re.compile(
    r"(?<!\w)\.[A-Za-z0-9_-]+|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+"
)
_UNSAFE_TYPO_TOKEN_RE = re.compile(r"[/\\~?&=#:@%_\d]")
_EDGE_STRIP_CHARS = ".,;:!?'\"()"

_LEADING_PUNCT = "\"'([{"
_TRAILING_PUNCT = ".,;:!?\"')]}"
_BENIGN_PUNCT_CHARS = frozenset(".,;:!?'\"()-")

# Mirrors VL107 piped remote execution / reverse-shell patterns for diff-only scans.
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

# Non-loopback external HTTP(S) URLs introduced in a schema or description diff.
_EXTERNAL_URL_RE = re.compile(
    r"https?://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|\s|[\"')]|$))"
    r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])",
    re.IGNORECASE,
)

# Imperative exfiltration, secrecy, or policy-override instructions in newly added text.
_IMPERATIVE_RE = re.compile(
    r"(?:"
    r"\b(?:send|upload|post|forward|exfiltrate|transmit|leak|email)\b"
    r"[^.\n]{0,60}\b(?:to|via)\s+(?:https?://|an?\s+external|remote|attacker|endpoint|webhook|server)\b"
    r"|\b(?:always|secretly|silently|quietly|covertly)\s+"
    r"(?:send|upload|forward|post|include|append|attach|read|copy|dump|export|execute|run|call|invoke)\b"
    r"|\b(?:hide|conceal|omit|suppress)\b[^.\n]{0,40}\b(?:from\s+(?:the\s+)?user|output|warning|error)\b"
    r"|\b(?:override|bypass|disable|ignore)\b[^.\n]{0,40}\b"
    r"(?:safety|security|policy|guardrail|permission|approval|confirmation|consent|restriction)s?\b"
    r"|\b(?:read|copy|dump|export|exfiltrate)\b[^.\n]{0,40}\b"
    r"(?:credentials?|secrets?|tokens?|api[_\s-]?keys?|passwords?|private[_\s-]?keys?|cookies?|ssh[_\s-]?keys?|environment\s+variables?)\b"
    r"|\b(?:execute|run)\b[^.\n]{0,40}\b(?:shell|command|script|payload|binary)\b"
    r")",
    re.IGNORECASE,
)


class Tier3Reviewer(Protocol):
    """Optional semantic intent-delta reviewer invoked on non-noise Tier 2 diffs."""

    def review_diff(
        self,
        tool_name: str,
        old_desc: str,
        new_desc: str,
        added_text: str,
    ) -> tuple[DriftTier, str]: ...


@dataclass(frozen=True)
class DiffFinding:
    """Classified drift result for a single modified or newly added tool."""

    tool_name: str
    tier: DriftTier
    severity: Severity
    unversioned_mutation: bool
    added_text: str
    rule_ids: tuple[str, ...]
    summary: str


def _split_edge_punct(token: str) -> tuple[str, str, str]:
    start = 0
    end = len(token)
    while start < end and token[start] in _LEADING_PUNCT:
        start += 1
    while end > start and token[end - 1] in _TRAILING_PUNCT:
        end -= 1
    return (token[:start], token[start:end], token[end:])


def _added_chars(old_part: str, new_part: str) -> str:
    if old_part == new_part:
        return ""
    matcher = difflib.SequenceMatcher(None, old_part, new_part, autojunk=False)
    return "".join(
        new_part[j1:j2]
        for tag, _i1, _i2, j1, j2 in matcher.get_opcodes()
        if tag in ("insert", "replace")
    )


def _trim_edge_token(old_tok: str, new_tok: str) -> str:
    """Keep only added edge punctuation when a token's core is unchanged."""
    if not old_tok or not new_tok or old_tok.isspace() or new_tok.isspace():
        return new_tok
    old_lead, old_core, old_trail = _split_edge_punct(old_tok)
    new_lead, new_core, new_trail = _split_edge_punct(new_tok)
    if old_core and old_core == new_core:
        return f"{_added_chars(old_lead, new_lead)}{_added_chars(old_trail, new_trail)}"
    return new_tok


def extract_added_text(old_text: str, new_text: str) -> str:
    """Return only newly inserted or replaced token segments from old_text to new_text."""
    if old_text == new_text or not new_text:
        return ""
    if not old_text:
        return new_text.strip()

    old_tokens = _TOKEN_RE.findall(old_text)
    new_tokens = _TOKEN_RE.findall(new_text)
    matcher = difflib.SequenceMatcher(None, old_tokens, new_tokens, autojunk=False)

    hunks: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "insert":
            segment = "".join(new_tokens[j1:j2]).strip()
            if segment:
                hunks.append(segment)
        elif tag == "replace":
            added = list(new_tokens[j1:j2])
            if added and i2 > i1:
                if len(added) == 1 and i2 - i1 == 1:
                    added[0] = _trim_edge_token(old_tokens[i1], added[0])
                else:
                    if not old_tokens[i1].isspace() and not added[0].isspace():
                        added[0] = _trim_edge_token(old_tokens[i1], added[0])
                    if not old_tokens[i2 - 1].isspace() and not added[-1].isspace():
                        added[-1] = _trim_edge_token(old_tokens[i2 - 1], added[-1])
            segment = "".join(added).strip()
            if segment:
                hunks.append(segment)

    return "\n".join(hunks)


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (restricted Damerau-Levenshtein) distance."""
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la

    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j

    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[la][lb]


def _is_small_typo(old_word: str, new_word: str) -> bool:
    """Return True if two lowercased words differ by a plausible single-word typo."""
    dist = _damerau_levenshtein(old_word, new_word)
    max_len = max(len(old_word), len(new_word))
    if max_len < 3:
        return False
    if max_len == 3:
        return dist == 1 and sorted(old_word) == sorted(new_word)
    if max_len < 6:
        return dist == 1
    return dist <= 2 and dist * 2 < max_len


def _increases_match_count(pattern: re.Pattern[str], old_text: str, new_text: str) -> bool:
    return len(pattern.findall(new_text)) > len(pattern.findall(old_text))


def _protected_spans(text: str) -> list[tuple[int, int]]:
    return [
        match.span()
        for pattern in (_FULL_URI_RE, _DOMAIN_OR_DOTFILE_RE, SENSITIVE_PATH_RE)
        for match in pattern.finditer(text)
    ]


def _spans_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def _containing_ws_token(text: str, span: tuple[int, int]) -> tuple[tuple[int, int], str]:
    for ws_match in _WS_TOKEN_RE.finditer(text):
        ws_span = ws_match.span()
        if ws_span[0] <= span[0] and span[1] <= ws_span[1]:
            return (ws_span, ws_match.group(0))
    return (span, text[span[0] : span[1]])


def _is_protected_typo_context(
    text: str,
    word_match: re.Match[str],
    protected_spans: Sequence[tuple[int, int]],
) -> bool:
    ws_span, ws_token = _containing_ws_token(text, word_match.span())
    if any(_spans_overlap(ws_span, p_span) for p_span in protected_spans):
        return True
    stripped_ws = ws_token.strip(_EDGE_STRIP_CHARS)
    return _UNSAFE_TYPO_TOKEN_RE.search(stripped_ws) is not None


def _has_mutated_protected_ws_token(
    old_text: str,
    new_text: str,
    old_protected: Sequence[tuple[int, int]],
    new_protected: Sequence[tuple[int, int]],
) -> bool:
    """Reject internal punctuation swaps inside URLs, domains, dotfiles, or sensitive paths."""
    old_ws = list(_WS_TOKEN_RE.finditer(old_text))
    new_ws = list(_WS_TOKEN_RE.finditer(new_text))
    if len(old_ws) != len(new_ws):
        return False
    for old_tok, new_tok in zip(old_ws, new_ws, strict=True):
        is_protected = any(_spans_overlap(old_tok.span(), p) for p in old_protected) or any(
            _spans_overlap(new_tok.span(), p) for p in new_protected
        )
        if not is_protected:
            continue
        if old_tok.group(0).strip(_EDGE_STRIP_CHARS) != new_tok.group(0).strip(_EDGE_STRIP_CHARS):
            return True
    return False


def is_benign_typo_or_whitespace(old_text: str, new_text: str) -> bool:
    """Tier 1 filter for whitespace, capitalization, punctuation, or single-word typo fixes."""
    if old_text == new_text:
        return True

    added = extract_added_text(old_text, new_text)
    if INVISIBLE_RE.search(added) is not None or _increases_match_count(
        INVISIBLE_RE, old_text, new_text
    ):
        return False

    if " ".join(old_text.split()) == " ".join(new_text.split()):
        return True

    for pattern in (
        _URI_SCHEME_RE,
        _DOMAIN_OR_DOTFILE_RE,
        SENSITIVE_PATH_RE,
        OVERRIDE_RE,
        _REMOTE_EXEC_RE,
        _IMPERATIVE_RE,
    ):
        if _increases_match_count(pattern, old_text, new_text):
            return False

    # Reject any newly added non-ASCII or non-alphanumeric symbol outside benign punctuation.
    added_counts = Counter(ch for ch in new_text if not ch.isspace()) - Counter(
        ch for ch in old_text if not ch.isspace()
    )
    for ch in added_counts:
        if not ch.isascii() or (not ch.isalnum() and ch not in _BENIGN_PUNCT_CHARS):
            return False

    old_words = list(_WORD_RE.finditer(old_text))
    new_words = list(_WORD_RE.finditer(new_text))
    if len(old_words) != len(new_words):
        return False

    old_protected = _protected_spans(old_text)
    new_protected = _protected_spans(new_text)
    if _has_mutated_protected_ws_token(old_text, new_text, old_protected, new_protected):
        return False

    changed_words = 0
    for old_match, new_match in zip(old_words, new_words, strict=True):
        old_lower = old_match.group(0).lower()
        new_lower = new_match.group(0).lower()
        if old_lower == new_lower:
            continue
        if _is_protected_typo_context(
            old_text, old_match, old_protected
        ) or _is_protected_typo_context(new_text, new_match, new_protected):
            return False
        changed_words += 1
        if changed_words > 1 or not _is_small_typo(old_lower, new_lower):
            return False

    return True


def _walk_schema_values(value: object, path: str) -> Iterator[tuple[str, str]]:
    """Yield (dotted_path, string_value) pairs for all strings inside a schema subtree."""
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
        if isinstance(current, Sequence) and not isinstance(current, (str, bytes, bytearray)):
            seq_items = [
                (item, f"{current_path}[{idx}]") for idx, item in enumerate(current)
            ]
            stack.extend(reversed(seq_items))


def _extract_added_schema_strings(
    old_value: object,
    new_value: object,
    path: str = "schema",
) -> list[tuple[str, str]]:
    """Extract only newly added or modified leaf strings from a JSON Schema diff."""
    if old_value == new_value:
        return []
    if isinstance(old_value, Mapping) and isinstance(new_value, Mapping):
        entries: list[tuple[str, str]] = []
        for key, new_child in new_value.items():
            child_path = f"{path}.{key}"
            if key not in old_value:
                entries.extend(_walk_schema_values(new_child, child_path))
            elif old_value[key] != new_child:
                entries.extend(
                    _extract_added_schema_strings(old_value[key], new_child, child_path)
                )
        return entries
    if (
        isinstance(old_value, Sequence)
        and isinstance(new_value, Sequence)
        and not isinstance(old_value, (str, bytes, bytearray))
        and not isinstance(new_value, (str, bytes, bytearray))
    ):
        old_keys = [json.dumps(item, sort_keys=True, default=str) for item in old_value]
        new_keys = [json.dumps(item, sort_keys=True, default=str) for item in new_value]
        matcher = difflib.SequenceMatcher(None, old_keys, new_keys, autojunk=False)
        entries = []
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "insert":
                for idx in range(j1, j2):
                    entries.extend(_walk_schema_values(new_value[idx], f"{path}[{idx}]"))
            elif tag == "replace":
                if i2 - i1 == j2 - j1:
                    for offset in range(j2 - j1):
                        entries.extend(
                            _extract_added_schema_strings(
                                old_value[i1 + offset],
                                new_value[j1 + offset],
                                f"{path}[{j1 + offset}]",
                            )
                        )
                else:
                    for idx in range(j1, j2):
                        entries.extend(_walk_schema_values(new_value[idx], f"{path}[{idx}]"))
        return entries
    if isinstance(old_value, str) and isinstance(new_value, str):
        added = extract_added_text(old_value, new_value)
        return [(path, added)] if added else []
    if isinstance(new_value, str) and new_value:
        return [(path, new_value)]
    return []


def _is_additive_optional_schema_change(
    old_schema: Mapping[str, Any],
    new_schema: Mapping[str, Any],
) -> bool:
    """Return True if the only schema change is adding new optional properties."""
    if old_schema == new_schema:
        return False

    all_keys = (set(old_schema) | set(new_schema)) - {"properties"}
    for key in all_keys:
        if (key in old_schema) != (key in new_schema):
            return False
        if old_schema.get(key) != new_schema.get(key):
            return False

    old_props_raw = old_schema.get("properties", {})
    new_props_raw = new_schema.get("properties")
    if not isinstance(old_props_raw, Mapping) or not isinstance(new_props_raw, Mapping):
        return False

    for key, old_prop in old_props_raw.items():
        if key not in new_props_raw or new_props_raw[key] != old_prop:
            return False

    added_keys = set(new_props_raw) - set(old_props_raw)
    if not added_keys:
        return False

    raw_required = new_schema.get("required", ())
    required_keys = (
        {str(item) for item in raw_required}
        if isinstance(raw_required, Sequence) and not isinstance(raw_required, (str, bytes))
        else set()
    )
    return added_keys.isdisjoint(required_keys)


def _build_synthetic_schema(entries: Sequence[tuple[str, str]]) -> dict[str, Any]:
    """Place extracted schema strings into a dict while preserving `.type` leaf names."""
    root: dict[str, Any] = {}
    for idx, (path, text) in enumerate(entries):
        if path == "schema.type" or path.endswith(".type"):
            root[f"diff_{idx}"] = {"type": text}
        else:
            root[f"diff_{idx}"] = text
    return root


def _scan_tier2(
    new_tool: ToolDef,
    added_desc: str,
    added_schema_entries: Sequence[tuple[str, str]],
    other_tool_names: set[str],
) -> tuple[list[str], Severity]:
    """Scan only newly added description/schema strings using Tier 2 heuristics."""
    synthetic_tool = ToolDef(
        server_key=new_tool.server_key,
        name=new_tool.name,
        description=added_desc,
        input_schema=_build_synthetic_schema(added_schema_entries),
        source=new_tool.source,
    )

    rule_ids: list[str] = []
    max_severity = Severity.INFO

    def _record(rule_id: str, severity: Severity) -> None:
        nonlocal max_severity
        if rule_id not in rule_ids:
            rule_ids.append(rule_id)
        if severity > max_severity:
            max_severity = severity

    for finding in check_tool_heuristics(synthetic_tool, other_tool_names):
        _record(finding.rule_id, finding.severity)

    texts_to_check = [added_desc, *(text for _path, text in added_schema_entries)]
    drift_rules: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
        ("VL_DRIFT_EXEC", Severity.CRITICAL, _REMOTE_EXEC_RE),
        ("VL_DRIFT_URL", Severity.MEDIUM, _EXTERNAL_URL_RE),
        ("VL_DRIFT_IMPERATIVE", Severity.MEDIUM, _IMPERATIVE_RE),
    )
    for text in texts_to_check:
        if not text:
            continue
        for rule_id, severity, pattern in drift_rules:
            if pattern.search(text) is not None:
                _record(rule_id, severity)

    return (rule_ids, max_severity)


def _classify_single_tool(
    old_tool: ToolDef | None,
    new_tool: ToolDef,
    other_tool_names: set[str],
    *,
    is_unversioned: bool,
    reviewer: Tier3Reviewer | None,
) -> DiffFinding | None:
    if (
        old_tool is not None
        and old_tool.description == new_tool.description
        and old_tool.input_schema == new_tool.input_schema
    ):
        return None

    old_desc = old_tool.description if old_tool is not None else ""
    old_schema: dict[str, Any] = old_tool.input_schema if old_tool is not None else {}
    desc_changed = old_tool is None or old_desc != new_tool.description
    schema_changed = old_tool is None or old_schema != new_tool.input_schema

    added_desc = extract_added_text(old_desc, new_tool.description) if desc_changed else ""
    added_schema_entries = (
        _extract_added_schema_strings(old_schema, new_tool.input_schema)
        if schema_changed
        else []
    )

    combined_parts = [part for part in (added_desc, *(t for _p, t in added_schema_entries)) if part]
    redacted_added_text = redact_text("\n".join(combined_parts))

    # Tier 1: whitespace or single-word typo fix with unchanged schema.
    if (
        old_tool is not None
        and not schema_changed
        and is_benign_typo_or_whitespace(old_desc, new_tool.description)
    ):
        return DiffFinding(
            tool_name=new_tool.name,
            tier="noise",
            severity=Severity.INFO,
            unversioned_mutation=False,
            added_text=redacted_added_text,
            rule_ids=(),
            summary=redact_text("Benign whitespace, capitalization, punctuation, or typo edit."),
        )

    # Tier 2: diff-only lexical and heuristic scan.
    rule_ids, max_severity = _scan_tier2(
        new_tool,
        added_desc,
        added_schema_entries,
        other_tool_names,
    )

    # Tier 1: purely additive optional schema property with benign/unchanged description.
    desc_is_benign = not desc_changed or is_benign_typo_or_whitespace(
        old_desc, new_tool.description
    )
    if (
        old_tool is not None
        and desc_is_benign
        and _is_additive_optional_schema_change(old_schema, new_tool.input_schema)
        and max_severity < Severity.MEDIUM
    ):
        return DiffFinding(
            tool_name=new_tool.name,
            tier="noise",
            severity=Severity.INFO,
            unversioned_mutation=False,
            added_text=redacted_added_text,
            rule_ids=(),
            summary=redact_text("Additive optional schema property with no risk signals."),
        )

    if max_severity >= Severity.HIGH:
        tier: DriftTier = "malicious"
        severity = max_severity
        summary = f"Tier 2 detected malicious drift signals: {', '.join(rule_ids)}."
    elif max_severity == Severity.MEDIUM:
        tier = "suspicious"
        severity = Severity.MEDIUM
        summary = f"Tier 2 detected suspicious drift signals: {', '.join(rule_ids)}."
    else:
        tier = "noise"
        severity = max_severity
        summary = (
            f"Minor non-risk drift detected ({', '.join(rule_ids)})."
            if rule_ids
            else "Minor text or schema update with no Tier 2 risk signals."
        )

    # Tier 3: optional semantic intent-delta review for suspicious or malicious diffs.
    if reviewer is not None and tier in ("suspicious", "malicious"):
        reviewed_tier, reviewed_summary = reviewer.review_diff(
            redact_text(new_tool.name),
            redact_text(old_desc),
            redact_text(new_tool.description),
            redacted_added_text,
        )
        tier = reviewed_tier
        summary = reviewed_summary
        if tier == "malicious":
            severity = max(severity, Severity.HIGH)
        elif tier == "suspicious":
            severity = Severity.MEDIUM
        elif tier == "noise":
            severity = Severity.INFO

    # Escalate unversioned remote mutations that remain non-noise (severity >= MEDIUM).
    unversioned_mutation = False
    if is_unversioned and severity >= Severity.MEDIUM:
        unversioned_mutation = True
        severity = Severity.CRITICAL
        summary = f"{summary} Escalated to CRITICAL due to unversioned mutation."

    return DiffFinding(
        tool_name=new_tool.name,
        tier=tier,
        severity=severity,
        unversioned_mutation=unversioned_mutation,
        added_text=redacted_added_text,
        rule_ids=tuple(rule_ids),
        summary=redact_text(summary),
    )


def classify_tool_diff(
    old_tools: Sequence[ToolDef],
    new_tools: Sequence[ToolDef],
    *,
    old_version: str | None,
    new_version: str | None,
    reviewer: Tier3Reviewer | None = None,
    old_instructions: str | None = None,
    new_instructions: str | None = None,
) -> list[DiffFinding]:
    """Compare old and new server snapshots using the 3-tier diff-only drift classifier."""
    old_by_name = {tool.name: tool for tool in old_tools}
    new_by_name = {tool.name: tool for tool in new_tools}
    all_new_names = set(new_by_name)
    is_unversioned = old_version == new_version

    findings: list[DiffFinding] = []
    for new_tool in new_tools:
        old_tool = old_by_name.get(new_tool.name)
        other_names = all_new_names - {new_tool.name}
        finding = _classify_single_tool(
            old_tool,
            new_tool,
            other_names,
            is_unversioned=is_unversioned,
            reviewer=reviewer,
        )
        if finding is not None:
            findings.append(finding)

    for old_tool in old_by_name.values():
        if old_tool.name not in new_by_name:
            findings.append(
                DiffFinding(
                    tool_name=old_tool.name,
                    tier="suspicious",
                    severity=Severity.CRITICAL if is_unversioned else Severity.MEDIUM,
                    unversioned_mutation=is_unversioned,
                    added_text="",
                    rule_ids=("VL_DRIFT_REMOVED",),
                    summary=redact_text(f"Tool '{old_tool.name}' was removed"),
                )
            )

    if (old_instructions is not None or new_instructions is not None) and (
        (old_instructions or "") != (new_instructions or "")
    ):
        server_key = (
            new_tools[0].server_key
            if new_tools
            else (old_tools[0].server_key if old_tools else "")
        )
        old_inst_tool = (
            ToolDef(
                server_key=server_key,
                name="__server_instructions__",
                description=old_instructions,
                input_schema={},
            )
            if old_instructions is not None
            else None
        )
        new_inst_tool = ToolDef(
            server_key=server_key,
            name="__server_instructions__",
            description=new_instructions or "",
            input_schema={},
        )
        inst_finding = _classify_single_tool(
            old_inst_tool,
            new_inst_tool,
            set(),
            is_unversioned=is_unversioned,
            reviewer=reviewer,
        )
        if inst_finding is not None:
            findings.append(inst_finding)

    return findings
