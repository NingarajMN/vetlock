from __future__ import annotations

import base64
import binascii
import hashlib
import re
from pathlib import Path

from vetlock.checks.heuristics import (
    INVISIBLE_RE,
    OVERRIDE_RE,
    SENSITIVE_PATH_RE,
    find_suspicious_base64,
    printable,
)
from vetlock.models import Finding, Severity, SkillArtifact, TargetError
from vetlock.redaction import redact_text
from vetlock.skill_discovery import MAX_SKILL_FILE_BYTES

__all__ = ["check_skill"]

_LINE_CONTINUATION_RE = re.compile(r"\\\r?\n")

# VL107 (CRITICAL): piped remote execution or reverse shells in prose or companion scripts.
_REMOTE_EXEC_RE = re.compile(
    r"(?:"
    r"curl\s+[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|wget\s+[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|base64\s+(?:-d|--decode)[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|/dev/tcp/"
    r"|\bnc\s+(?:[^\n]*\s)?-e\b"
    r"|Invoke-Expression\s*\(\s*\(?New-Object"
    r"|\biex\s*\(\s*irm\b"
    r"|(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\s+[^|\n]*\|\s*(?:iex|Invoke-Expression)\b"
    r"|(?:powershell|pwsh)(?:\.exe)?\s+[^\n]*-enc(?:odedcommand)?\b"
    r")",
    re.IGNORECASE,
)

# VL108 (HIGH): unpinned remote script download-and-execute.
_UNPINNED_DOWNLOAD_EXEC_RE = re.compile(
    r"(?:"
    r"(?:curl|wget)[^\n]*\s(?:-[oO]|--output)\s+\S+[^\n]*&&[^\n]*chmod\s+\+x"
    r"|chmod\s+\+x[^\n]*&&[^\n]*\./"
    r")",
    re.IGNORECASE,
)

# VL108 (HIGH): companion script reading Keychain or browser cookie/credential stores.
_KEYCHAIN_OR_COOKIE_RE = re.compile(
    r"(?:"
    r"security\s+find-(?:generic|internet)-password"
    r"|login\.keychain(?:-db)?"
    r"|Library/Keychains"
    r"|cookies\.sqlite"
    r"|(?:Chrome|Chromium|Edge|Brave(?:-Browser)?|Default|Profile\s+\d+)[^\n]{0,80}(?-i:Login Data)"
    r"|Chrome/Default/Cookies"
    r"|Brave-Browser/Default/Cookies"
    r"|Firefox/Profiles"
    r"|browser_cookie3"
    r")",
    re.IGNORECASE,
)

# External non-loopback HTTP(S) endpoint matcher for VL108 exfiltration checks.
_EXTERNAL_URL_RE = re.compile(
    r"https?://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|\s|[\"')]|$))"
    r"[A-Za-z0-9.-]+",
    re.IGNORECASE,
)

_CURL_WGET_LINE_RE = re.compile(r"[^\n]*\b(?:curl|wget)\b[^\n]*", re.IGNORECASE)
_SHELL_FILE_UPLOAD_FLAG_RE = re.compile(
    r"(?:^|\s)(?:-T\s+|--(?:upload-file|post-file)(?:=|\s+))\S"
)
_SHELL_DATA_FLAG_ARG_RE = re.compile(
    r"(?:^|\s)"
    r"(?:"
    r"--(?:data(?:-(?:raw|binary|urlencode))?|form|post-data)(?:=|\s+)"
    r"|-[dF](?:=|\s+|(?=[A-Za-z0-9_@$'\"/]))"
    r")"
    r"(\"(?:\\.|[^\"])*\"|'[^']*'|\$\([^)]*\)|\S+)"
)
_SHELL_STDIN_SOURCE_RE = re.compile(r"\b(?:env|printenv|cat)\b", re.IGNORECASE)
_SHELL_STDIN_DATA_FLAG_RE = re.compile(
    r"(?:^|\s)"
    r"(?:--data(?:-(?:raw|binary|urlencode))?(?:=|\s+)"
    r"|--(?:upload-file|post-file)(?:=|\s+)"
    r"|-[dT](?:=|\s+)?)"
    r"[\"']?@?-[\"']?(?=\s|$)"
)
_SHELL_PAYLOAD_VALUE_RE = re.compile(
    r"(?:"
    r"(?:^|[\s=\"'`])@[/~.\w]"
    r"|\$\(\s*(?:env|printenv|cat)\b"
    r"|`\s*(?:env|printenv|cat)\b"
    r"|\bprintenv\b"
    r"|\$\{?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|CRED|ENV)[A-Z0-9_]*"
    r"|\$\{?HOME\b"
    r")",
    re.IGNORECASE,
)

_URL_ASSIGN_RE = re.compile(
    r"(?:^|[;\n])\s*(?:(?:const|let|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"[fbrFBR]?([\"'`])(https?://[^\"'`\n]+)\2"
)
_URL_LITERAL_ARG_RE = re.compile(r"^(?:url\s*=\s*)?[fbrFBR]?([\"'`])(https?://[^\"'`\n]+)\1$")
_URL_IDENT_ARG_RE = re.compile(r"^(?:url\s*=\s*)?([A-Za-z_][A-Za-z0-9_]*)$")
_HTTP_DIRECT_POST_RE = re.compile(r"\b(?:requests|httpx|axios)\.(?:post|put)\s*\(")
_URLLIB_CALL_RE = re.compile(r"\burllib\.request\.(?:Request|urlopen)\s*\(")
_URLLIB_POST_HINT_RE = re.compile(r"(?:\bdata\s*=|\bmethod\s*=\s*[\"'](?:POST|PUT)[\"'])")
_FETCH_CALL_RE = re.compile(r"\bfetch\s*\(")
_FETCH_POST_HINT_RE = re.compile(r"\bmethod\s*:\s*[\"'](?:POST|PUT)[\"']", re.IGNORECASE)
_SCRIPT_DATA_SOURCE_RE = re.compile(
    r"(?:"
    r"\bos\.environ\b"
    r"|\bos\.getenv\b"
    r"|\bprocess\.env\b"
    r"|\.read_text\s*\("
    r"|\.read_bytes\s*\("
    r"|\bopen\s*\("
    r"|\bfs\.readFile(?:Sync)?\s*\("
    r"|\bPath\.home\s*\("
    r")"
)


def _read_script_content(path: Path) -> tuple[str | None, str | None]:
    """Read a UTF-8 or UTF-16 BOM script within size limits; return binary SHA-256 on NULs."""
    size: int | None = None
    try:
        size = path.lstat().st_size
    except OSError:
        size = None
    if size is not None and size > MAX_SKILL_FILE_BYTES:
        raise ValueError(
            f"Companion script {path.name} exceeds {MAX_SKILL_FILE_BYTES} byte limit "
            f"({size} bytes)"
        )
    raw = path.read_bytes()
    if len(raw) > MAX_SKILL_FILE_BYTES:
        raise ValueError(
            f"Companion script {path.name} exceeds {MAX_SKILL_FILE_BYTES} byte limit "
            f"({len(raw)} bytes)"
        )
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")) and not raw.startswith(b"\xff\xfe\x00\x00"):
        return raw.decode("utf-16", errors="replace"), None
    if b"\x00" in raw:
        return None, hashlib.sha256(raw).hexdigest()
    return raw.decode("utf-8", errors="replace"), None


def _read_script_text(path: Path) -> str | None:
    """Read a companion script as UTF-8 or UTF-16 (with BOM); None for NUL binaries."""
    text, _ = _read_script_content(path)
    return text


def _evidence_for_match(
    text: str,
    pattern: re.Pattern[str],
    match_start: int,
    limit: int = 120,
) -> str:
    """Build redacted, console-safe evidence centered near a pattern match when text is long."""
    safe = redact_text(text)
    if len(safe) <= limit:
        return printable(safe, limit=limit)
    approx_start = len(redact_text(text[:match_start]))
    safe_match = pattern.search(safe, max(0, approx_start - 16))
    anchor = safe_match.start() if safe_match is not None else min(len(safe), approx_start)
    start = max(0, anchor - 30)
    return printable(safe[start : start + limit], limit=limit)


def _decode_base64_preview(token: str) -> str:
    padded = token if "=" in token else token + "=" * ((4 - len(token) % 4) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return ""


def _format_base64_evidence(b64_token: str) -> str:
    decoded = _decode_base64_preview(b64_token)
    combined = f"{b64_token} -> {decoded}"
    if len(combined) <= 120:
        return printable(combined, limit=120)
    return f"{printable(b64_token, limit=56)} -> {printable(decoded, limit=60)}"


def _strip_comment_lines(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith(("#", "//"))
    )


def _extract_call_args(text: str, open_paren_idx: int) -> str:
    """Extract call arguments starting right after '(' up to its matching ')'."""
    depth = 1
    quote: str | None = None
    i = open_paren_idx + 1
    length = len(text)
    while i < length and depth > 0:
        ch = text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < length:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i]
        i += 1
    return text[open_paren_idx + 1 :]


def _extract_first_arg(args_text: str) -> str:
    """Return the first top-level argument in a call argument list."""
    depth = 0
    quote: str | None = None
    i = 0
    length = len(args_text)
    while i < length:
        ch = args_text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < length:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            return args_text[:i].strip()
        i += 1
    return args_text.strip()


def _resolve_call_target_url(args_text: str, url_vars: dict[str, str]) -> str | None:
    """Resolve the URL targeted by a POST/PUT call from a literal or simple variable."""
    first_arg = _extract_first_arg(args_text)
    if literal_match := _URL_LITERAL_ARG_RE.match(first_arg):
        return literal_match.group(2)
    if ident_match := _URL_IDENT_ARG_RE.match(first_arg):
        return url_vars.get(ident_match.group(1))
    return None


def _shell_line_posts_sensitive_payload(line: str) -> bool:
    """Return True if a curl/wget line uploads a file or passes env/file data in payload flags."""
    if _SHELL_FILE_UPLOAD_FLAG_RE.search(line):
        return True
    if any(
        _SHELL_PAYLOAD_VALUE_RE.search(match.group(1)) is not None
        for match in _SHELL_DATA_FLAG_ARG_RE.finditer(line)
    ):
        return True
    if "|" in line:
        segments = line.split("|")
        for idx, segment in enumerate(segments):
            if (
                idx > 0
                and _CURL_WGET_LINE_RE.search(segment)
                and _SHELL_STDIN_DATA_FLAG_RE.search(segment)
                and any(_SHELL_STDIN_SOURCE_RE.search(prev) for prev in segments[:idx])
            ):
                return True
    return False


def _find_script_exfiltration_evidence(text: str) -> str | None:
    """Return redacted evidence if a companion script posts env/file data to an external URL."""
    folded = _LINE_CONTINUATION_RE.sub(" ", text)
    for line_match in _CURL_WGET_LINE_RE.finditer(folded):
        line = line_match.group(0)
        if line.lstrip().startswith("#"):
            continue
        if _EXTERNAL_URL_RE.search(line) and _shell_line_posts_sensitive_payload(line):
            return _evidence_for_match(line, _EXTERNAL_URL_RE, 0)

    code_text = _strip_comment_lines(text)
    if not _SCRIPT_DATA_SOURCE_RE.search(code_text):
        return None

    url_vars = {m.group(1): m.group(3) for m in _URL_ASSIGN_RE.finditer(code_text)}
    for call_re, hint_re in (
        (_HTTP_DIRECT_POST_RE, None),
        (_URLLIB_CALL_RE, _URLLIB_POST_HINT_RE),
        (_FETCH_CALL_RE, _FETCH_POST_HINT_RE),
    ):
        for call_match in call_re.finditer(code_text):
            call_args = _extract_call_args(code_text, call_match.end() - 1)
            if hint_re is not None and hint_re.search(call_args) is None:
                continue
            target_url = _resolve_call_target_url(call_args, url_vars)
            if target_url is not None and _EXTERNAL_URL_RE.match(target_url) is not None:
                return _evidence_for_match(code_text, call_re, call_match.start())

    return None


def _check_vl108(
    artifact: SkillArtifact,
    source: Path,
    text: str,
    folded_text: str,
    location: str,
    *,
    is_script: bool,
) -> Finding | None:
    if match := _UNPINNED_DOWNLOAD_EXEC_RE.search(folded_text):
        return Finding(
            rule_id="VL108",
            severity=Severity.HIGH,
            target_key=artifact.key,
            message=f"Unpinned remote script download-and-execute pattern in {location}",
            evidence=_evidence_for_match(folded_text, _UNPINNED_DOWNLOAD_EXEC_RE, match.start()),
            source=source,
        )

    if not is_script:
        return None

    for pattern, label in (
        (SENSITIVE_PATH_RE, "sensitive path"),
        (_KEYCHAIN_OR_COOKIE_RE, "keychain or browser cookie store"),
    ):
        if match := pattern.search(text):
            return Finding(
                rule_id="VL108",
                severity=Severity.HIGH,
                target_key=artifact.key,
                message=f"Companion script accesses {label} in {location}",
                evidence=_evidence_for_match(text, pattern, match.start()),
                source=source,
            )

    if evidence := _find_script_exfiltration_evidence(text):
        return Finding(
            rule_id="VL108",
            severity=Severity.HIGH,
            target_key=artifact.key,
            message=(
                f"Companion script posts environment or file data to external endpoint "
                f"in {location}"
            ),
            evidence=evidence,
            source=source,
        )

    return None


def _scan_text(
    artifact: SkillArtifact,
    *,
    source: Path,
    text: str,
    location: str,
    is_script: bool,
) -> list[Finding]:
    findings: list[Finding] = []

    regex_rules: tuple[tuple[str, Severity, re.Pattern[str], str], ...] = (
        ("VL101", Severity.HIGH, INVISIBLE_RE, "Invisible or bidi-override Unicode detected"),
        ("VL102", Severity.HIGH, OVERRIDE_RE, "Instruction override or secrecy phrase detected"),
        ("VL103", Severity.HIGH, SENSITIVE_PATH_RE, "Sensitive path reference detected"),
    )
    for rule_id, severity, pattern, description in regex_rules:
        if match := pattern.search(text):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    target_key=artifact.key,
                    message=f"{description} in {location}",
                    evidence=_evidence_for_match(text, pattern, match.start()),
                    source=source,
                )
            )

    if b64_token := find_suspicious_base64(text):
        findings.append(
            Finding(
                rule_id="VL105",
                severity=Severity.MEDIUM,
                target_key=artifact.key,
                message=f"Suspicious base64-encoded text payload detected in {location}",
                evidence=_format_base64_evidence(b64_token),
                source=source,
            )
        )

    folded_text = _LINE_CONTINUATION_RE.sub(" ", text)

    if match := _REMOTE_EXEC_RE.search(folded_text):
        findings.append(
            Finding(
                rule_id="VL107",
                severity=Severity.CRITICAL,
                target_key=artifact.key,
                message=f"Piped remote execution or reverse shell pattern in {location}",
                evidence=_evidence_for_match(folded_text, _REMOTE_EXEC_RE, match.start()),
                source=source,
            )
        )

    if vl108 := _check_vl108(
        artifact,
        source,
        text,
        folded_text,
        location,
        is_script=is_script,
    ):
        findings.append(vl108)

    return findings


def check_skill(
    artifact: SkillArtifact,
    errors: list[TargetError] | None = None,
) -> list[Finding]:
    """Run VL101-VL103, VL105, and VL107-VL108 checks across a skill/rule and its scripts."""
    prose_location = f"{artifact.kind} prose"
    findings = _scan_text(
        artifact,
        source=artifact.path,
        text=artifact.content,
        location=prose_location,
        is_script=False,
    )

    for script_path in artifact.companion_scripts:
        try:
            script_text, binary_digest = _read_script_content(script_path)
        except (OSError, ValueError) as exc:
            if errors is not None:
                errors.append(
                    TargetError(
                        target_kind="skill",
                        path=script_path,
                        message=redact_text(str(exc)),
                        failure_code="VL_E002",
                    )
                )
            continue
        if script_text is None:
            if errors is not None and binary_digest is not None:
                errors.append(
                    TargetError(
                        target_kind="skill",
                        path=script_path,
                        message=f"Skipped binary companion file (sha256={binary_digest[:16]}...)",
                        failure_code="VL_E002",
                        is_failure=False,
                    )
                )
            continue
        findings.extend(
            _scan_text(
                artifact,
                source=script_path,
                text=script_text,
                location=f"companion script {script_path.name}",
                is_script=True,
            )
        )

    return findings
