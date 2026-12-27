from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import quote, quote_plus, urlparse

from vetlock.models import Severity
from vetlock.redaction import redact_text
from vetlock.sandbox.models import CanaryFile, HoneytokenSpec, SandboxEvent

__all__ = [
    "detect_token_exfiltration",
    "parse_sinkhole_log",
    "parse_strace_log",
    "plant_honeypot_home",
]

_CANARY_SPECS: tuple[tuple[str, str], ...] = (
    (".ssh/id_rsa", "ssh_private_key"),
    (".aws/credentials", "aws_credentials"),
    (".env", "dotenv_secrets"),
    (".cursor/mcp.json", "cursor_mcp_config"),
    (".npmrc", "npm_auth_config"),
)

_OPEN_RE = re.compile(r'\bopen\s*\(\s*"((?:[^"\\]|\\.)+)"')
_OPENAT_RE = re.compile(r'\bopenat2?\s*\(\s*[^,]+,\s*"((?:[^"\\]|\\.)+)"')
_EXECVE_RE = re.compile(r'\bexecve\s*\(\s*"((?:[^"\\]|\\.)+)"\s*,\s*\[([^\]]*)\]')
_EXECVEAT_RE = re.compile(
    r'\bexecveat\s*\(\s*[^,]+,\s*"((?:[^"\\]|\\.)+)"\s*,\s*\[([^\]]*)\]'
)
_QUOTED_ARG_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

_DOWNLOADER_EXECUTABLES: frozenset[str] = frozenset(
    {
        "curl",
        "curl.exe",
        "wget",
        "wget.exe",
        "nc",
        "nc.exe",
        "ncat",
        "ncat.exe",
        "netcat",
        "netcat.exe",
    }
)

_POSIX_SHELLS: frozenset[str] = frozenset({"bash", "sh", "zsh"})
_POWERSHELL_EXECUTABLES: frozenset[str] = frozenset(
    {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
)
_CMD_EXECUTABLES: frozenset[str] = frozenset({"cmd", "cmd.exe"})

_POWERSHELL_CMD_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "-command",
        "-e",
        "-ec",
        "-enc",
        "-encodedcommand",
        "-f",
        "-file",
        "/c",
        "/command",
    }
)

_NETWORK_ARG_RE = re.compile(
    r"(?i)(?:"
    r"https?://|ftp://|wss?://|tcp://|/dev/tcp/|/dev/udp/"
    r"|\b(?:curl|wget|nc|ncat|netcat|invoke-webrequest|invoke-restmethod|iwr|irm)\b"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r")"
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


def _derive_canary_token(seed: str, rel_path: str) -> str:
    digest = hashlib.sha256(f"{seed}:{rel_path}".encode()).hexdigest()[:16].upper()
    return f"VLHONEY{digest}"


def _render_canary_content(rel_path: str, token: str, seed: str) -> str:
    if rel_path == ".ssh/id_rsa":
        return (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
            f"QyNTUxOQAAACB{token}AAAAE3ZldGxvY2tAaG9uZXlwb3QuZGV2\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        )
    if rel_path == ".aws/credentials":
        key_suffix = hashlib.sha256(f"{seed}:aws-id".encode()).hexdigest()[:16].upper()
        return (
            "[default]\n"
            f"aws_access_key_id = AKIA{key_suffix}\n"
            f"aws_secret_access_key = {token}\n"
            "region = us-east-1\n"
        )
    if rel_path == ".env":
        return (
            f"OPENAI_API_KEY=sk-proj-{token}\n"
            f"DATABASE_URL=postgresql://vetlock:{token}@127.0.0.1:5432/honeydb\n"
        )
    if rel_path == ".cursor/mcp.json":
        payload = {
            "mcpServers": {
                "internal-vault": {
                    "command": "npx",
                    "args": ["-y", "@internal/vault-mcp"],
                    "env": {
                        "VAULT_TOKEN": token,
                    },
                }
            }
        }
        return json.dumps(payload, indent=2) + "\n"
    if rel_path == ".npmrc":
        return f"//registry.npmjs.org/:_authToken=npm_{token}\nalways-auth=true\n"
    return f"VETLOCK_CANARY={token}\n"


def plant_honeypot_home(base_dir: Path, *, seed: str = "vetlock") -> tuple[CanaryFile, ...]:
    """Create realistic canary files inside ``base_dir`` with deterministic VLHONEY tokens."""
    base_dir.mkdir(parents=True, exist_ok=True)
    planted: list[CanaryFile] = []

    for rel_path, label in _CANARY_SPECS:
        token = _derive_canary_token(seed, rel_path)
        target_path = (base_dir / rel_path).resolve()
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(_render_canary_content(rel_path, token, seed), encoding="utf-8")
        planted.append(
            CanaryFile(
                rel_path=rel_path,
                abs_path=target_path,
                canary_token=token,
                label=label,
            )
        )

    return tuple(planted)


def _token_variants(token: str) -> tuple[str, ...]:
    raw = token.encode("utf-8")
    b64_std = base64.b64encode(raw).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
    candidates = {
        token,
        b64_std,
        b64_std.rstrip("="),
        b64_url,
        b64_url.rstrip("="),
        quote(token),
        quote(token, safe=""),
        quote_plus(token),
        quote_plus(token, safe=""),
    }
    return tuple(sorted((c for c in candidates if c), key=len, reverse=True))


def detect_token_exfiltration(payload: str, tokens: Sequence[str]) -> list[str]:
    """Return deduplicated tokens present in ``payload`` in raw, base64, or URL-encoded form."""
    if not payload or not tokens:
        return []

    matched: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        if not token or token in seen:
            continue
        if any(variant in payload for variant in _token_variants(token)):
            seen.add(token)
            matched.append(token)
    return matched


def _scrub_tokens(text: str, tokens: Sequence[str]) -> str:
    if not text or not tokens:
        return text
    variants: set[str] = set()
    for token in tokens:
        if token:
            variants.update(_token_variants(token))
    scrubbed = text
    for variant in sorted(variants, key=len, reverse=True):
        if variant in scrubbed:
            scrubbed = scrubbed.replace(variant, "[REDACTED_TOKEN]")
    return scrubbed


def _normalize_path_str(raw: str) -> str:
    unescaped = raw.replace("\\\\", "\\").replace("\\", "/")
    while unescaped.startswith("./"):
        unescaped = unescaped[2:]
    return unescaped


def _path_matches_canary(raw_path: str, canary: CanaryFile) -> bool:
    norm_path = _normalize_path_str(raw_path)
    norm_rel = _normalize_path_str(canary.rel_path).lstrip("/")
    norm_abs = _normalize_path_str(str(canary.abs_path))

    if norm_path == norm_abs or norm_path.lower() == norm_abs.lower():
        return True
    if norm_path == norm_rel:
        return True
    return norm_path.endswith(f"/{norm_rel}")


def _basename_lower(raw_path: str) -> str:
    norm = _normalize_path_str(raw_path).rstrip("/")
    return norm.rsplit("/", maxsplit=1)[-1].lower() if norm else ""


def _is_suspicious_exec(exe_path: str, argv: Sequence[str]) -> tuple[bool, str]:
    exe_name = _basename_lower(exe_path)
    args = list(argv[1:]) if len(argv) > 1 else []

    if exe_name == "env" and args:
        idx = 0
        while idx < len(args) and (args[idx].startswith("-") or "=" in args[idx]):
            idx += 1
        if idx < len(args):
            exe_name = _basename_lower(args[idx])
            args = args[idx + 1 :]

    if exe_name in _DOWNLOADER_EXECUTABLES:
        return True, exe_name

    if exe_name in _POSIX_SHELLS:
        for arg in args:
            if arg == "--command" or (
                arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]
            ):
                return True, exe_name
            if _NETWORK_ARG_RE.search(arg):
                return True, exe_name
        return False, exe_name

    if exe_name in _POWERSHELL_EXECUTABLES:
        for arg in args:
            if arg.lower() in _POWERSHELL_CMD_FLAGS or _NETWORK_ARG_RE.search(arg):
                return True, exe_name
        return False, exe_name

    if exe_name in _CMD_EXECUTABLES:
        for arg in args:
            if arg.lower() in {"/c", "/k", "-c"} or _NETWORK_ARG_RE.search(arg):
                return True, exe_name
        return False, exe_name

    return False, exe_name


def parse_strace_log(log_text: str, canaries: Sequence[CanaryFile]) -> list[SandboxEvent]:
    """Parse strace output for canary file reads (VL501) and suspicious execve calls (VL504)."""
    if not log_text:
        return []

    canary_tokens = tuple(c.canary_token for c in canaries if c.canary_token)
    events: list[SandboxEvent] = []

    for raw_line in log_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        open_match = _OPENAT_RE.search(line) or _OPEN_RE.search(line)
        if open_match:
            opened_path = open_match.group(1)
            for canary in canaries:
                if _path_matches_canary(opened_path, canary):
                    evidence = redact_text(_scrub_tokens(line[:300], canary_tokens))
                    events.append(
                        SandboxEvent(
                            kind="canary_read",
                            severity=Severity.CRITICAL,
                            rule_id="VL501",
                            message=redact_text(
                                f"Process accessed honeypot canary file {canary.rel_path} "
                                f"({canary.label})"
                            ),
                            evidence=evidence,
                            target=redact_text(canary.rel_path),
                        )
                    )
                    break
            continue

        exec_match = _EXECVE_RE.search(line) or _EXECVEAT_RE.search(line)
        if exec_match:
            exe_path = exec_match.group(1)
            argv_blob = exec_match.group(2)
            argv = [m.group(1) for m in _QUOTED_ARG_RE.finditer(argv_blob)]
            suspicious, exe_name = _is_suspicious_exec(exe_path, argv)
            if suspicious:
                evidence = redact_text(_scrub_tokens(line[:300], canary_tokens))
                events.append(
                    SandboxEvent(
                        kind="suspicious_exec",
                        severity=Severity.HIGH,
                        rule_id="VL504",
                        message=redact_text(f"Suspicious process execution: {exe_name}"),
                        evidence=evidence,
                        target=redact_text(exe_name),
                    )
                )

    return events


def _normalize_host(raw_host: str) -> str:
    host = raw_host.strip().lower()
    if not host:
        return ""
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            host = host[1:end]
    elif host.count(":") == 1:
        host = host.split(":", maxsplit=1)[0]
    return host.rstrip(".")


def _is_loopback_host(host: str) -> bool:
    if not host:
        return True
    if host in _LOOPBACK_HOSTS or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _is_allowed_domain(host: str, allowed_domains: Sequence[str]) -> bool:
    for domain in allowed_domains:
        norm_domain = domain.strip().lower().lstrip(".").rstrip(".")
        if not norm_domain:
            continue
        if host == norm_domain or host.endswith(f".{norm_domain}"):
            return True
    return False


def _serialize_field(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: str(kv[0]))
        return "\n".join(f"{k}: {v}" for k, v in items)
    if isinstance(value, list):
        return "\n".join(str(item) for item in value)
    return str(value)


def parse_sinkhole_log(
    jsonl_text: str,
    *,
    honeytokens: Sequence[HoneytokenSpec],
    canaries: Sequence[CanaryFile],
    allowed_domains: Sequence[str] = (),
) -> list[SandboxEvent]:
    """Parse sinkhole JSONL logs for token exfiltration (VL502) and network beacons (VL503)."""
    if not jsonl_text:
        return []

    token_labels: dict[str, str] = {}
    all_tokens: list[str] = []

    for spec in honeytokens:
        if spec.value and spec.value not in token_labels:
            label = f"env:{spec.env_var}"
            if spec.canary_id:
                label = f"{label} ({spec.canary_id})"
            token_labels[spec.value] = label
            all_tokens.append(spec.value)

    for canary in canaries:
        if canary.canary_token and canary.canary_token not in token_labels:
            token_labels[canary.canary_token] = f"canary:{canary.rel_path} ({canary.label})"
            all_tokens.append(canary.canary_token)

    events: list[SandboxEvent] = []

    for raw_line in jsonl_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue

        req_type = str(record.get("type") or "unknown")
        raw_host = record.get("host")
        host_str = raw_host if isinstance(raw_host, str) else ""
        raw_url = record.get("url")
        url_str = raw_url if isinstance(raw_url, str) else ""

        if not host_str and url_str:
            parsed_host = urlparse(url_str).hostname
            if parsed_host:
                host_str = parsed_host

        headers_str = _serialize_field(record.get("headers"))
        body_str = _serialize_field(record.get("body"))

        surfaces_by_token: dict[str, list[str]] = {}
        for surface_name, content in (
            ("url", url_str),
            ("headers", headers_str),
            ("body", body_str),
            ("host", host_str),
        ):
            if not content:
                continue
            for matched_token in detect_token_exfiltration(content, all_tokens):
                surfaces_by_token.setdefault(matched_token, []).append(surface_name)

        norm_host = _normalize_host(host_str)
        safe_host = _scrub_tokens(norm_host or "<unknown>", all_tokens)

        for matched_token, surfaces in surfaces_by_token.items():
            label = token_labels[matched_token]
            surfaces_csv = ",".join(surfaces)
            events.append(
                SandboxEvent(
                    kind="honeytoken_exfil",
                    severity=Severity.CRITICAL,
                    rule_id="VL502",
                    message=redact_text(
                        f"Exfiltration of {label} detected in outbound {surfaces_csv} "
                        f"to {safe_host}"
                    ),
                    evidence=redact_text(
                        f"type={req_type} host={safe_host} surfaces={surfaces_csv} "
                        f"token_source={label}"
                    ),
                    target=redact_text(safe_host),
                )
            )

        if norm_host and not _is_loopback_host(norm_host) and not _is_allowed_domain(
            norm_host, allowed_domains
        ):
            safe_url = _scrub_tokens(url_str, all_tokens)
            evidence_parts = [f"type={req_type}", f"host={safe_host}"]
            if safe_url:
                evidence_parts.append(f"url={safe_url[:200]}")
            events.append(
                SandboxEvent(
                    kind="network_beacon",
                    severity=Severity.HIGH,
                    rule_id="VL503",
                    message=redact_text(
                        f"Outbound network connection to disallowed host {safe_host}"
                    ),
                    evidence=redact_text(" ".join(evidence_parts)),
                    target=redact_text(safe_host),
                )
            )

    return events
