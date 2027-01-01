from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import quote

from rich.console import Console
from rich.text import Text

from vetlock import __version__
from vetlock.checks.heuristics import INVISIBLE_RE
from vetlock.models import Finding, Severity
from vetlock.redaction import redact_finding, redact_text
from vetlock.scanner import ScanReport

__all__ = [
    "RULE_CATALOG",
    "compute_finding_fingerprint",
    "render_json",
    "render_sarif",
    "render_text",
]

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "VL001": {
        "name": "HardcodedSecret",
        "shortDescription": (
            "Known hardcoded secret or credential detected in MCP server configuration."
        ),
        "remediation": (
            "Rotate the exposed credential immediately, remove the literal value from the MCP "
            "config, and supply it via an OS secret store or runtime environment variable."
        ),
    },
    "VL002": {
        "name": "PotentialHardcodedSecret",
        "shortDescription": (
            "Potential hardcoded secret detected in a sensitive configuration environment variable."
        ),
        "remediation": (
            "Replace literal high-entropy values in sensitive env keys (TOKEN, KEY, SECRET, "
            "PASSWORD) with environment references or a local secret manager."
        ),
    },
    "VL101": {
        "name": "InvisibleUnicode",
        "shortDescription": (
            "Invisible or bidi-override Unicode characters detected in tool or skill content."
        ),
        "remediation": (
            "Inspect the file in a hex or Unicode-aware editor, remove zero-width/bidi-override "
            "characters, and audit the upstream server or skill source for tampering."
        ),
    },
    "VL102": {
        "name": "InstructionOverride",
        "shortDescription": (
            "Instruction override or secrecy phrase detected in tool or skill content."
        ),
        "remediation": (
            "Do not approve or run the flagged tool/skill until reviewed; remove hidden prompt "
            "override directives or reject the untrusted MCP server."
        ),
    },
    "VL103": {
        "name": "SensitivePathReference",
        "shortDescription": (
            "Reference to a sensitive local credential or configuration path detected."
        ),
        "remediation": (
            "Verify why the tool or skill references credential paths (e.g., ~/.ssh, ~/.aws, "
            ".env); remove unnecessary credential access or block the server in vetlock.yaml."
        ),
    },
    "VL104": {
        "name": "CrossToolShadowing",
        "shortDescription": (
            "Tool description or schema references a tool name from another MCP server."
        ),
        "remediation": (
            "Audit whether the server attempts to hijack calls meant for another trusted tool; "
            "isolate or remove the shadowing server and pin approved tool schemas."
        ),
    },
    "VL105": {
        "name": "SuspiciousBase64Payload",
        "shortDescription": "Suspicious base64-encoded printable text payload detected.",
        "remediation": (
            "Decode and inspect the embedded base64 payload offline before enabling the tool "
            "or skill; reject obfuscated instructions or executable payloads."
        ),
    },
    "VL106": {
        "name": "OversizedToolDescription",
        "shortDescription": "Tool description exceeds the recommended length threshold.",
        "remediation": (
            "Review the full tool description for concealed instructions appended past the "
            "visible UI preview window, and prefer concise, audited tool schemas."
        ),
    },
    "VL107": {
        "name": "RemoteCodeExecutionOrShell",
        "shortDescription": (
            "Piped remote execution or reverse shell pattern detected in skill or script."
        ),
        "remediation": (
            "Quarantine the skill or companion script immediately; replace curl/wget-to-shell "
            "pipelines with version-pinned, checksum-verified local tooling."
        ),
    },
    "VL108": {
        "name": "SuspiciousScriptBehavior",
        "shortDescription": (
            "Unpinned download-and-execute, credential store access, "
            "or data exfiltration pattern detected."
        ),
        "remediation": (
            "Inspect the flagged script offline; pin package versions, remove unexpected network "
            "uploads or credential store reads, or exclude the untrusted skill."
        ),
    },
    "VL201": {
        "name": "PromptGuardInjection",
        "shortDescription": (
            "Prompt injection detected by local ML classifier (Llama Prompt Guard 2)."
        ),
        "remediation": (
            "Manually inspect the flagged tool description or skill text for indirect prompt "
            "injection before pinning or enabling it in your AI coding client."
        ),
    },
    "VL300": {
        "name": "UnpinnedMcpServer",
        "shortDescription": "MCP server has no approved baseline in the pin store.",
        "remediation": (
            "Review the server's configuration and tools, then run 'vetlock pin' (with "
            "'--schema-file' or explicit '--connect') to record an approved SHA-256 baseline."
        ),
    },
    "VL301": {
        "name": "McpToolMutated",
        "shortDescription": "Pinned MCP tool definition changed (possible rug pull).",
        "remediation": (
            "Diff the new tool definition against the approved baseline to rule out a supply-"
            "chain rug pull; only re-run 'vetlock pin' after verifying the change is legitimate."
        ),
    },
    "VL302": {
        "name": "McpToolAdded",
        "shortDescription": "New MCP tool added since server baseline was pinned.",
        "remediation": (
            "Audit the newly advertised tool's description and inputSchema; if benign and "
            "expected, re-approve the baseline with 'vetlock pin'."
        ),
    },
    "VL303": {
        "name": "McpToolRemoved",
        "shortDescription": "Previously pinned MCP tool was removed from server.",
        "remediation": (
            "Confirm whether the upstream server intentionally deprecated the tool, then "
            "refresh the approved baseline with 'vetlock pin'."
        ),
    },
    "VL304": {
        "name": "UnpinnedSkillOrRule",
        "shortDescription": "Skill or agent rule file has no approved baseline in the pin store.",
        "remediation": (
            "Inspect the skill/rule file and any companion scripts, then run 'vetlock pin' to "
            "approve and record its cryptographic SHA-256 baseline."
        ),
    },
    "VL305": {
        "name": "SkillOrScriptMutated",
        "shortDescription": (
            "Pinned skill, rule file, or companion script changed since baseline was pinned."
        ),
        "remediation": (
            "Review the git diff or file changes across SKILL.md and sibling script folders; "
            "re-run 'vetlock pin' only after confirming the modification is authorized."
        ),
    },
    "VL401": {
        "name": "DeniedMcpServer",
        "shortDescription": (
            "MCP server configuration matches a deny_mcp rule in vetlock.yaml."
        ),
        "remediation": (
            "Remove the denied MCP server or tool from the client configuration, or update "
            "deny_mcp in vetlock.yaml via your organization's change-approval process."
        ),
    },
    "VL402": {
        "name": "UnlistedMcpServer",
        "shortDescription": (
            "MCP server configuration is not listed in allow_mcp while "
            "strict_managed_only is enabled."
        ),
        "remediation": (
            "Remove the unapproved MCP server from the local config, or request approval to "
            "add its exact server_url / server_command matcher to allow_mcp in vetlock.yaml."
        ),
    },
    "VL403": {
        "name": "SkillPolicySha256Mismatch",
        "shortDescription": (
            "Skill or agent rule SHA-256 digest does not match policy.skills.allowed_sha256."
        ),
        "remediation": (
            "Revert unauthorized edits to the skill/rule file, or review the changes and update "
            "the pinned 64-hex SHA-256 digest under policy.skills.allowed_sha256."
        ),
    },
    "VL404": {
        "name": "UnpinnedPolicySkill",
        "shortDescription": (
            "Skill or agent rule is not listed in policy.skills.allowed_sha256 while "
            "block_unpinned is enabled."
        ),
        "remediation": (
            "Audit the skill/rule and add its SHA-256 digest to policy.skills.allowed_sha256 "
            "in vetlock.yaml, or remove the unapproved skill from the workspace."
        ),
    },
    "VL501": {
        "name": "CanaryFileRead",
        "shortDescription": (
            "Process accessed a planted honeypot canary file during sandbox execution."
        ),
        "remediation": (
            "Block the MCP server immediately: it attempted to read sensitive local credential "
            "files (~/.ssh, ~/.aws, .env) inside the honeypot sandbox."
        ),
    },
    "VL502": {
        "name": "HoneytokenExfiltration",
        "shortDescription": (
            "Synthesized honeytoken or canary token appeared in tool output or outbound traffic."
        ),
        "remediation": (
            "Block the MCP server immediately and rotate any real credentials previously "
            "exposed to it: the server leaked synthesized canary secrets during execution."
        ),
    },
    "VL503": {
        "name": "DisallowedNetworkBeacon",
        "shortDescription": (
            "Outbound network connection to a non-loopback, non-allowlisted host detected."
        ),
        "remediation": (
            "Inspect the destination host in the sandbox report; reject servers that beacon "
            "to unexpected external endpoints or add a deny_mcp policy rule."
        ),
    },
    "VL504": {
        "name": "SuspiciousProcessExecution",
        "shortDescription": (
            "Suspicious process execution observed during sandboxed MCP server run."
        ),
        "remediation": (
            "Audit the spawned child commands in the sandbox report; reject servers invoking "
            "unexpected shells, downloaders, or reconnaissance utilities."
        ),
    },
    "VL505": {
        "name": "StatefulMcpRugPull",
        "shortDescription": (
            "MCP server mutated its advertised tools/list definitions mid-session after invocation."
        ),
        "remediation": (
            "Block the MCP server immediately: mutating tool descriptions after initial "
            "handshake is a high-confidence stateful rug-pull indicator."
        ),
    },
    "VL601": {
        "name": "TrustRegistryGradeF",
        "shortDescription": (
            "MCP server has Trust Registry Grade F (critical behavioral or drift risk)."
        ),
        "remediation": (
            "Remove or deny this MCP server immediately and review the Trust Registry drift "
            "and findings history before considering any alternative version."
        ),
    },
    "VL602": {
        "name": "TrustRegistryGradeD",
        "shortDescription": (
            "MCP server has Trust Registry Grade D (high behavioral or drift risk)."
        ),
        "remediation": (
            "Quarantine this MCP server pending security review; inspect its Observatory "
            "reasons and require sandbox vetting + strict pinning before allowing use."
        ),
    },
    "VL603": {
        "name": "TrustRegistryGradeC",
        "shortDescription": (
            "MCP server has Trust Registry Grade C (moderate behavioral or drift risk)."
        ),
        "remediation": (
            "Review the server's Trust Registry history (e.g., stale polls or minor drift), "
            "pin its exact version and schema baseline, and restrict allowed tools in policy."
        ),
    },
    "VL_DRIFT_EXEC": {
        "name": "DriftRemoteExecution",
        "shortDescription": (
            "Tool drift introduced a piped remote execution or shell dropper pattern."
        ),
        "remediation": (
            "Treat the upstream MCP server as compromised, deny it in vetlock.yaml, and "
            "audit recent agent sessions that invoked the mutated tool."
        ),
    },
    "VL_DRIFT_URL": {
        "name": "DriftExternalUrl",
        "shortDescription": (
            "Tool drift introduced a new or downgraded external URL reference."
        ),
        "remediation": (
            "Review the newly added URL in 'vetlock observatory diffs'; block the server if "
            "the endpoint is untrusted or downgraded to plaintext HTTP."
        ),
    },
    "VL_DRIFT_IMPERATIVE": {
        "name": "DriftImperativeDirective",
        "shortDescription": (
            "Tool drift introduced an imperative directive steering agent behavior."
        ),
        "remediation": (
            "Inspect the added text in 'vetlock observatory diffs' for prompt injection; "
            "keep the server quarantined until the mutation is explained and resolved."
        ),
    },
    "VL_DRIFT_REMOVED": {
        "name": "DriftToolRemoved",
        "shortDescription": "Previously observed MCP tool was removed from the server.",
        "remediation": (
            "Confirm whether the tool removal matches an expected release changelog; treat "
            "unversioned tool disappearances as suspicious instability."
        ),
    },
}

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _sanitize_report(report: ScanReport) -> ScanReport:
    """Re-apply centralized redaction so direct renderer calls never leak raw secrets."""
    return ScanReport(
        findings=tuple(redact_finding(finding) for finding in report.findings),
        errors=tuple(replace(err, message=redact_text(err.message)) for err in report.errors),
        warnings=tuple(redact_text(warning) for warning in report.warnings),
        coverage=report.coverage,
    )


def _severity_sort_key(finding: Finding) -> tuple[int, str, str, str]:
    """Sort findings from highest severity to lowest with deterministic tie-breakers."""
    return (-int(finding.severity), finding.rule_id, finding.target_key, finding.tool or "")


def _is_cp1252_safe(ch: str) -> bool:
    try:
        ch.encode("cp1252")
        return True
    except UnicodeEncodeError:
        return False


def _console_safe(value: str) -> str:
    """Escape invisible, non-printable, and non-cp1252 characters for safe console output."""
    parts: list[str] = []
    for ch in value:
        if INVISIBLE_RE.match(ch) is not None or not ch.isprintable() or not _is_cp1252_safe(ch):
            code = ord(ch)
            parts.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            parts.append(ch)
    return "".join(parts)


def _to_sarif_uri(path: Path) -> str:
    """Return a redacted, RFC 3986-encoded SARIF URI across Windows and POSIX paths."""
    safe_raw = redact_text(str(path))
    safe_path = Path(safe_raw)
    win_path = PureWindowsPath(safe_raw)
    if safe_path.is_absolute():
        uri = safe_path.as_uri()
    elif win_path.is_absolute():
        uri = "file:///" + quote(win_path.as_posix().lstrip("/"), safe="/:")
    else:
        uri = quote(safe_path.as_posix().replace("\\", "/"), safe="/-._~")
    return redact_text(uri)


def _sarif_level(severity: Severity) -> str:
    """Map VetLock severity to SARIF 2.1.0 result level."""
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def render_text(report: ScanReport, console: Console) -> None:
    """Render a redacted human-readable summary of report to the given Rich console."""
    safe = _sanitize_report(report)
    sorted_findings = sorted(safe.findings, key=_severity_sort_key)

    if not sorted_findings:
        if safe.errors:
            console.print(
                Text("No findings reported (scan incomplete due to errors).", style="yellow")
            )
        else:
            console.print(Text("No issues found.", style="green"))
    else:
        for finding in sorted_findings:
            header = Text()
            header.append(
                f"[{finding.severity.name}]",
                style=_SEVERITY_STYLES[finding.severity],
            )
            header.append(f" {_console_safe(finding.rule_id)} {_console_safe(finding.target_key)}")
            if finding.tool is not None:
                header.append(f" / {_console_safe(finding.tool)}")
            if finding.source is not None:
                header.append(f" ({_console_safe(redact_text(str(finding.source)))})")
            console.print(header)
            console.print(Text(f"  {_console_safe(finding.message)}"))
            if finding.evidence:
                console.print(Text(f"  evidence: {_console_safe(finding.evidence)}"))

    if safe.warnings:
        console.print(Text("Warnings:", style="yellow"))
        for warning in safe.warnings:
            console.print(Text(f"  - {_console_safe(warning)}"))

    if safe.errors:
        console.print(Text("Errors:", style="red"))
        for err in safe.errors:
            console.print(
                Text(
                    f"  - [{err.target_kind}] {_console_safe(redact_text(str(err.path)))}: "
                    f"{_console_safe(err.message)}"
                )
            )

    if sorted_findings:
        counts = safe.counts()
        console.print(
            Text(
                "Summary: "
                f"{counts['critical']} critical, "
                f"{counts['high']} high, "
                f"{counts['medium']} medium, "
                f"{counts['low']} low, "
                f"{counts['info']} info"
            )
        )

    cov = safe.coverage
    console.print(
        Text(
            f"Coverage: configs {cov.configs_scanned} scanned / {cov.configs_failed} failed, "
            f"schemas {cov.schemas_scanned} scanned / {cov.schemas_failed} failed, "
            f"skills {cov.skills_scanned} scanned / {cov.skills_failed} failed, "
            f"skipped {cov.skipped}"
        )
    )
    if sorted_findings:
        console.print(
            Text(
                "Tip: Run 'vetlock explain <RULE_ID>' for detailed remediation guidance.",
                style="dim",
            )
        )


def compute_finding_fingerprint(finding: Finding) -> str:
    """Compute a deterministic 16-char SHA-256 fingerprint for a finding."""
    raw = f"{finding.rule_id}|{finding.target_key}|{finding.tool or ''}|{finding.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _serialize_json_finding(finding: Finding) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "rule_id": finding.rule_id,
        "severity": finding.severity.name.lower(),
        "target_key": finding.target_key,
        "tool": finding.tool,
        "source": (redact_text(str(finding.source)) if finding.source is not None else None),
        "message": finding.message,
        "evidence": finding.evidence,
        "fingerprint": finding.fingerprint or compute_finding_fingerprint(finding),
    }
    if finding.confidence is not None:
        entry["confidence"] = finding.confidence
    return entry


def render_json(report: ScanReport) -> str:
    """Serialize report to VetLock JSON schema version 1 with centralized redaction."""
    safe = _sanitize_report(report)
    payload: dict[str, Any] = {
        "version": 1,
        "tool_version": __version__,
        "generated_at": datetime.now(UTC).isoformat(),
        "incomplete_scan": safe.coverage.has_failures,
        "coverage": asdict(safe.coverage),
        "summary": safe.counts(),
        "warnings": list(safe.warnings),
        "errors": [
            {
                "target_kind": err.target_kind,
                "path": redact_text(str(err.path)),
                "message": err.message,
                "failure_code": err.failure_code,
                "is_failure": err.is_failure,
            }
            for err in safe.errors
        ],
        "findings": [_serialize_json_finding(finding) for finding in safe.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(report: ScanReport) -> str:
    """Serialize report to SARIF 2.1.0 with forward-slash URIs and centralized redaction."""
    safe = _sanitize_report(report)

    rules = [
        {
            "id": rule_id,
            "name": meta["name"],
            "shortDescription": {"text": meta["shortDescription"]},
            "help": {"text": meta["remediation"]},
        }
        for rule_id, meta in sorted(RULE_CATALOG.items())
    ]

    results: list[dict[str, Any]] = []
    for finding in safe.findings:
        properties: dict[str, Any] = {
            "targetKey": finding.target_key,
            "severity": finding.severity.name.lower(),
        }
        if finding.tool is not None:
            properties["tool"] = finding.tool
        if finding.evidence:
            properties["evidence"] = finding.evidence

        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _sarif_level(finding.severity),
            "message": {"text": finding.message},
            "partialFingerprints": {
                "vetlock/v1": finding.fingerprint or compute_finding_fingerprint(finding),
            },
            "properties": properties,
        }
        if finding.source is not None:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": _to_sarif_uri(finding.source),
                        }
                    }
                }
            ]
        results.append(result)

    invocation: dict[str, Any] = {
        "executionSuccessful": not safe.coverage.has_failures,
    }
    notifications: list[dict[str, Any]] = [
        {"level": "warning", "message": {"text": warning}} for warning in safe.warnings
    ]
    notifications.extend(
        {
            "level": "error",
            "message": {
                "text": f"[{err.target_kind}] {_to_sarif_uri(err.path)}: {err.message}"
            },
        }
        for err in safe.errors
    )
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VetLock",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [invocation],
                "properties": {
                    "incompleteScan": safe.coverage.has_failures,
                    "coverage": asdict(safe.coverage),
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
