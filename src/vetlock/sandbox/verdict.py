from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from vetlock.models import Finding, Severity
from vetlock.redaction import redact_text
from vetlock.sandbox.models import SandboxEvent, SandboxReport, SandboxVerdict

__all__ = [
    "evaluate_sandbox_verdict",
    "events_to_findings",
    "report_to_dict",
]

_MALICIOUS_RULE_IDS: frozenset[str] = frozenset({"VL501", "VL502", "VL505"})
_MALICIOUS_EVENT_KINDS: frozenset[str] = frozenset(
    {"canary_read", "honeytoken_exfil", "stateful_rugpull"}
)


def _is_malicious_event(event: SandboxEvent) -> bool:
    """Return True if a single sandbox event mandates a malicious verdict."""
    return (
        event.severity >= Severity.CRITICAL
        or event.rule_id in _MALICIOUS_RULE_IDS
        or event.kind in _MALICIOUS_EVENT_KINDS
    )


def evaluate_sandbox_verdict(
    events: Sequence[SandboxEvent],
    *,
    error: str | None = None,
) -> SandboxVerdict:
    """Compute the overall sandbox verdict from behavioral events and optional runtime error.

    Precedence:
    1. ``"malicious"`` if any event has ``Severity.CRITICAL``, a malicious rule ID
       (``VL501``, ``VL502``, ``VL505``), or a malicious kind (``canary_read``,
       ``honeytoken_exfil``, ``stateful_rugpull``). Takes precedence even if ``error`` is set.
    2. ``"error"`` if ``error`` is non-empty or any event has ``kind == "runtime_error"``.
    3. ``"suspicious"`` if any event has ``severity >= Severity.MEDIUM``.
    4. ``"clean"`` otherwise.
    """
    if any(_is_malicious_event(event) for event in events):
        return "malicious"

    if (error is not None and bool(error.strip())) or any(
        event.kind == "runtime_error" for event in events
    ):
        return "error"

    if any(event.severity >= Severity.MEDIUM for event in events):
        return "suspicious"

    return "clean"


def events_to_findings(
    events: Sequence[SandboxEvent],
    *,
    target_key: str,
) -> tuple[Finding, ...]:
    """Convert sandbox behavioral events into redacted VetLock findings."""
    safe_target_key = redact_text(target_key)
    return tuple(
        Finding(
            rule_id=event.rule_id,
            severity=event.severity,
            target_key=safe_target_key,
            message=redact_text(event.message),
            evidence=redact_text(event.evidence),
            tool=redact_text(event.target) if event.target else None,
        )
        for event in events
    )


def report_to_dict(report: SandboxReport) -> dict[str, Any]:
    """Serialize a SandboxReport into a deterministic, redacted, JSON-serializable dict."""
    return {
        "target_cmd": redact_text(report.target_cmd),
        "runtime": report.runtime,
        "verdict": report.verdict,
        "events": [
            {
                "kind": event.kind,
                "severity": event.severity.name.lower(),
                "rule_id": event.rule_id,
                "message": redact_text(event.message),
                "evidence": redact_text(event.evidence),
                "target": redact_text(event.target),
            }
            for event in report.events
        ],
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.name.lower(),
                "target_key": redact_text(finding.target_key),
                "tool": redact_text(finding.tool) if finding.tool is not None else None,
                "source": (
                    redact_text(str(finding.source)) if finding.source is not None else None
                ),
                "message": redact_text(finding.message),
                "evidence": redact_text(finding.evidence),
            }
            for finding in report.findings
        ],
        "injected_env_vars": [redact_text(var) for var in report.injected_env_vars],
        "tool_list_hashes": [redact_text(h) for h in report.tool_list_hashes],
        "duration_ms": report.duration_ms,
        "error": redact_text(report.error) if report.error is not None else None,
        "isolation_level": report.isolation_level,
        "measured_rules": list(report.measured_rules),
        "unmeasured_rules": list(report.unmeasured_rules),
        "limitations": [redact_text(item) for item in report.limitations],
        "tools_invoked": report.tools_invoked,
    }
