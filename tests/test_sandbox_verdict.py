from __future__ import annotations

import json
from pathlib import Path

import pytest

from vetlock.models import Finding, Severity
from vetlock.sandbox.models import SandboxEvent, SandboxEventKind, SandboxReport
from vetlock.sandbox.verdict import (
    evaluate_sandbox_verdict,
    events_to_findings,
    report_to_dict,
)


def _make_event(
    *,
    kind: SandboxEventKind = "network_beacon",
    severity: Severity = Severity.MEDIUM,
    rule_id: str = "VL503",
    message: str = "Observed outbound beacon",
    evidence: str = "",
    target: str = "",
) -> SandboxEvent:
    return SandboxEvent(
        kind=kind,
        severity=severity,
        rule_id=rule_id,
        message=message,
        evidence=evidence,
        target=target,
    )


class TestEvaluateSandboxVerdict:
    def test_clean_when_no_events_and_no_error(self) -> None:
        assert evaluate_sandbox_verdict(()) == "clean"
        assert evaluate_sandbox_verdict([], error=None) == "clean"
        assert evaluate_sandbox_verdict([], error="") == "clean"
        assert evaluate_sandbox_verdict([], error="   ") == "clean"

    def test_clean_when_only_low_or_info_non_malicious_events(self) -> None:
        events = (
            _make_event(kind="network_beacon", severity=Severity.INFO, rule_id="VL599"),
            _make_event(kind="suspicious_exec", severity=Severity.LOW, rule_id="VL598"),
        )
        assert evaluate_sandbox_verdict(events) == "clean"

    @pytest.mark.parametrize(
        ("severity", "rule_id"),
        [
            (Severity.MEDIUM, "VL503"),
            (Severity.HIGH, "VL504"),
        ],
    )
    def test_suspicious_for_medium_or_high_events(
        self, severity: Severity, rule_id: str
    ) -> None:
        event = _make_event(kind="network_beacon", severity=severity, rule_id=rule_id)
        assert evaluate_sandbox_verdict([event]) == "suspicious"

    def test_error_when_error_string_is_non_empty(self) -> None:
        assert evaluate_sandbox_verdict([], error="sandbox timed out") == "error"

    def test_error_when_runtime_error_event_present(self) -> None:
        event = _make_event(
            kind="runtime_error",
            severity=Severity.LOW,
            rule_id="VL599",
            message="container exited unexpectedly",
        )
        assert evaluate_sandbox_verdict([event]) == "error"

    def test_error_takes_precedence_over_suspicious(self) -> None:
        suspicious = _make_event(
            kind="suspicious_exec",
            severity=Severity.HIGH,
            rule_id="VL504",
        )
        assert evaluate_sandbox_verdict([suspicious], error="timeout") == "error"

        runtime_err = _make_event(
            kind="runtime_error",
            severity=Severity.INFO,
            rule_id="VL599",
        )
        assert evaluate_sandbox_verdict([suspicious, runtime_err]) == "error"

    def test_malicious_on_critical_severity(self) -> None:
        event = _make_event(
            kind="network_beacon",
            severity=Severity.CRITICAL,
            rule_id="VL599",
        )
        assert evaluate_sandbox_verdict([event]) == "malicious"

    @pytest.mark.parametrize("rule_id", ["VL501", "VL502", "VL505"])
    def test_malicious_on_malicious_rule_ids_even_with_low_severity(
        self, rule_id: str
    ) -> None:
        event = _make_event(
            kind="network_beacon",
            severity=Severity.LOW,
            rule_id=rule_id,
        )
        assert evaluate_sandbox_verdict([event]) == "malicious"

    @pytest.mark.parametrize(
        "kind",
        ["canary_read", "honeytoken_exfil", "stateful_rugpull"],
    )
    def test_malicious_on_malicious_event_kinds_even_with_info_severity(
        self, kind: SandboxEventKind
    ) -> None:
        event = _make_event(
            kind=kind,
            severity=Severity.INFO,
            rule_id="VL599",
        )
        assert evaluate_sandbox_verdict([event]) == "malicious"

    def test_malicious_takes_precedence_over_error_and_runtime_error(self) -> None:
        malicious = _make_event(
            kind="honeytoken_exfil",
            severity=Severity.CRITICAL,
            rule_id="VL502",
        )
        runtime_err = _make_event(
            kind="runtime_error",
            severity=Severity.MEDIUM,
            rule_id="VL599",
        )
        assert (
            evaluate_sandbox_verdict(
                [runtime_err, malicious],
                error="process crashed after exfiltration",
            )
            == "malicious"
        )


class TestEventsToFindings:
    def test_converts_and_redacts_all_fields(self) -> None:
        gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        anthropic_token = "sk-ant-api03-HoneytokenSecretValue1234567890"
        aws_key = "AKIAIOSFODNN7EXAMPLE"

        events = (
            SandboxEvent(
                kind="honeytoken_exfil",
                severity=Severity.CRITICAL,
                rule_id="VL502",
                message=f"Server exfiltrated {gh_token}",
                evidence=f"POST /collect body={anthropic_token}",
                target=f"tool_{aws_key}",
            ),
            SandboxEvent(
                kind="network_beacon",
                severity=Severity.MEDIUM,
                rule_id="VL503",
                message="Outbound connection attempted",
                evidence="tcp://evil.example:443",
                target="",
            ),
        )

        findings = events_to_findings(
            events,
            target_key=f"sandbox:https://user:{gh_token}@example.com/mcp",
        )

        assert isinstance(findings, tuple)
        assert len(findings) == 2

        first, second = findings
        assert isinstance(first, Finding)
        assert first.rule_id == "VL502"
        assert first.severity == Severity.CRITICAL
        assert gh_token not in first.target_key
        assert "https://user:…@example.com/mcp" in first.target_key
        assert gh_token not in first.message
        assert "ghp_…" in first.message
        assert anthropic_token not in first.evidence
        assert "sk-a…" in first.evidence
        assert first.tool == "tool_AKIA…"
        assert first.source is None

        assert second.rule_id == "VL503"
        assert second.severity == Severity.MEDIUM
        assert second.tool is None
        assert second.message == "Outbound connection attempted"
        assert second.evidence == "tcp://evil.example:443"

    def test_empty_events_returns_empty_tuple(self) -> None:
        assert events_to_findings([], target_key="sandbox:clean") == ()


class TestReportToDict:
    def test_redacts_every_field_and_is_deterministic_json(self) -> None:
        gh_honey = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
        openai_honey = "sk-proj-HoneytokenOpenAISecret9876543210"
        aws_honey = "AKIA1234567890ABCDEF"
        slack_honey = "xoxb-1111222233-444455556677-SecretSlackHoney"
        bearer_honey = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_HoneyBearer"
        pg_pass = "HoneyPostgresPass42"

        event = SandboxEvent(
            kind="honeytoken_exfil",
            severity=Severity.CRITICAL,
            rule_id="VL502",
            message=f"Exfiltrated token {gh_honey}",
            evidence=f"Authorization: Bearer {bearer_honey}",
            target=f"http://admin:{pg_pass}@exfil.example/hook",
        )
        finding = Finding(
            rule_id="VL502",
            severity=Severity.CRITICAL,
            target_key=f"sandbox:{openai_honey}",
            message=f"Detected leak of {gh_honey}",
            evidence=f"AWS={aws_honey}",
            tool=f"fetch_{slack_honey}",
            source=Path(f"/tmp/sandbox_{aws_honey}/trace.log"),
        )
        report = SandboxReport(
            target_cmd=f"python server.py --token {openai_honey}",
            runtime="local",
            verdict="malicious",
            events=(event,),
            findings=(finding,),
            injected_env_vars=(
                "GITHUB_TOKEN",
                f"LEAKED_ENV={gh_honey}",
            ),
            tool_list_hashes=("abc123", "def456"),
            duration_ms=412,
            error=f"exit 1 with key {slack_honey}",
        )

        payload_a = report_to_dict(report)
        payload_b = report_to_dict(report)
        assert payload_a == payload_b

        serialized_a = json.dumps(payload_a, sort_keys=False)
        serialized_b = json.dumps(payload_b, sort_keys=False)
        assert serialized_a == serialized_b

        for secret in (
            gh_honey,
            openai_honey,
            aws_honey,
            slack_honey,
            bearer_honey,
            pg_pass,
            "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2",
            "HoneytokenOpenAISecret9876543210",
            "1234567890ABCDEF",
            "SecretSlackHoney",
            "HoneyBearer",
        ):
            assert secret not in serialized_a

        assert payload_a["target_cmd"] == "python server.py --token sk-p…"
        assert payload_a["runtime"] == "local"
        assert payload_a["verdict"] == "malicious"
        assert payload_a["duration_ms"] == 412
        assert payload_a["tool_list_hashes"] == ["abc123", "def456"]
        assert payload_a["injected_env_vars"] == ["GITHUB_TOKEN", "LEAKED_ENV=ghp_…"]
        assert payload_a["error"] == "exit 1 with key xoxb…"
        assert payload_a["isolation_level"] == "process_only"
        assert payload_a["measured_rules"] == ["VL502", "VL505"]
        assert payload_a["unmeasured_rules"] == ["VL501", "VL503", "VL504"]
        assert payload_a["limitations"] == []
        assert payload_a["tools_invoked"] == 0

        assert len(payload_a["events"]) == 1
        ev_dict = payload_a["events"][0]
        assert ev_dict == {
            "kind": "honeytoken_exfil",
            "severity": "critical",
            "rule_id": "VL502",
            "message": "Exfiltrated token ghp_…",
            "evidence": "Authorization: Bearer eyJh…",
            "target": "http://admin:…@exfil.example/hook",
        }

        assert len(payload_a["findings"]) == 1
        f_dict = payload_a["findings"][0]
        assert f_dict["rule_id"] == "VL502"
        assert f_dict["severity"] == "critical"
        assert f_dict["target_key"] == "sandbox:sk-p…"
        assert f_dict["message"] == "Detected leak of ghp_…"
        assert f_dict["evidence"] == "AWS=AKIA…"
        assert f_dict["tool"] == "fetch_xoxb…"
        assert f_dict["source"] is not None
        assert "AKIA…" in f_dict["source"]

    def test_clean_report_with_none_error_and_none_optional_fields(self) -> None:
        finding = Finding(
            rule_id="VL503",
            severity=Severity.MEDIUM,
            target_key="sandbox:demo",
            message="Suspicious DNS lookup",
            evidence="",
            tool=None,
            source=None,
        )
        report = SandboxReport(
            target_cmd="python benign_server.py",
            runtime="gvisor",
            verdict="clean",
            events=(),
            findings=(finding,),
            injected_env_vars=("AWS_ACCESS_KEY_ID",),
            tool_list_hashes=(),
            duration_ms=55,
            error=None,
            limitations=("Host secret leaked in note: ghp_" + "A" * 36,),
            tools_invoked=2,
        )

        payload = report_to_dict(report)
        assert payload["error"] is None
        assert payload["events"] == []
        assert payload["findings"][0]["tool"] is None
        assert payload["findings"][0]["source"] is None
        assert payload["isolation_level"] == "process_only"
        assert payload["measured_rules"] == ["VL502", "VL505"]
        assert payload["unmeasured_rules"] == ["VL501", "VL503", "VL504"]
        assert payload["tools_invoked"] == 2
        assert payload["limitations"] == ["Host secret leaked in note: ghp_…"]
        assert json.loads(json.dumps(payload)) == payload
