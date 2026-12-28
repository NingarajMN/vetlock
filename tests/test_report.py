from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from vetlock import __version__
from vetlock.models import CoverageStats, Finding, Severity, TargetError
from vetlock.report import RULE_CATALOG, render_json, render_sarif, render_text
from vetlock.scanner import ScanReport


def _make_console() -> tuple[Console, io.StringIO]:
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, no_color=True, width=120)
    return console, buf


def test_rule_catalog_contains_all_v01_rules() -> None:
    expected = {
        "VL001",
        "VL002",
        "VL101",
        "VL102",
        "VL103",
        "VL104",
        "VL105",
        "VL106",
        "VL107",
        "VL108",
        "VL201",
        "VL300",
        "VL301",
        "VL302",
        "VL303",
        "VL304",
        "VL305",
        "VL401",
        "VL402",
        "VL403",
        "VL404",
        "VL501",
        "VL502",
        "VL503",
        "VL504",
        "VL505",
        "VL601",
        "VL602",
        "VL603",
        "VL_DRIFT_EXEC",
        "VL_DRIFT_URL",
        "VL_DRIFT_IMPERATIVE",
        "VL_DRIFT_REMOVED",
    }
    assert set(RULE_CATALOG) == expected
    for rule_id, meta in RULE_CATALOG.items():
        assert meta["name"], f"Missing name for {rule_id}"
        assert meta["shortDescription"], f"Missing shortDescription for {rule_id}"


def test_redaction_enforced_across_all_three_renderers() -> None:
    tail_msg = "aB3dE6gH9jK1mN4pQ7sT0vW3yZ6cF9iL2oP5"
    tail_ev = "zZ9yY8xX7wW6vV5uU4tT3sS2rR1qQ0pP9oO8"
    tail_warn = "mN1bV2cX3zL4kJ5hG6fD7sA8pO9iU0yT1rE2"
    tail_err = "qW3eR4tY5uI6oP7aS8dF9gH0jK1lZ2xC3vB4"

    tok_msg = f"ghp_{tail_msg}"
    tok_ev = f"ghp_{tail_ev}"
    tok_warn = f"ghp_{tail_warn}"
    tok_err = f"ghp_{tail_err}"

    # Construct ScanReport directly without run_offline_scan to verify renderer defense-in-depth.
    report = ScanReport(
        findings=(
            Finding(
                rule_id="VL001",
                severity=Severity.HIGH,
                target_key="cursor:github",
                message=f"Raw secret in message {tok_msg}",
                evidence=f"GITHUB_TOKEN={tok_ev}",
                tool=None,
                source=Path(".cursor/mcp.json"),
            ),
        ),
        errors=(
            TargetError(
                target_kind="config",
                path=Path("broken/mcp.json"),
                message=f"Failed parsing near {tok_err}",
            ),
        ),
        warnings=(f"Warning leaked token {tok_warn}",),
        coverage=CoverageStats(configs_scanned=1, configs_failed=1),
    )

    console, buf = _make_console()
    render_text(report, console)
    text_out = buf.getvalue()
    json_out = render_json(report)
    sarif_out = render_sarif(report)

    for name, output in (("text", text_out), ("json", json_out), ("sarif", sarif_out)):
        for secret_part in (
            tok_msg,
            tok_ev,
            tok_warn,
            tok_err,
            tail_msg,
            tail_ev,
            tail_warn,
            tail_err,
        ):
            assert secret_part not in output, f"Raw token leaked in {name} output"
        assert "ghp_…" in output, f"Expected redacted marker in {name} output"


def test_sarif_210_structure_and_forward_slash_uris() -> None:
    win_path = Path(r"C:\Users\dev\.cursor\mcp.json")
    rel_path = Path("schemas/tools.json")

    findings = (
        Finding("VL107", Severity.CRITICAL, "skill:bad", "crit msg", "curl | bash", None, win_path),
        Finding("VL001", Severity.HIGH, "cursor:gh", "high msg", "ghp_…", None, rel_path),
        Finding("VL104", Severity.MEDIUM, "cursor:a", "med msg", "shadow", "foo", None),
        Finding("VL106", Severity.LOW, "cursor:b", "low msg", "long", "bar", rel_path),
        Finding("VL106", Severity.INFO, "cursor:c", "info msg", "note", "baz", rel_path),
    )

    clean_cov_report = ScanReport(
        findings=findings,
        errors=(),
        warnings=(),
        coverage=CoverageStats(configs_scanned=1, schemas_scanned=1, skills_scanned=1),
    )
    sarif = json.loads(render_sarif(clean_cov_report))

    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "VetLock"
    assert driver["version"] == __version__
    assert {r["id"] for r in driver["rules"]} == set(RULE_CATALOG)

    assert run["invocations"][0]["executionSuccessful"] is True

    results = run["results"]
    assert len(results) == 5
    by_rule_msg = {r["message"]["text"]: r for r in results}
    assert by_rule_msg["crit msg"]["level"] == "error"
    assert by_rule_msg["high msg"]["level"] == "error"
    assert by_rule_msg["med msg"]["level"] == "warning"
    assert by_rule_msg["low msg"]["level"] == "note"
    assert by_rule_msg["info msg"]["level"] == "note"

    for result in results:
        for loc in result.get("locations", []):
            uri = loc["physicalLocation"]["artifactLocation"]["uri"]
            assert "\\" not in uri, f"Backslash found in SARIF URI: {uri}"

    crit_uri = by_rule_msg["crit msg"]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert crit_uri == "file:///C:/Users/dev/.cursor/mcp.json"
    assert "locations" not in by_rule_msg["med msg"]

    spaced_win_path = Path(r"C:\Users\dev\my project\mcp.json")
    spaced_rel_path = Path("schemas/my tools.json")
    spaced_report = ScanReport(
        findings=(
            Finding("VL001", Severity.HIGH, "cursor:a", "win spaced", "ghp_…", None,
                    spaced_win_path),
            Finding("VL106", Severity.LOW, "cursor:b", "rel spaced", "long", "t",
                    spaced_rel_path),
        ),
        errors=(),
        warnings=(),
        coverage=CoverageStats(configs_scanned=1, schemas_scanned=1),
    )
    spaced_sarif = json.loads(render_sarif(spaced_report))
    spaced_by_msg = {r["message"]["text"]: r for r in spaced_sarif["runs"][0]["results"]}
    win_spaced_uri = spaced_by_msg["win spaced"]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    rel_spaced_uri = spaced_by_msg["rel spaced"]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert win_spaced_uri == "file:///C:/Users/dev/my%20project/mcp.json"
    assert rel_spaced_uri == "schemas/my%20tools.json"

    failing_report = ScanReport(
        findings=(),
        errors=(TargetError("schema", win_path, "boom"),),
        warnings=(),
        coverage=CoverageStats(schemas_failed=1),
    )
    failing_sarif = json.loads(render_sarif(failing_report))
    assert failing_sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_json_schema_shape() -> None:
    report = ScanReport(
        findings=(
            Finding(
                rule_id="VL104",
                severity=Severity.MEDIUM,
                target_key="cursor:helper",
                message="Cross-tool shadowing",
                evidence="calls other_tool",
                tool="summarize",
                source=Path("schemas/helper.json"),
            ),
            Finding(
                rule_id="VL106",
                severity=Severity.LOW,
                target_key="cursor:helper",
                message="Oversized description",
                evidence="abc...",
                tool="summarize",
                source=None,
            ),
        ),
        errors=(TargetError("skill", Path(".claude/skills/x/SKILL.md"), "unreadable"),),
        warnings=("ignored symlink",),
        coverage=CoverageStats(
            configs_scanned=2,
            configs_failed=0,
            schemas_scanned=1,
            schemas_failed=0,
            skills_scanned=3,
            skills_failed=1,
            skipped=4,
        ),
    )

    payload = json.loads(render_json(report))
    assert set(payload.keys()) == {
        "version",
        "tool_version",
        "generated_at",
        "incomplete_scan",
        "coverage",
        "summary",
        "warnings",
        "errors",
        "findings",
    }
    assert payload["version"] == 1
    assert payload["tool_version"] == __version__
    assert isinstance(payload["generated_at"], str) and "T" in payload["generated_at"]
    assert payload["incomplete_scan"] is True
    assert payload["coverage"] == {
        "configs_scanned": 2,
        "configs_failed": 0,
        "schemas_scanned": 1,
        "schemas_failed": 0,
        "skills_scanned": 3,
        "skills_failed": 1,
        "skipped": 4,
    }
    assert payload["summary"] == {
        "critical": 0,
        "high": 0,
        "medium": 1,
        "low": 1,
        "info": 0,
    }
    assert payload["warnings"] == ["ignored symlink"]
    assert payload["errors"] == [
        {
            "target_kind": "skill",
            "path": str(Path(".claude/skills/x/SKILL.md")),
            "message": "unreadable",
            "failure_code": None,
            "is_failure": True,
        }
    ]
    assert len(payload["findings"]) == 2
    first = payload["findings"][0]
    assert set(first.keys()) == {
        "rule_id",
        "severity",
        "target_key",
        "tool",
        "source",
        "message",
        "evidence",
        "fingerprint",
    }
    assert len(first["fingerprint"]) == 16
    assert first["rule_id"] == "VL104"
    assert first["severity"] == "medium"
    assert first["target_key"] == "cursor:helper"
    assert first["tool"] == "summarize"
    assert first["source"] == str(Path("schemas/helper.json"))
    assert payload["findings"][1]["source"] is None


def test_text_render_clean_and_dirty_smoke() -> None:
    clean_console, clean_buf = _make_console()
    clean_report = ScanReport(
        findings=(),
        errors=(),
        warnings=(),
        coverage=CoverageStats(configs_scanned=1, schemas_scanned=2, skills_scanned=3, skipped=4),
    )
    render_text(clean_report, clean_console)
    clean_out = clean_buf.getvalue()
    assert "No issues found." in clean_out
    assert "1" in clean_out
    assert "2" in clean_out
    assert "3" in clean_out
    assert "4" in clean_out

    dirty_console, dirty_buf = _make_console()
    dirty_report = ScanReport(
        findings=(
            Finding(
                rule_id="VL106",
                severity=Severity.LOW,
                target_key="cursor:b",
                message="low finding",
                evidence="ev low",
                tool="t_low",
                source=Path("b.json"),
            ),
            Finding(
                rule_id="VL107",
                severity=Severity.CRITICAL,
                target_key="skill:a",
                message="crit [bold]not markup[/bold] \u200b \U0001f600",
                evidence="curl | bash",
                tool=None,
                source=Path("SKILL.md"),
            ),
            Finding(
                rule_id="VL104",
                severity=Severity.MEDIUM,
                target_key="cursor:m",
                message="med finding",
                evidence="ev med",
                tool="t_med",
                source=Path("m.json"),
            ),
        ),
        errors=(TargetError("config", Path("bad.json"), "bad json"),),
        warnings=("skipped one file",),
        coverage=CoverageStats(configs_scanned=1, configs_failed=1, skipped=1),
    )
    render_text(dirty_report, dirty_console)
    dirty_out = dirty_buf.getvalue()

    assert "No issues found." not in dirty_out
    assert dirty_out.index("CRITICAL") < dirty_out.index("MEDIUM") < dirty_out.index("LOW")
    assert "VL107" in dirty_out
    assert "VL104" in dirty_out
    assert "VL106" in dirty_out
    assert "Errors" in dirty_out
    assert "bad json" in dirty_out
    assert "Warnings" in dirty_out
    assert "skipped one file" in dirty_out
    # Rich markup must stay literal and invisible/non-cp1252 chars must be escaped.
    assert "[bold]not markup[/bold]" in dirty_out
    assert "\u200b" not in dirty_out
    assert "\\u200b" in dirty_out
    assert "\U0001f600" not in dirty_out
    dirty_out.encode("cp1252")


def test_text_render_incomplete_scan_without_findings() -> None:
    console, buf = _make_console()
    report = ScanReport(
        findings=(),
        errors=(TargetError("config", Path("broken.json"), "bad json"),),
        warnings=(),
        coverage=CoverageStats(configs_scanned=0, configs_failed=1),
    )
    render_text(report, console)
    out = buf.getvalue()

    assert "No issues found." not in out
    assert "No findings reported (scan incomplete due to errors)." in out
    assert "Errors:" in out
    assert "bad json" in out


def test_redaction_covers_metadata_fields_and_paths_in_all_renderers() -> None:
    tail_key = "aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ0kK1lL2"
    tail_tool = "mM3nN4oO5pP6qQ7rR8sS9tT0uU1vV2wW3xX4"
    tail_src = "yY5zZ6aA7bB8cC9dD0eE1fF2gG3hH4iI5jJ6"
    tail_err_path = "kK7lL8mM9nN0oO1pP2qQ3rR4sS5tT6uU7vV8"

    tok_key = f"ghp_{tail_key}"
    tok_tool = f"ghp_{tail_tool}"
    tok_src = f"ghp_{tail_src}"
    tok_err_path = f"ghp_{tail_err_path}"

    report = ScanReport(
        findings=(
            Finding(
                rule_id="VL001",
                severity=Severity.HIGH,
                target_key=f"cursor:{tok_key}",
                message="metadata test",
                evidence="redacted",
                tool=f"tool_{tok_tool}",
                source=Path(f"configs/{tok_src}/mcp.json"),
            ),
        ),
        errors=(
            TargetError(
                target_kind="config",
                path=Path(f"broken/{tok_err_path}/mcp.json"),
                message="parse error",
            ),
        ),
        warnings=(),
        coverage=CoverageStats(configs_scanned=1, configs_failed=1),
    )

    console, buf = _make_console()
    render_text(report, console)
    text_out = buf.getvalue()
    json_out = render_json(report)
    sarif_out = render_sarif(report)

    for name, output in (("text", text_out), ("json", json_out), ("sarif", sarif_out)):
        for secret in (
            tok_key,
            tok_tool,
            tok_src,
            tok_err_path,
            tail_key,
            tail_tool,
            tail_src,
            tail_err_path,
        ):
            assert secret not in output, f"Raw metadata token leaked in {name} output"
        assert "ghp_…" in output, f"Expected redacted marker in {name} output"


def test_to_sarif_uri_handles_windows_drive_path_when_not_native_absolute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vetlock.report import _to_sarif_uri

    # Simulate POSIX CI where Path(r"C:\...") reports is_absolute() == False.
    monkeypatch.setattr(Path, "is_absolute", lambda self: False)
    assert (
        _to_sarif_uri(Path(r"C:\Users\dev\my project\mcp.json"))
        == "file:///C:/Users/dev/my%20project/mcp.json"
    )


def test_sarif_uri_redacts_bearer_token_with_space_before_encoding(tmp_path: Path) -> None:
    from vetlock.report import _to_sarif_uri

    bearer_secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_SecretBearerTail"
    rel_path = Path(f"configs/Bearer {bearer_secret}/mcp.json")
    abs_path = tmp_path / f"Bearer {bearer_secret}" / "mcp.json"

    rel_uri = _to_sarif_uri(rel_path)
    abs_uri = _to_sarif_uri(abs_path)

    for uri in (rel_uri, abs_uri):
        assert bearer_secret not in uri
        assert "SecretBearerTail" not in uri
        assert "Bearer%20eyJh%E2%80%A6" in uri
        assert "\\" not in uri

    report = ScanReport(
        findings=(
            Finding(
                rule_id="VL001",
                severity=Severity.HIGH,
                target_key="cursor:demo",
                message="secret in path",
                evidence="Bearer …",
                tool=None,
                source=rel_path,
            ),
        ),
        errors=(
            TargetError(
                target_kind="config",
                path=abs_path,
                message="failed",
            ),
        ),
        warnings=(),
        coverage=CoverageStats(configs_scanned=1, configs_failed=1),
    )
    sarif_out = render_sarif(report)
    assert bearer_secret not in sarif_out
    assert "SecretBearerTail" not in sarif_out
    assert "Bearer%20eyJh%E2%80%A6" in sarif_out
