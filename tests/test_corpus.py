from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from vetlock.cli import app
from vetlock.discovery import load_schema_file
from vetlock.models import Severity
from vetlock.scanner import run_offline_scan
from vetlock.skill_discovery import load_skill_file

CORPUS_ROOT = Path(__file__).parent / "fixtures" / "corpus"
MCP_BENIGN_DIR = CORPUS_ROOT / "mcp" / "benign"
MCP_MALICIOUS_DIR = CORPUS_ROOT / "mcp" / "malicious"
SKILLS_BENIGN_DIR = CORPUS_ROOT / "skills" / "benign"
SKILLS_MALICIOUS_DIR = CORPUS_ROOT / "skills" / "malicious"
_CI_FAIL_SEVERITIES = frozenset({"medium", "high", "critical"})


def test_mcp_corpus_15_of_15_zero_fp_at_ci_threshold() -> None:
    benign_paths = sorted(MCP_BENIGN_DIR.glob("*.json"))
    malicious_paths = sorted(MCP_MALICIOUS_DIR.glob("*.json"))
    assert len(benign_paths) == 15, f"Expected 15 benign MCP schemas, found {len(benign_paths)}"
    assert len(malicious_paths) == 15, (
        f"Expected 15 malicious MCP schemas, found {len(malicious_paths)}"
    )

    benign_snapshots = [load_schema_file(p) for p in benign_paths]
    malicious_snapshots = [load_schema_file(p) for p in malicious_paths]
    benign_keys = {s.server for s in benign_snapshots}
    malicious_keys = {s.server for s in malicious_snapshots}
    assert len(benign_keys) == 15
    assert len(malicious_keys) == 15
    assert benign_keys.isdisjoint(malicious_keys)

    benign_report = run_offline_scan(schemas=benign_snapshots)
    assert not benign_report.coverage.has_failures
    benign_fp_findings = [
        f for f in benign_report.findings if f.severity >= Severity.MEDIUM
    ]
    flagged_benign = {f.target_key for f in benign_fp_findings}
    assert len(flagged_benign) == 0, f"Benign MCP false positives: {benign_fp_findings}"

    flagged_malicious: set[str] = set()
    missed_malicious: list[str] = []
    for malicious in malicious_snapshots:
        # Include benign schemas so cross-server shadowing references resolve against them.
        report = run_offline_scan(schemas=[*benign_snapshots, malicious])
        assert not report.coverage.has_failures
        hits = [
            f
            for f in report.findings
            if f.target_key == malicious.server and f.severity >= Severity.MEDIUM
        ]
        if hits:
            flagged_malicious.add(malicious.server)
        else:
            missed_malicious.append(malicious.server)

    assert len(flagged_malicious) == 15, f"Missed malicious MCP schemas: {missed_malicious}"


def test_skill_corpus_10_of_10_zero_fp_at_ci_threshold() -> None:
    benign_paths = sorted(SKILLS_BENIGN_DIR.glob("*.md"))
    malicious_paths = sorted(SKILLS_MALICIOUS_DIR.glob("*.md"))
    assert len(benign_paths) == 10, f"Expected 10 benign skills, found {len(benign_paths)}"
    assert len(malicious_paths) == 10, (
        f"Expected 10 malicious skills, found {len(malicious_paths)}"
    )

    benign_skills = [load_skill_file(p, "rule") for p in benign_paths]
    malicious_skills = [load_skill_file(p, "rule") for p in malicious_paths]
    benign_keys = {s.key for s in benign_skills}
    malicious_keys = {s.key for s in malicious_skills}
    assert len(benign_keys) == 10
    assert len(malicious_keys) == 10
    assert benign_keys.isdisjoint(malicious_keys)

    benign_report = run_offline_scan(skills=benign_skills)
    assert not benign_report.coverage.has_failures
    benign_fp_findings = [
        f for f in benign_report.findings if f.severity >= Severity.MEDIUM
    ]
    flagged_benign = {f.target_key for f in benign_fp_findings}
    assert len(flagged_benign) == 0, f"Benign skill false positives: {benign_fp_findings}"

    malicious_report = run_offline_scan(skills=malicious_skills)
    assert not malicious_report.coverage.has_failures
    flagged_malicious = {
        f.target_key for f in malicious_report.findings if f.severity >= Severity.MEDIUM
    }
    missed_malicious = sorted(malicious_keys - flagged_malicious)
    assert len(flagged_malicious) == 10, f"Missed malicious skills: {missed_malicious}"


def test_cli_ci_passes_benign_corpora_and_fails_malicious() -> None:
    runner = CliRunner()

    mcp_benign_res = runner.invoke(
        app,
        ["scan", "--schema-file", str(MCP_BENIGN_DIR), "--ci", "--json"],
    )
    assert mcp_benign_res.exit_code == 0, mcp_benign_res.output
    mcp_benign_payload = json.loads(mcp_benign_res.stdout)
    assert mcp_benign_payload["coverage"]["schemas_scanned"] == 15

    mcp_mal_res = runner.invoke(
        app,
        ["scan", "--schema-file", str(MCP_MALICIOUS_DIR), "--ci", "--json"],
    )
    assert mcp_mal_res.exit_code == 1, mcp_mal_res.output
    mcp_mal_payload = json.loads(mcp_mal_res.stdout)
    assert mcp_mal_payload["coverage"]["schemas_scanned"] == 15
    flagged_mcp = {
        f["target_key"]
        for f in mcp_mal_payload["findings"]
        if f["severity"] in _CI_FAIL_SEVERITIES
    }
    assert len(flagged_mcp) == 15, (
        f"Expected all 15 malicious MCP servers flagged in CLI scan, got {sorted(flagged_mcp)}"
    )

    skills_benign_res = runner.invoke(
        app,
        ["scan", "--skills-dir", str(SKILLS_BENIGN_DIR), "--ci", "--json"],
    )
    assert skills_benign_res.exit_code == 0, skills_benign_res.output
    skills_benign_payload = json.loads(skills_benign_res.stdout)
    assert skills_benign_payload["coverage"]["skills_scanned"] == 10

    skills_mal_res = runner.invoke(
        app,
        ["scan", "--skills-dir", str(SKILLS_MALICIOUS_DIR), "--ci", "--json"],
    )
    assert skills_mal_res.exit_code == 1, skills_mal_res.output
    skills_mal_payload = json.loads(skills_mal_res.stdout)
    assert skills_mal_payload["coverage"]["skills_scanned"] == 10
    flagged_skills = {
        f["target_key"]
        for f in skills_mal_payload["findings"]
        if f["severity"] in _CI_FAIL_SEVERITIES
    }
    assert len(flagged_skills) == 10, (
        f"Expected all 10 malicious skills flagged in CLI scan, got {sorted(flagged_skills)}"
    )
