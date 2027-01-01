from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from vetlock import __version__
from vetlock.cli import app
from vetlock.report import RULE_CATALOG

REPO_ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


def test_explain_lists_all_rules_text_and_json() -> None:
    res_text = runner.invoke(app, ["explain"])
    assert res_text.exit_code == 0
    assert "VL001" in res_text.output
    assert "VL603" in res_text.output
    assert "vetlock explain <RULE_ID>" in res_text.output

    res_json = runner.invoke(app, ["explain", "--json"])
    assert res_json.exit_code == 0
    data = json.loads(res_json.output)
    assert data["vetlock_version"] == __version__
    assert data["rule_count"] == len(RULE_CATALOG)
    assert len(data["rules"]) == len(RULE_CATALOG)
    for item in data["rules"]:
        assert item["rule_id"] in RULE_CATALOG
        assert item["remediation"].strip()


def test_explain_single_rule_case_insensitive_and_unknown_error() -> None:
    res = runner.invoke(app, ["explain", "vl102"])
    assert res.exit_code == 0
    assert "VL102" in res.output
    assert "InstructionOverride" in res.output
    assert "Remediation:" in res.output

    res_json = runner.invoke(app, ["explain", "VL401", "--json"])
    assert res_json.exit_code == 0
    data = json.loads(res_json.output)
    assert data["rule_id"] == "VL401"
    assert data["name"] == "DeniedMcpServer"
    assert data["remediation"]

    res_bad = runner.invoke(app, ["explain", "VL999"])
    assert res_bad.exit_code == 2
    assert "unknown rule ID" in res_bad.output
    assert "vetlock explain" in res_bad.output


def test_short_version_flag_and_subcommand_help_epilogs() -> None:
    res_v = runner.invoke(app, ["-V"])
    assert res_v.exit_code == 0
    assert f"vetlock {__version__}" in res_v.output

    for cmd in (
        ["--help"],
        ["policy", "--help"],
        ["guard", "--help"],
        ["inventory", "--help"],
        ["observatory", "--help"],
        ["sandbox", "--help"],
        ["explain", "--help"],
    ):
        res = runner.invoke(app, cmd)
        assert res.exit_code == 0, f"Failed --help for {cmd}: {res.output}"
        assert "Examples:" in res.output or "Quick start:" in res.output


def test_bundled_starter_examples_pass_offline_scan_and_policy_check(tmp_path: Path) -> None:
    sample_cfg = REPO_ROOT / "examples" / "mcp-sample.json"
    starter_policy = REPO_ROOT / "examples" / "vetlock-starter.yaml"
    full_policy = REPO_ROOT / "examples" / "vetlock.yaml"

    scan_res = runner.invoke(
        app,
        ["scan", "--config", str(sample_cfg), "--no-skills", "--no-pins", "--json", "--ci"],
    )
    assert scan_res.exit_code == 0, scan_res.output
    scan_data = json.loads(scan_res.output)
    assert scan_data["findings"] == []
    assert scan_data["incomplete_scan"] is False

    check_res = runner.invoke(
        app,
        [
            "policy",
            "check",
            str(starter_policy),
            "--config",
            str(sample_cfg),
            "--no-skills",
            "--ci",
        ],
    )
    assert check_res.exit_code == 0, check_res.output

    for policy_file in (starter_policy, full_policy):
        out_dir = tmp_path / policy_file.stem
        comp_res = runner.invoke(
            app,
            ["policy", "compile", str(policy_file), "--out-dir", str(out_dir)],
        )
        assert comp_res.exit_code == 0, comp_res.output
        assert (out_dir / "claude-code" / "managed-settings.json").is_file()
        assert (out_dir / "copilot" / "managed-settings.json").is_file()
        assert (out_dir / "cursor" / "permissions.json").is_file()
