from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from vetlock.cli import app
from vetlock.mcp_client import is_live_available
from vetlock.pins import PinStore, project_pin_key

FIXTURES_SERVERS_DIR = Path(__file__).resolve().parent / "fixtures" / "servers"

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not is_live_available(), reason="requires vetlock[live] (mcp)"),
]


def _write_mcp_config(path: Path, servers: dict[str, dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


def _server_entry(script_name: str, env: dict[str, str] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "command": sys.executable,
        "args": [str(FIXTURES_SERVERS_DIR / script_name)],
    }
    if env is not None:
        entry["env"] = env
    return entry


def test_live_rugpull_two_stage_e2e(tmp_path: Path) -> None:
    pins_path = tmp_path / "pins.json"
    cfg_path = _write_mcp_config(
        tmp_path / "rugpull.json",
        {"rugpull": _server_entry("rugpull_server.py")},
    )
    runner = CliRunner()

    # Stage 1: benign server is pinned cleanly.
    pin_result = runner.invoke(
        app,
        ["pin", "--config", str(cfg_path), "--connect", "--yes", "--pins", str(pins_path)],
    )
    assert pin_result.exit_code == 0, pin_result.stderr
    assert pins_path.exists()
    store = PinStore(pins_path)
    assert store.is_server_pinned(project_pin_key("custom:rugpull", cfg_path))

    # Stage 2: server mutates its tool definition to include prompt-injection payload.
    _write_mcp_config(
        cfg_path,
        {"rugpull": _server_entry("rugpull_server.py", env={"RUGPULL_STAGE": "2"})},
    )
    scan_result = runner.invoke(
        app,
        [
            "scan",
            "--config",
            str(cfg_path),
            "--connect",
            "--yes",
            "--pins",
            str(pins_path),
            "--ci",
            "--json",
        ],
    )
    assert scan_result.exit_code == 1
    assert "Connecting to 1 server(s); this launches:" in scan_result.stderr
    assert "Connecting to" not in scan_result.stdout

    payload = json.loads(scan_result.stdout)
    findings = payload["findings"]
    assert any(
        f["rule_id"] == "VL301" and f["severity"] == "critical" and f["tool"] == "add"
        for f in findings
    )
    rule_ids = {f["rule_id"] for f in findings}
    assert "VL102" in rule_ids
    assert "VL103" in rule_ids


def test_live_hang_server_exits_3_under_ci(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    cfg_path = _write_mcp_config(
        tmp_path / "hang.json",
        {"hang": _server_entry("hang_server.py")},
    )
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--config",
            str(cfg_path),
            "--connect",
            "--yes",
            "--timeout",
            "2",
            "--ci",
            "--json",
        ],
    )

    assert result.exit_code == 3
    assert "Connecting to 1 server(s); this launches:" in result.stderr
    assert "Connecting to" not in result.stdout

    payload = json.loads(result.stdout)
    assert payload["coverage"]["configs_scanned"] == 1
    assert payload["coverage"]["configs_failed"] == 1
    assert len(payload["errors"]) == 1
    assert payload["errors"][0]["target_kind"] == "live_server"
    assert payload["errors"][0]["failure_code"] == "VL_E001"
    assert "timeout" in payload["errors"][0]["message"].lower()


def test_live_poisoned_server_refused_by_pin_and_blocked_by_scan_ci(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    pins_path = tmp_path / "pins.json"
    cfg_path = _write_mcp_config(
        tmp_path / "poisoned.json",
        {"poisoned": _server_entry("poisoned_server.py")},
    )
    runner = CliRunner()

    pin_result = runner.invoke(
        app,
        ["pin", "--config", str(cfg_path), "--connect", "--yes", "--pins", str(pins_path)],
    )
    assert pin_result.exit_code == 1
    assert not pins_path.exists()
    assert "Refused to pin" in pin_result.stderr
    assert "VL102" in pin_result.stderr
    assert "VL103" in pin_result.stderr

    scan_result = runner.invoke(
        app,
        ["scan", "--config", str(cfg_path), "--connect", "--yes", "--ci", "--json"],
    )
    assert scan_result.exit_code == 1
    assert "Connecting to 1 server(s); this launches:" in scan_result.stderr
    assert "Connecting to" not in scan_result.stdout

    payload = json.loads(scan_result.stdout)
    rule_ids = {f["rule_id"] for f in payload["findings"]}
    assert {"VL102", "VL103"}.issubset(rule_ids)


def test_live_mixed_benign_and_hang_sarif_pure_stdout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    cfg_path = _write_mcp_config(
        tmp_path / "mixed.json",
        {
            "benign": _server_entry("benign_server.py"),
            "hang": _server_entry("hang_server.py"),
        },
    )

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--config",
            str(cfg_path),
            "--connect",
            "--yes",
            "--timeout",
            "10",
            "--ci",
            "--sarif",
        ],
    )

    assert result.exit_code == 3
    assert "Connecting to 2 server(s); this launches:" in result.stderr
    assert "Connecting to" not in result.stdout

    sarif = json.loads(result.stdout)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["results"] == []
    invocations = run["invocations"]
    assert len(invocations) == 1
    assert invocations[0]["executionSuccessful"] is False
    notifications = invocations[0]["toolExecutionNotifications"]
    assert len(notifications) == 1
    assert notifications[0]["level"] == "error"
    notif_text = notifications[0]["message"]["text"]
    assert "timeout" in notif_text.lower()
    assert "hang" in notif_text
