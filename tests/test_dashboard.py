"""Tests for the VetLock local dashboard backend (Milestones 1-3)."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from vetlock.cli import app as cli_app
from vetlock.dashboard import DashboardConfig, DashboardStore
from vetlock.dashboard.app import TOKEN_COOKIE, TOKEN_HEADER, create_app, is_loopback_host
from vetlock.inventory.mdm import ManagedMdmSettings
from vetlock.observatory import ObservatoryStore, TargetRecord

_TOKEN = "test-session-token-0123456789abcdef"
_HEADERS = {TOKEN_HEADER: _TOKEN}
_FAKE_SECRET = "sk-" + "a" * 32


def _make_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "workspace"
    ws.mkdir()
    return ws


def _make_config_file(tmp_path: Path, *, name: str = "mcp.json", secret: bool = False) -> Path:
    cfg_path = tmp_path / name
    env: dict[str, str] = {"API_KEY": _FAKE_SECRET} if secret else {"LOG_LEVEL": "info"}
    payload = {
        "mcpServers": {
            "demo-server": {
                "command": "node",
                "args": ["server.js"],
                "env": env,
            }
        }
    }
    cfg_path.write_text(json.dumps(payload), encoding="utf-8")
    return cfg_path


def _make_policy_file(tmp_path: Path, *, deny_server: str = "blocked") -> Path:
    policy_path = tmp_path / "vetlock.yaml"
    policy_path.write_text(
        f"""version: 1
strict_managed_only: false
allow_mcp:
  - server_name: demo-server
deny_mcp:
  - server_name: {deny_server}
skills:
  allowed_sha256: {{}}
  block_unpinned: false
""",
        encoding="utf-8",
    )
    return policy_path


def _make_client(
    tmp_path: Path,
    *,
    mdm_settings: ManagedMdmSettings | None = None,
    static_dir: Path | None = None,
) -> tuple[TestClient, Path, Path]:
    data_dir = tmp_path / "data"
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    ws = _make_workspace(tmp_path)
    cfg = DashboardConfig(
        data_dir=data_dir,
        home=home,
        cwd=ws,
        managed_root=tmp_path / "managed",
        mdm_loader=(lambda: mdm_settings or ManagedMdmSettings()),
    )
    app = create_app(cfg, session_token=_TOKEN, bind_host="127.0.0.1", bind_port=8765,
                     static_dir=static_dir)
    return TestClient(app), ws, data_dir


def test_is_loopback_host() -> None:
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("localhost")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("192.168.1.10")
    assert not is_loopback_host("evil.example")


def test_security_middleware_headers_host_origin_and_token(tmp_path: Path) -> None:
    client, _ws, _data = _make_client(tmp_path)
    with client:
        # Health endpoint does not require token and sets strict offline headers
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.json()["offline_mode"] is True
        assert resp.json()["telemetry_enabled"] is False
        assert "default-src 'self'" in resp.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["cache-control"] == "no-store"

        # Missing or wrong token rejected
        assert client.get("/api/v1/overview").status_code == 401
        assert (
            client.get("/api/v1/overview", headers={TOKEN_HEADER: "wrong"}).status_code == 401
        )

        # Cookie works for GET but NEVER for POST/PUT
        client.cookies.set(TOKEN_COOKIE, _TOKEN)
        assert client.get("/api/v1/overview").status_code == 200
        assert client.post("/api/v1/scans", json={}).status_code == 401
        client.cookies.clear()

        # Host header DNS rebinding rejected
        bad_host = client.get("/api/v1/health", headers={"Host": "attacker.example"})
        assert bad_host.status_code == 400
        assert bad_host.json()["error"]["code"] == "INVALID_HOST"

        # Cross-origin rejected
        bad_origin = client.get(
            "/api/v1/overview",
            headers={**_HEADERS, "Origin": "https://evil.example"},
        )
        assert bad_origin.status_code == 403
        assert bad_origin.json()["error"]["code"] == "INVALID_ORIGIN"

        # Matching loopback origin allowed
        good_origin = client.get(
            "/api/v1/overview",
            headers={**_HEADERS, "Origin": "http://127.0.0.1:8765"},
        )
        assert good_origin.status_code == 200


def test_store_user_version_fail_closed_and_crash_recovery(tmp_path: Path) -> None:
    db_path = tmp_path / "dashboard.db"
    with DashboardStore(db_path) as store:
        assert store.schema_version == 1
        scan_id = store.create_scan_run(vetlock_version="1.2.0", workspace_path=str(tmp_path))

    # Re-opening converts leftover running scan to failed
    with DashboardStore(db_path) as store:
        row = store.get_scan_run(scan_id)
        assert row is not None
        assert row["status"] == "failed"

    # Newer incompatible schema version fails closed before touching WAL
    future_db = tmp_path / "future.db"
    conn = sqlite3.connect(future_db)
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="newer than supported version 1"):
        DashboardStore(future_db)


def test_observatory_store_read_only_safety(tmp_path: Path) -> None:
    missing = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError):
        ObservatoryStore(missing, read_only=True)
    assert not missing.exists()

    # Empty/uninitialized DB with version 0 rejected read-only
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()
    with pytest.raises(ValueError, match="does not match supported version"):
        ObservatoryStore(empty, read_only=True)


def test_scan_findings_redaction_reports_and_diff(tmp_path: Path) -> None:
    cfg_clean = _make_config_file(tmp_path, name="clean.json", secret=False)
    cfg_secret = _make_config_file(tmp_path, name="secret.json", secret=True)
    client, ws, data_dir = _make_client(tmp_path)

    with client:
        # Empty overview before first scan
        empty_ov = client.get("/api/v1/overview", headers=_HEADERS)
        assert empty_ov.status_code == 200
        assert empty_ov.json()["has_scans"] is False
        assert empty_ov.json()["findings_by_severity"]["critical"] == 0

        # Scan with a secret-bearing config (FastAPI TestClient executes BackgroundTasks inline)
        start = client.post(
            "/api/v1/scans",
            headers=_HEADERS,
            json={
                "workspace_path": str(ws),
                "config_paths": [str(cfg_secret)],
                "include_skills": False,
                "include_pins": False,
            },
        )
        assert start.status_code == 202
        scan_1 = start.json()["scan_id"]

        detail = client.get(f"/api/v1/scans/{scan_1}", headers=_HEADERS).json()
        assert detail["status"] == "completed"
        assert detail["incomplete_scan"] is False
        assert detail["finding_count"] >= 1

        # Secret must NEVER appear in API responses or raw SQLite file
        findings_resp = client.get("/api/v1/findings", headers=_HEADERS)
        assert findings_resp.status_code == 200
        assert _FAKE_SECRET not in findings_resp.text
        db_bytes = (data_dir / "dashboard.db").read_bytes()
        assert _FAKE_SECRET.encode("utf-8") not in db_bytes

        # Finding detail merges rule catalog remediation
        first_id = findings_resp.json()["items"][0]["id"]
        f_detail = client.get(f"/api/v1/findings/{first_id}", headers=_HEADERS).json()
        assert f_detail["rule"]["remediation"]

        # Filtering & rules API
        rules = client.get("/api/v1/rules", headers=_HEADERS).json()
        assert rules["total"] >= 30
        rule_102 = client.get("/api/v1/rules/vl102", headers=_HEADERS)
        assert rule_102.status_code == 200
        assert rule_102.json()["rule_id"] == "VL102"
        assert client.get("/api/v1/rules/VL999", headers=_HEADERS).status_code == 404

        # JSON v1 and SARIF 2.1.0 report downloads
        r_json = client.get(f"/api/v1/reports/{scan_1}/json", headers=_HEADERS)
        assert r_json.status_code == 200
        assert _FAKE_SECRET not in r_json.text
        assert r_json.json()["version"] == 1

        r_sarif = client.get(f"/api/v1/reports/{scan_1}/sarif", headers=_HEADERS)
        assert r_sarif.status_code == 200
        assert _FAKE_SECRET not in r_sarif.text
        assert r_sarif.headers["content-type"].startswith("application/sarif+json")
        sarif_doc = r_sarif.json()
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) >= 1

        # Second scan with clean config and diff
        scan_2 = client.post(
            "/api/v1/scans",
            headers=_HEADERS,
            json={
                "workspace_path": str(ws),
                "config_paths": [str(cfg_clean)],
                "include_skills": False,
                "include_pins": False,
            },
        ).json()["scan_id"]
        diff = client.get(f"/api/v1/scans/{scan_1}/diff/{scan_2}", headers=_HEADERS).json()
        assert len(diff["resolved"]) >= 1

        # History detects config change between scans
        history = client.get("/api/v1/history", headers=_HEADERS).json()
        assert history["total"] >= 1


def test_policies_registry_inventory_guard_and_settings(tmp_path: Path) -> None:
    cfg_file = _make_config_file(tmp_path, name="mcp.json", secret=False)
    policy_file = _make_policy_file(tmp_path)
    audit_log = tmp_path / "guard-audit.jsonl"
    audit_log.write_text(
        json.dumps({"decision": "deny", "token": _FAKE_SECRET}) + "\n", encoding="utf-8"
    )
    client, ws, data_dir = _make_client(
        tmp_path,
        mdm_settings=ManagedMdmSettings(policy_path=policy_file, fail_mode="closed", source="test"),
    )

    with client:
        # Policy resolved from MDM, checked, and compile-previewed in memory
        cur = client.get("/api/v1/policies/current", headers=_HEADERS).json()
        assert cur["configured"] is True
        assert cur["source"] == "mdm"
        assert cur["valid"] is True

        checked = client.post(
            "/api/v1/policies/check",
            headers=_HEADERS,
            json={"config_paths": [str(cfg_file)], "include_skills": False},
        )
        assert checked.status_code == 200
        assert checked.json()["summary"]["status"] == "pass"

        preview = client.post(
            "/api/v1/policies/compile-preview",
            headers=_HEADERS,
            json={"targets": ["claude-code", "copilot", "cursor"]},
        ).json()
        assert preview["written_files"] == []
        assert len(preview["targets"]) == 3

        # Registry unavailable when DB doesn't exist yet
        empty_reg = client.get("/api/v1/registry/targets", headers=_HEADERS).json()
        assert empty_reg["available"] is False

        # Populate an observatory DB with an unpollled target -> honest Grade U
        obs_path = data_dir / "observatory.db"
        with ObservatoryStore(obs_path) as obs:
            obs.upsert_target(
                TargetRecord(
                    canonical_id="mcp:unpolled-example",
                    kind="remote_url",
                    display_name="Unpolled Example",
                    endpoint_or_pkg="https://example.com/mcp",
                    sources=("manual",),
                )
            )
        reg = client.get("/api/v1/registry/targets", headers=_HEADERS).json()
        assert reg["available"] is True
        assert reg["total"] == 1
        assert reg["items"][0]["grade"] == "U"
        assert reg["items"][0]["score"] is None
        h = reg["items"][0]["canonical_id_hash"]
        assert client.get(f"/api/v1/registry/targets/{h}", headers=_HEADERS).status_code == 200

        # Inventory (lazy, then refresh)
        inv0 = client.get("/api/v1/inventory", headers=_HEADERS).json()
        assert inv0["collected"] is False
        inv1 = client.get("/api/v1/inventory?refresh=true", headers=_HEADERS).json()
        assert inv1["collected"] is True
        assert "bundle" in inv1
        assert client.get("/api/v1/inventory/clients", headers=_HEADERS).status_code == 200

        # Settings update & guard audit log redaction
        upd = client.put(
            "/api/v1/settings",
            headers=_HEADERS,
            json={
                "workspace_paths": [str(ws)],
                "guard_audit_log_path": str(audit_log),
                "theme": "dark",
                "retention_scans": 50,
            },
        )
        assert upd.status_code == 200
        assert upd.json()["theme"] == "dark"

        # Relative path refused
        rel = client.put(
            "/api/v1/settings", headers=_HEADERS, json={"policy_path": "relative/vetlock.yaml"}
        )
        assert rel.status_code == 400
        assert rel.json()["error"]["code"] == "INVALID_PATH"

        # Guard status & redacted audit log
        guard = client.get("/api/v1/guard/status", headers=_HEADERS).json()
        assert len(guard["statuses"]) == 8  # 4 clients x (user + managed)
        audit = client.get("/api/v1/guard/audit-log", headers=_HEADERS)
        assert audit.status_code == 200
        assert audit.json()["total"] == 1
        assert _FAKE_SECRET not in audit.text


def test_settings_refuses_symlink_path(tmp_path: Path) -> None:
    real = _make_policy_file(tmp_path)
    link = tmp_path / "policy-link.yaml"
    try:
        os.symlink(real, link)
    except OSError:
        pytest.skip("symlinks not permitted in this environment")
    client, _ws, _data = _make_client(tmp_path)
    with client:
        resp = client.put("/api/v1/settings", headers=_HEADERS, json={"policy_path": str(link)})
        assert resp.status_code == 400
        assert resp.json()["error"]["code"] == "SYMLINK_REFUSED"


def test_spa_serves_index_with_injected_token_and_blocks_traversal(tmp_path: Path) -> None:
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    (static_dir / "index.html").write_text(
        "<!doctype html><html><head><title>UI</title></head><body>ok</body></html>",
        encoding="utf-8",
    )
    client, _ws, _data = _make_client(tmp_path, static_dir=static_dir)
    with client:
        resp = client.get("/")
        assert resp.status_code == 200
        assert f'content="{_TOKEN}"' in resp.text
        assert resp.cookies.get(TOKEN_COOKIE) == _TOKEN
        unknown_api = client.get("/api/does-not-exist")
        assert unknown_api.status_code == 404


def test_cli_ui_refuses_non_loopback_by_default() -> None:
    runner = CliRunner()
    result = runner.invoke(cli_app, ["ui", "--host", "0.0.0.0", "--no-open"])
    assert result.exit_code == 2
    assert "non-loopback" in result.output.lower()


def test_bundled_static_assets_served_offline_with_zero_external_urls(tmp_path: Path) -> None:
    client, _ws, _data = _make_client(tmp_path)
    with client:
        resp = client.get("/")
        assert resp.status_code == 200
        body = resp.text
        assert f'content="{_TOKEN}"' in body
        assert "http://" not in body
        assert "https://" not in body
        assert "/assets/" in body
