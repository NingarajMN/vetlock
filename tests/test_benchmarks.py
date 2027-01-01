from __future__ import annotations

import json
from pathlib import Path

from benchmarks.perf.run_benchmarks import main, run_all_benchmarks


def test_benchmark_harness_runs_and_emits_structured_schema(tmp_path: Path) -> None:
    out_json = tmp_path / "perf.json"
    rc = main(["--scales", "10,25", "--out-json", str(out_json)])
    assert rc == 0
    assert out_json.is_file()

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 1
    assert "environment" in payload
    assert payload["environment"]["python_version"]
    assert payload["cli_startup_version"]["median_ms"] > 0
    assert payload["policy_compile"]["median_ms"] >= 0
    assert payload["inventory_collect_25_servers"]["median_ms"] >= 0
    assert payload["large_directory_200_configs"]["file_count"] == 200
    assert payload["export_500_findings"]["json_export"]["median_ms"] >= 0
    assert payload["export_500_findings"]["sarif_export"]["median_ms"] >= 0

    for scale in ("10", "25"):
        entry = payload["scan_and_export_by_config_count"][scale]
        assert entry["scan"]["median_ms"] >= 0
        assert entry["scan"]["p95_ms"] >= entry["scan"]["median_ms"]
        assert entry["json_export"]["median_ms"] >= 0
        assert entry["sarif_export"]["median_ms"] >= 0
        obs = payload["sqlite_observatory_by_target_count"][scale]
        assert obs["upsert_total_ms"] >= 0
        assert obs["list_targets"]["median_ms"] >= 0


def test_run_all_benchmarks_direct_call_small_scale() -> None:
    data = run_all_benchmarks(scales=(10,), cli_iterations=1)
    assert "10" in data["scan_and_export_by_config_count"]
    assert "10" in data["sqlite_observatory_by_target_count"]
