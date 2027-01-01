from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vetlock import __version__
from vetlock.discovery import load_config_file
from vetlock.inventory.collector import collect_fleet_inventory
from vetlock.models import CoverageStats, Finding, ServerConfig, Severity
from vetlock.observatory.models import TargetRecord
from vetlock.observatory.scoring import export_registry_json
from vetlock.observatory.store import ObservatoryStore
from vetlock.policy.compiler import compile_policy
from vetlock.policy.schema import load_policy
from vetlock.report import render_json, render_sarif
from vetlock.scanner import ScanReport, run_offline_scan

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = rank - lo
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac


def _measure(
    fn: Callable[[], Any],
    *,
    iterations: int = 5,
) -> dict[str, Any]:
    wall_ms: list[float] = []
    cpu_ms: list[float] = []
    peak_kib_max = 0.0
    last_result: Any = None

    for _ in range(iterations):
        tracemalloc.start()
        t_wall0 = time.perf_counter()
        t_cpu0 = time.process_time()
        last_result = fn()
        t_cpu1 = time.process_time()
        t_wall1 = time.perf_counter()
        _cur, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        wall_ms.append((t_wall1 - t_wall0) * 1000.0)
        cpu_ms.append((t_cpu1 - t_cpu0) * 1000.0)
        peak_kib_max = max(peak_kib_max, peak_bytes / 1024.0)

    wall_sorted = sorted(wall_ms)
    med_wall = statistics.median(wall_sorted)
    p95_wall = _percentile(wall_sorted, 95.0)
    med_cpu = statistics.median(cpu_ms)
    cpu_util_pct = (med_cpu / med_wall * 100.0) if med_wall > 0 else 0.0

    return {
        "iterations": iterations,
        "median_ms": round(med_wall, 2),
        "p95_ms": round(p95_wall, 2),
        "median_cpu_ms": round(med_cpu, 2),
        "cpu_utilization_pct": round(cpu_util_pct, 1),
        "peak_memory_kib": round(peak_kib_max, 1),
        "last_result": last_result,
    }


def _build_synthetic_configs(count: int, source: Path) -> list[ServerConfig]:
    configs: list[ServerConfig] = []
    for i in range(count):
        if i % 2 == 0:
            configs.append(
                ServerConfig(
                    client="claude-code",
                    name=f"srv-{i}",
                    source=source,
                    command="npx",
                    args=("-y", f"@example/mcp-tool-{i}@1.0.0"),
                    env={"LOG_LEVEL": "info", "PROJECT_ID": f"proj-{i % 50}"},
                )
            )
        else:
            configs.append(
                ServerConfig(
                    client="cursor",
                    name=f"remote-{i}",
                    source=source,
                    url=f"https://mcp-{i}.internal.example/sse",
                    headers={"X-Workspace": f"ws-{i % 25}"},
                )
            )
    return configs


def _benchmark_cli_startup(iterations: int = 5) -> dict[str, Any]:
    wall_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-m", "vetlock", "--version"],
            capture_output=True,
            text=True,
            check=True,
        )
        t1 = time.perf_counter()
        assert __version__ in proc.stdout
        wall_ms.append((t1 - t0) * 1000.0)
    wall_sorted = sorted(wall_ms)
    return {
        "iterations": iterations,
        "median_ms": round(statistics.median(wall_sorted), 2),
        "p95_ms": round(_percentile(wall_sorted, 95.0), 2),
    }


def _benchmark_large_directory(base: Path, file_count: int = 200) -> dict[str, Any]:
    """Generate a synthetic directory tree of benign configs & rules and benchmark loading."""
    cfg_dir = base / "large_tree"
    cfg_files: list[Path] = []
    for idx in range(file_count):
        sub = cfg_dir / f"team_{idx // 20}" / f"service_{idx}"
        sub.mkdir(parents=True, exist_ok=True)
        cfg = sub / ".mcp.json"
        cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        f"svc-{idx}": {
                            "command": "node",
                            "args": ["index.js"],
                            "env": {"NODE_ENV": "production"},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        cfg_files.append(cfg)

    def _load_and_scan() -> int:
        loaded: list[ServerConfig] = []
        for path in cfg_files:
            loaded.extend(load_config_file(path, "claude-code"))
        rep = run_offline_scan(configs=loaded)
        return rep.coverage.configs_scanned

    m = _measure(_load_and_scan, iterations=3)
    m["file_count"] = file_count
    m.pop("last_result", None)
    return m


def _benchmark_sqlite_observatory(base: Path, target_counts: tuple[int, ...]) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for count in target_counts:
        db_path = base / f"obs_{count}.db"
        store = ObservatoryStore(db_path)
        try:
            t_ins0 = time.perf_counter()
            for i in range(count):
                store.upsert_target(
                    TargetRecord(
                        canonical_id=f"npm_mcp:@example/pkg-{i}",
                        kind="npm_mcp",
                        display_name=f"Pkg {i}",
                        endpoint_or_pkg=f"@example/pkg-{i}",
                        sources=("official",),
                    )
                )
            t_ins1 = time.perf_counter()

            q_m = _measure(lambda s=store: len(s.list_targets(active_only=True)), iterations=5)
            q_m.pop("last_result", None)

            exp_dir = base / f"export_{count}"
            exp_m: dict[str, Any] | None = None
            if count <= 1000:
                em = _measure(lambda s=store, d=exp_dir: export_registry_json(s, d), iterations=2)
                em.pop("last_result", None)
                exp_m = em

            results[str(count)] = {
                "upsert_total_ms": round((t_ins1 - t_ins0) * 1000.0, 2),
                "list_targets": q_m,
                "export_registry_json": exp_m,
            }
        finally:
            store.close()
    return results


def _collect_environment_metadata() -> dict[str, Any]:
    deps: dict[str, str] = {}
    for pkg in ("typer", "rich", "PyYAML", "pydantic", "mcp", "pytest", "ruff"):
        try:
            deps[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            deps[pkg] = "not-installed"
    return {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "vetlock_version": __version__,
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "dependencies": deps,
    }


def run_all_benchmarks(
    *,
    scales: tuple[int, ...] = (10, 100, 1000, 10000),
    cli_iterations: int = 5,
) -> dict[str, Any]:
    """Execute reproducible synthetic performance benchmarks across VetLock subsystems."""
    env = _collect_environment_metadata()
    with tempfile.TemporaryDirectory(prefix="vetlock_perf_") as tmp_str:
        tmp = Path(tmp_str)
        synthetic_source = tmp / ".mcp.json"
        synthetic_source.write_text("{}\n", encoding="utf-8")

        scan_and_export: dict[str, Any] = {}
        for count in scales:
            cfgs = _build_synthetic_configs(count, synthetic_source)
            iters = 5 if count <= 1000 else 3
            scan_m = _measure(lambda c=cfgs: run_offline_scan(configs=c), iterations=iters)
            report = scan_m.pop("last_result")

            json_m = _measure(lambda r=report: render_json(r), iterations=iters)
            json_m.pop("last_result", None)

            sarif_m = _measure(lambda r=report: render_sarif(r), iterations=iters)
            sarif_m.pop("last_result", None)

            scan_and_export[str(count)] = {
                "scan": scan_m,
                "json_export": json_m,
                "sarif_export": sarif_m,
            }

        # Policy compilation benchmark
        policy_path = REPO_ROOT / "examples" / "vetlock.yaml"
        policy = load_policy(policy_path)
        policy_m = _measure(lambda: compile_policy(policy), iterations=10)
        policy_m.pop("last_result", None)

        # Inventory collection benchmark (isolated synthetic user home)
        fake_home = tmp / "inv_home"
        (fake_home / ".cursor").mkdir(parents=True)
        (fake_home / ".cursor" / "mcp.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        f"s{i}": {"command": "node", "args": [f"srv{i}.js"]}
                        for i in range(25)
                    }
                }
            ),
            encoding="utf-8",
        )
        inv_m = _measure(
            lambda: collect_fleet_inventory(
                all_users=False,
                user_homes={"benchuser": fake_home},
                verify_signatures=False,
                include_skills=True,
            ),
            iterations=5,
        )
        inv_m.pop("last_result", None)

        large_dir_m = _benchmark_large_directory(tmp, file_count=200)
        sqlite_scales = tuple(s for s in scales if s <= 10000)
        sqlite_m = _benchmark_sqlite_observatory(tmp, sqlite_scales)
        cli_m = _benchmark_cli_startup(iterations=cli_iterations)

        # Findings-heavy JSON and SARIF export benchmark (500 synthetic findings)
        synthetic_findings = [
            Finding(
                rule_id="VL001",
                severity=Severity.HIGH if i % 2 == 0 else Severity.MEDIUM,
                target_key=f"cursor:srv-{i}",
                tool=f"tool_{i}",
                message=f"Synthetic benchmark finding #{i}",
                evidence="synthetic-evidence-marker",
                source=synthetic_source,
            )
            for i in range(500)
        ]
        heavy_report = ScanReport(
            findings=synthetic_findings,
            errors=[],
            warnings=[],
            coverage=CoverageStats(configs_scanned=500),
        )
        heavy_json_m = _measure(lambda: render_json(heavy_report), iterations=5)
        heavy_json_m.pop("last_result", None)
        heavy_sarif_m = _measure(lambda: render_sarif(heavy_report), iterations=5)
        heavy_sarif_m.pop("last_result", None)

    return {
        "schema_version": 1,
        "environment": env,
        "cli_startup_version": cli_m,
        "policy_compile": policy_m,
        "inventory_collect_25_servers": inv_m,
        "large_directory_200_configs": large_dir_m,
        "export_500_findings": {
            "json_export": heavy_json_m,
            "sarif_export": heavy_sarif_m,
        },
        "scan_and_export_by_config_count": scan_and_export,
        "sqlite_observatory_by_target_count": sqlite_m,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run VetLock synthetic performance benchmarks.")
    parser.add_argument(
        "--scales",
        default="10,100,1000,10000",
        help="Comma-separated configuration counts (default: 10,100,1000,10000).",
    )
    parser.add_argument("--out-json", type=Path, default=None, help="Optional JSON output path.")
    args = parser.parse_args(argv)

    scales = tuple(int(part.strip()) for part in args.scales.split(",") if part.strip())
    result = run_all_benchmarks(scales=scales)
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
