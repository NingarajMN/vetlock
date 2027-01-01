# VetLock Performance Benchmark Methodology (v1.2.0)

## 1. Purpose

This document defines the reproducible, offline, synthetic benchmarking methodology used to measure VetLock's latency, memory, and CPU characteristics across ordinary local and enterprise-scale workloads.

All benchmarks use **100% synthetic, non-sensitive fixtures** generated inside ephemeral temporary directories (`tempfile.TemporaryDirectory`). No network calls, external APIs, or real user configurations are accessed.

---

## 2. Workloads Measured

The harness ([`benchmarks/perf/run_benchmarks.py`](../benchmarks/perf/run_benchmarks.py)) measures eight operational areas across configurable scale tiers (`10`, `100`, `1,000`, `10,000` configurations by default):

1. **CLI Startup Latency (`cli_startup_version`)**: Cold subprocess execution of `python -m vetlock --version` (5 iterations) measuring wall-clock startup including Python interpreter boot and module imports.
2. **Offline Scan Scaling (`scan_and_export_by_config_count.<N>.scan`)**: Running `run_offline_scan()` on `10`, `100`, `1,000`, and `10,000` mixed stdio (`npx`) and remote HTTPS (`cursor`) `ServerConfig` objects (5 iterations for `N <= 1,000`; 3 iterations for `N = 10,000`).
3. **JSON Export (`json_export`)**:
   - Clean-report serialization across `10..10,000` scanned configurations.
   - Findings-heavy serialization (`export_500_findings.json_export`) over 500 synthetic `Finding` objects, including full defense-in-depth secret redaction.
4. **SARIF 2.1.0 Export (`sarif_export`)**:
   - Clean-report serialization across `10..10,000` scanned configurations.
   - Findings-heavy SARIF 2.1.0 rendering (`export_500_findings.sarif_export`) over 500 synthetic `Finding` objects, including deterministic fingerprinting and secret redaction.
5. **Policy Compilation (`policy_compile`)**: Compiling `examples/vetlock.yaml` across all three supported IDE targets (`claude-code`, `copilot`, `cursor`) with strict native schema validation (10 iterations).
6. **Inventory Collection (`inventory_collect_25_servers`)**: Running `collect_fleet_inventory(all_users=False, verify_signatures=False, include_skills=True)` against an isolated synthetic home directory containing 25 stdio MCP servers referencing a shared runtime binary (`node`) (5 iterations).
7. **Large Directory Handling (`large_directory_200_configs`)**: Loading and scanning 200 nested `.mcp.json` configuration files distributed across 10 team subdirectories (3 iterations).
8. **SQLite Observatory Persistence (`sqlite_observatory_by_target_count.<N>`)**:
   - Total insertion latency (`upsert_total_ms`) for `10`, `100`, `1,000`, and `10,000` targets in WAL mode with `PRAGMA busy_timeout = 5000` and `PRAGMA user_version = 1`.
   - Query latency (`list_targets`, 5 iterations).
   - Static trust registry export latency (`export_registry_json`, 2 iterations up to `N = 1,000`), including per-target `compute_trust_score` and crash-safe atomic JSON file writes (`fsync` + `os.replace`).

---

## 3. Measurement Metrics & Instrumentation

For every in-process workload, the harness captures:

- **Median wall-clock latency (`median_ms`)**: `statistics.median()` over `time.perf_counter()` samples.
- **P95 wall-clock latency (`p95_ms`)**: Linear-interpolated 95th percentile over sorted wall-clock durations.
- **Median CPU time (`median_cpu_ms`)** and **CPU utilization (`cpu_utilization_pct`)**: Derived from `time.process_time()`. Note that on Windows, `time.process_time()` has ~15.625 ms timer tick granularity, so sub-15 ms operations may report `0.0 ms` CPU time or >100% single-sample ratios when crossing a tick boundary.
- **Peak traced Python heap memory (`peak_memory_kib`)**: Measured via `tracemalloc.get_traced_memory()` (reset per iteration). This captures incremental Python heap allocations inside the measured call, not full process RSS or C/SQLite native allocations.

---

## 4. Environment Metadata Recorded

Every JSON benchmark output embeds:

- UTC ISO-8601 timestamp
- `vetlock_version`
- Python version, OS platform string, machine architecture, CPU model, logical CPU count
- Installed versions of core/dev dependencies (`typer`, `rich`, `PyYAML`, `pydantic`, `mcp`, `pytest`, `ruff`)

---

## 5. Reproduction Commands

### Standard full benchmark (10 to 10,000 configurations)

```bash
python benchmarks/perf/run_benchmarks.py --scales 10,100,1000,10000 --out-json perf-results.json
```

### Quick smoke benchmark (CI / local regression verification)

```bash
python -m pytest tests/test_benchmarks.py -v
```

### Cold CLI import profiler

```bash
python -X importtime -m vetlock --version
```

---

## 6. Optimization Policy

Per VetLock engineering standards:

1. **Measure first**: No performance optimization is applied without baseline measurements identifying a real bottleneck.
2. **Preserve safety guarantees**: Atomic file replacement (`fsync` + `os.replace`), symlink refusal (`O_NOFOLLOW`), and defense-in-depth secret redaction are never weakened for speed.
3. **Verify before & after**: Every optimization must retain 100% behavioral equivalence across the unit and regression test suites and publish honest before/after measurements on the same hardware.
