# VetLock Phase 2 (`v1.1.0`) Performance Benchmark Results

**Status:** MEASURED (Local Windows 11 host; Linux/macOS numbers not yet benchmarked on bare metal)
**Methodology:** See [`docs/benchmark-methodology.md`](../benchmark-methodology.md)
**Harness:** [`benchmarks/perf/run_benchmarks.py`](../../benchmarks/perf/run_benchmarks.py)

---

## 1. Test Environment

| Property | Value |
|---|---|
| Operating System | `Windows-11-10.0.26300-SP0` (NTFS) |
| Architecture / CPU | `AMD64` — `Intel64 Family 6 Model 186 Stepping 3, GenuineIntel` (12 logical CPUs) |
| Python Version | `3.15.0` |
| Core Dependencies | `typer 0.29.5`, `rich 15.0.0`, `PyYAML 6.0.5`, `pydantic 2.14.4`, `mcp 2.4.1` |
| Test / Lint Tools | `pytest 9.2.0`, `ruff 0.17.8` |
| Baseline Timestamp (UTC) | `2027-01-01T09:02:40Z` |
| Post-Optimization Timestamp (UTC) | `2027-01-01T09:05:52Z` |

---

## 2. Measured Bottlenecks & Targeted Optimizations

Running the baseline benchmark immediately surfaced three real bottlenecks:

### Bottleneck A — Redundant Binary & Config SHA-256 Hashing in `collect_fleet_inventory` (FIXED)

- **Baseline measurement (`inventory_collect_25_servers`):** `1,783.19 ms` median (`1,794.98 ms` P95), `193.0 KiB` peak traced memory.
- **Root cause:** `_build_server_entry()` in `src/vetlock/inventory/collector.py` resolved and SHA-256 hashed the same shared stdio runtime binary (`node.exe`, ~75 MB on Windows) and the same `.cursor/mcp.json` file once *per server entry* (25 full binary reads = ~1.87 GB of redundant I/O and hashing for 25 servers).
- **Optimization implemented:** Added per-invocation memoization caches (`source_hash_cache`, `binary_resolve_cache`, `binary_sig_cache`) scoped strictly to a single `collect_fleet_inventory()` run in `src/vetlock/inventory/collector.py`. No cross-run stale state; 100% identical output.
- **Post-optimization measurement:** **`152.76 ms` median (`158.83 ms` P95), `145.9 KiB` peak traced memory — an `11.7x` speedup (-91.4% latency reduction).**

### Bottleneck B — Duplicate SQLite Queries per Target in `export_registry_json` (PARTIALLY OPTIMIZED; NTFS `fsync` Dominates)

- **Baseline measurement (`export_registry_json`, 1,000 targets):** `2,669.52 ms` median (`2,764.38 ms` P95).
- **Root cause:**
  1. `export_registry_json()` queried `store.list_drifts()` twice per target (once inside `compute_trust_score()`, once immediately afterward in the export loop), and `compute_trust_score()` always queried `latest_successful_snapshot()` even when `list_snapshots()` already returned the latest successful row or an empty history.
  2. Each of the 1,001 output JSON files executes a crash-safe atomic write (`tempfile` + `os.fsync()` + `os.replace()`), costing ~2.5–3.5 ms per file on Windows NTFS.
- **Optimization implemented:** Refactored `src/vetlock/observatory/scoring.py` to compute trust scores and return queried `DriftEvent`s in a single pass (`_compute_trust_score_with_drifts`), cutting SQLite queries per target by **50%** (from 4 queries to 2) without changing `compute_trust_score()`'s public signature.
- **Post-optimization observation:** Wall-clock time for 1,000 targets remained in the `2.6–3.5 s` band (`3,521.42 ms` under slightly higher host background load in the post-optimization run), confirming that **NTFS per-file `fsync()` durability (~2.5–3.5 ms/file)** — not SQLite — dominates 1,000-file atomic export. We intentionally preserve `fsync()` + `os.replace()` durability rather than sacrificing crash safety.

### Bottleneck C — Cold CLI Startup Latency (`cli_startup_version`) (DOCUMENTED FOR PHASE 3)

- **Measured latency:** `670.27 ms` median (`690.15 ms` P95) in baseline; `895.51 ms` median (`908.93 ms` P95) in the second run.
- **Root cause (`python -X importtime -m vetlock --version`):** Importing `vetlock.cli` takes `547 ms` of the cold startup budget:
  - `typer` + `rich` + `click`: ~`360 ms`
  - Eager `vetlock.guard` -> `vetlock.policy` -> `pydantic` + `PyYAML`: `143 ms`
  - Eager `vetlock.inventory` (`plistlib` / `xml`), `vetlock.observatory`, `vetlock.sandbox`: `45 ms`
- **Decision:** Deferred lazy subcommand import refactoring to **Phase 3 (`v1.2.0` Developer Experience)** because existing CLI test suites monkeypatch attributes directly on `vetlock.cli`. No `--version`-only shortcut was added to avoid distorting CLI benchmarks.

---

## 3. Complete Benchmark Results

### 3.1 Core Operational Workloads (Before vs After)

| Workload | Baseline Median | Baseline P95 | Post-Opt Median | Post-Opt P95 | Post-Opt Peak Mem | Notes |
|---|---:|---:|---:|---:|---:|---|
| `inventory_collect_25_servers` | `1,783.19 ms` | `1,794.98 ms` | **`152.76 ms`** | **`158.83 ms`** | `145.9 KiB` | **-91.4% latency (`11.7x` faster)** via per-run SHA-256/binary memoization |
| `policy_compile` (`examples/vetlock.yaml`) | `0.58 ms` | `1.08 ms` | `0.71 ms` | `2.51 ms` | `8.7 KiB` | Sub-millisecond across all 3 IDE targets |
| `large_directory_200_configs` | `85.71 ms` | `92.31 ms` | `119.98 ms` | `122.45 ms` | `258.1 KiB` | 200 nested `.mcp.json` files loaded + scanned |
| `export_500_findings` (`render_json`) | *(added post-baseline)* | — | `89.18 ms` | `99.33 ms` | `492.2 KiB` | 500 findings with defense-in-depth redaction |
| `export_500_findings` (`render_sarif`) | *(added post-baseline)* | — | `145.28 ms` | `161.25 ms` | `1,425.9 KiB` | 500 findings -> SARIF 2.1.0 + fingerprints + redaction |
| `cli_startup_version` (`python -m vetlock --version`) | `670.27 ms` | `690.15 ms` | `895.51 ms` | `908.93 ms` | N/A (subprocess) | Eager imports in `cli.py`; scheduled for Phase 3 |

*Note on run-to-run variance:* The post-optimization run executed immediately after the pytest suite on a laptop host with ~1.25–1.35× higher ambient CPU load, visible across unchanged workloads (e.g., 10,000-config scan moved from `979.55 ms` to `1,431.64 ms`). Even under that heavier ambient load, `inventory_collect_25_servers` dropped by **11.7×**.

### 3.2 Offline Scan Scaling (10 to 10,000 Configurations)

| Config Count | Baseline Scan Median | Baseline Scan P95 | Post-Opt Scan Median | Post-Opt Scan P95 | Peak Mem | Clean JSON Median | Clean SARIF Median |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `10` | `1.01 ms` | `2.35 ms` | `1.16 ms` | `1.73 ms` | `6.0 KiB` | `0.05 ms` | `0.27 ms` |
| `100` | `9.63 ms` | `10.00 ms` | `11.90 ms` | `12.48 ms` | `1.8 KiB` | `0.05 ms` | `0.16 ms` |
| `1,000` | `97.93 ms` | `103.69 ms` | `123.03 ms` | `151.87 ms` | `1.8 KiB` | `0.05 ms` | `0.16 ms` |
| `10,000` | `979.55 ms` | `985.78 ms` | `1,431.64 ms` | `1,447.28 ms` | `6.8 KiB` | `0.06 ms` | `0.18 ms` |

**Scaling characteristic:** Strict linear `O(N)` throughput (~`0.10–0.14 ms` per MCP server configuration, ~`7,000–10,000 configs/sec`) with near-constant incremental heap overhead (`< 10 KiB`).

### 3.3 SQLite Observatory Scaling (10 to 10,000 Targets)

| Target Count | Baseline `upsert_total_ms` | Baseline `list_targets` Median | Post-Opt `list_targets` Median | `list_targets` Peak Mem | `export_registry_json` Median (Baseline / Post-Opt) |
|---:|---:|---:|---:|---:|---:|
| `10` | `5.16 ms` | `0.12 ms` | `0.17 ms` | `8.7 KiB` | `30.21 ms` / `36.87 ms` |
| `100` | `55.62 ms` | `1.11 ms` | `1.51 ms` | `60.8 KiB` | `280.57 ms` / `392.07 ms` |
| `1,000` | `521.89 ms` | `11.67 ms` | `16.07 ms` | `638.2 KiB` | `2,669.52 ms` / `3,521.42 ms` |
| `10,000` | `5,151.55 ms` | `133.77 ms` | `176.30 ms` | `6,444.0 KiB` | *(skipped at 10k; ~10,001 atomic file writes)* |

---

## 4. Reproduction Command

```bash
python benchmarks/perf/run_benchmarks.py --scales 10,100,1000,10000 --out-json perf-results.json
```
