# VetLock Phase 2 (`v1.1.0`) Statement & Branch Coverage Report

**Measured Environment:** `Windows-11-10.0.26300-SP0`, Python `3.15.0`, `pytest 9.2.0`, `pytest-cov 7.1.0` (`COVERAGE_CORE=pytrace`)
**Command:** `python -m pytest tests -m "not ml" -q --cov=vetlock --cov-branch`
**Note:** No coverage pragmas (`# pragma: no cover`) were added to inflate numbers; OS-specific POSIX/macOS branches and live `runsc` container runtime paths remain honestly reported in the table below.

---

## 1. Executive Summary (Baseline `v1.0.1` vs Phase 2 `v1.1.0`)

| Metric | Target | Baseline (`v1.0.1`) | Post-Phase 2 (`v1.1.0`) | Delta | Status |
|---|---:|---:|---:|---:|---|
| Overall statement coverage | `>= 90.0%` | `88.42%` (`9,307 / 10,526`) | **`92.10%`** (`9,726 / 10,560`) | `+3.68 pp` | **PASS** |
| Critical business logic (17 core modules) | `>= 95.0%` | `94.7%` (est.) | **`96.79%`** (`2,416 / 2,496`) | — | **PASS** |
| Overall branch coverage | `>= 85.0%` | `78.88%` (`3,499 / 4,436`) | **`85.16%`** (`3,793 / 4,454`) | `+6.28 pp` | **PASS** |
| Combined line + branch coverage | — | `85.59%` | **`90.04%`** | `+4.45 pp` | **PASS** |
| Non-ML test count (Windows local) | — | `843 passed, 3 skipped, 1 deselected` | **`868 passed, 3 skipped, 1 deselected`** | `+25 tests` | **PASS** |

### Real Defect Caught During Branch Testing

- **`src/vetlock/policy/evaluator.py` (`_host_matches`)**: Branch testing of empty wildcard suffix `"*."` revealed that `rule_host.lower().rstrip(".")` stripped the trailing dot *before* checking `rule.startswith("*.")`, silently converting `"*."` into `"*"` and matching every hostname via `fnmatch.fnmatchcase`. Fixed to check leading `"*."` prior to trailing-dot normalization so `"*."` is cleanly rejected (`False`).

---

## 2. Critical Business Logic Core (17 Modules)

Aggregate across `scanner.py`, `checks/{heuristics,secrets,skills,classifier}.py`, `policy/{compiler,evaluator,schema,validator}.py`, `pins.py`, `redaction.py`, `report.py`, `discovery.py`, `consent.py`, `net_security.py`, and `observatory/{store,scoring}.py`:

- **Statements:** `2,416 / 2,496` = **`96.79%`** (target `95%+`: **PASS**)
- **Branches:** `957 / 1,030` = **`92.91%`** (target `85%+`: **PASS**)

---

## 3. Complete Per-Module Coverage Table (All 54 Source Modules)

| Module | Stmts | Baseline Stmt | Phase 2 Stmt | Branches | Baseline Branch | Phase 2 Branch |
|---|---:|---:|---:|---:|---:|---:|
| `src/vetlock/__init__.py` | 2 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/__main__.py` | 4 | 0.0% | 0.0%* | 2 | 0.0% | 0.0%* |
| `src/vetlock/agents/__init__.py` | 5 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/agents/base.py` | 108 | 89.8% | 89.8% | 28 | 71.4% | 71.4% |
| `src/vetlock/agents/clients.py` | 298 | 77.9% | **89.9%** | 114 | 64.9% | **87.7%** |
| `src/vetlock/agents/vscode_extensions.py` | 414 | 69.1% | **96.6%** | 230 | 59.1% | **96.5%** |
| `src/vetlock/atomic_io.py` | 205 | 84.4% | 84.4% | 82 | 74.4% | 74.4% |
| `src/vetlock/checks/__init__.py` | 3 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/checks/classifier.py` | 100 | 95.0% | 95.0% | 30 | 83.3% | 83.3% |
| `src/vetlock/checks/heuristics.py` | 173 | 96.5% | 96.5% | 78 | 92.3% | 92.3% |
| `src/vetlock/checks/secrets.py` | 46 | 100.0% | 100.0% | 22 | 100.0% | 100.0% |
| `src/vetlock/checks/skills.py` | 203 | 92.6% | 92.6% | 102 | 89.2% | 89.2% |
| `src/vetlock/cli.py` | 960 | 92.7% | 92.7% | 384 | 89.1% | 89.1% |
| `src/vetlock/consent.py` | 61 | 100.0% | 100.0% | 18 | 94.4% | 94.4% |
| `src/vetlock/discovery.py` | 293 | 96.2% | 96.2% | 162 | 90.7% | 90.7% |
| `src/vetlock/errors.py` | 19 | 100.0% | 100.0% | 6 | 100.0% | 100.0% |
| `src/vetlock/guard/__init__.py` | 5 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/guard/evaluator.py` | 528 | 84.3% | **89.8%** | 214 | 72.9% | **81.3%** |
| `src/vetlock/guard/installer.py` | 551 | 83.8% | **90.2%** | 252 | 70.2% | **82.1%** |
| `src/vetlock/guard/toml_editor.py` | 201 | 90.5% | 90.5% | 96 | 80.2% | 80.2% |
| `src/vetlock/inventory/__init__.py` | 5 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/inventory/bundle.py` | 77 | 84.4% | **93.5%** | 26 | 61.5% | **84.6%** |
| `src/vetlock/inventory/collector.py` | 420 | 73.0% | **77.4%** | 140 | 60.2% | **66.4%** |
| `src/vetlock/inventory/mdm.py` | 251 | 85.3% | **87.3%** | 88 | 76.1% | **81.8%** |
| `src/vetlock/mcp_client.py` | 446 | 91.9% | 91.9% | 170 | 83.5% | 83.5% |
| `src/vetlock/models.py` | 112 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/net_security.py` | 201 | 88.1% | **97.5%** | 78 | 80.8% | **92.3%** |
| `src/vetlock/observatory/__init__.py` | 10 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/observatory/client.py` | 427 | 90.2% | **93.0%** | 218 | 79.8% | **84.9%** |
| `src/vetlock/observatory/drift.py` | 343 | 93.3% | 93.3% | 196 | 83.7% | 83.7% |
| `src/vetlock/observatory/harvesters.py` | 179 | 92.7% | 92.7% | 68 | 80.9% | 80.9% |
| `src/vetlock/observatory/models.py` | 39 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/observatory/poller.py` | 208 | 83.2% | **96.2%** | 82 | 69.5% | **90.2%** |
| `src/vetlock/observatory/registry.py` | 360 | 88.1% | **90.0%** | 204 | 76.5% | **79.9%** |
| `src/vetlock/observatory/scoring.py` | 201 | 97.5% | 97.5% | 60 | 91.4% | **91.7%** |
| `src/vetlock/observatory/store.py` | 141 | 100.0% | 100.0% | 28 | 100.0% | 100.0% |
| `src/vetlock/pins.py` | 224 | 92.4% | 92.4% | 68 | 95.6% | 95.6% |
| `src/vetlock/policy/__init__.py` | 6 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/policy/compiler.py` | 138 | 99.3% | 99.3% | 56 | 96.4% | 96.4% |
| `src/vetlock/policy/evaluator.py` | 202 | 81.6% | **98.0%** | 114 | 72.8% | **96.5%** |
| `src/vetlock/policy/schema.py` | 114 | 93.9% | 93.9% | 38 | 81.6% | 81.6% |
| `src/vetlock/policy/validator.py` | 90 | 86.7% | **100.0%** | 52 | 80.8% | **100.0%** |
| `src/vetlock/redaction.py` | 77 | 98.7% | 98.7% | 32 | 96.9% | 96.9% |
| `src/vetlock/report.py` | 118 | 100.0% | 100.0% | 46 | 93.5% | 93.5% |
| `src/vetlock/sandbox/__init__.py` | 9 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/sandbox/env_extractor.py` | 237 | 93.7% | 93.7% | 144 | 80.6% | 80.6% |
| `src/vetlock/sandbox/gvisor_exec.py` | 396 | 86.9% | 86.9% | 158 | 71.5% | 71.5% |
| `src/vetlock/sandbox/honeypot.py` | 360 | 92.2% | 92.2% | 198 | 81.8% | 81.8% |
| `src/vetlock/sandbox/models.py` | 47 | 100.0% | 100.0% | 0 | 100.0% | 100.0% |
| `src/vetlock/sandbox/runner.py` | 419 | 86.4% | 86.4% | 170 | 76.5% | 75.9% |
| `src/vetlock/sandbox/sinkhole.py` | 210 | 80.5% | **95.7%** | 84 | 67.9% | **89.3%** |
| `src/vetlock/sandbox/verdict.py` | 24 | 100.0% | 100.0% | 6 | 100.0% | 100.0% |
| `src/vetlock/scanner.py` | 114 | 97.4% | 97.4% | 46 | 91.3% | 91.3% |
| `src/vetlock/skill_discovery.py` | 176 | 83.0% | **84.7%** | 64 | 82.8% | **87.5%** |

*\*Note on `src/vetlock/__main__.py`: Executed in subprocess by `tests/test_packaging.py::test_python_module_entrypoint_version`, which runs outside the parent `pytest-cov` tracer.*

---

## 4. Remaining Uncovered Areas & Honest Limitations

1. **OS-specific branches on Windows vs POSIX (`inventory/collector.py`, `atomic_io.py`, `guard/installer.py`, `inventory/mdm.py`):** POSIX `pwd.getpwall()`, `os.chmod` permission checks, and symlink `O_NOFOLLOW` branches execute on Linux/macOS CI runners, while Windows `winreg` and `\\?\` extended-path branches execute on Windows runners.
2. **Live gVisor container execution (`sandbox/gvisor_exec.py`, `sandbox/runner.py`):** Live `docker run --runtime=runsc` code paths remain `BLOCKED` pending an authorized Linux host with rootless Docker and `runsc` (see [`docs/gvisor-validation-runbook.md`](../gvisor-validation-runbook.md)).
3. **Optional `[ml]` extra (`checks/classifier.py`):** Deselected via `-m "not ml"` (`1 deselected`) because `torch` and `transformers` are optional dependencies not installed in the base CI or local test environments.
