# VetLock — Technical Debt Register (Phase 0 Baseline)

**Baseline Commit:** `19132ee` (`main`, v1.0.0)  
**Assessment Date:** 2026-12-31

---

## 1. Summary Table

| ID | Title | Priority | Affected Area | Effort | Status |
|---|---|---|---|---|---|
| `TD-001` | 7× duplicated atomic file-write helpers (all vulnerable to Windows `MAX_PATH`) | `P0` | `installer.py`, `scoring.py`, `client.py`, `cli.py`, `bundle.py`, `pins.py`, `gvisor_exec.py` | 0.5–1d | `FAIL` |
| `TD-002` | Hardcoded stale `VetLock-Observatory/0.4.0` User-Agent string | `P2` | `src/vetlock/observatory/poller.py:29`, `README.md:19` | 15m | `FAIL` |
| `TD-003` | Stale editable package metadata (`vetlock 0.2.0`) in local `.venv` & missing `pyproject.toml` release metadata | `P1` | `pyproject.toml`, local `.venv` | 0.5d | `FAIL` |
| `TD-004` | Oversized `cli.py` (2,923 LOC) with eager top-level imports (2.2s cold startup) | `P2` | `src/vetlock/cli.py` | 1–2d | `NOT IMPLEMENTED` |
| `TD-005` | Long complex orchestration functions (`run_in_gvisor` 320L, `_run_stateful_probe_detailed` 253L, `scan` 225L) | `P2` | `gvisor_exec.py`, `runner.py`, `cli.py`, `mcp_client.py` | 2d | `NOT IMPLEMENTED` |
| `TD-006` | Single `# type: ignore[return-value]` in `guard/installer.py:141` | `P3` | `src/vetlock/guard/installer.py:141` | 15m | `PARTIALLY VERIFIED` |
| `TD-007` | Legacy `AgentShield` docs & broken absolute `file:///` links in `docs/PROJECT_PLAN.md` | `P2` | `docs/PROJECT_PLAN.md`, `docs/superpowers/specs/2026-12-25-agentshield-design.md` | 0.5d | `FAIL` |
| `TD-008` | Outdated `docs/enterprise-deployment.md` (stuck at `v0.3.0`) and contradictory v0.5/v1.0 gVisor text in `README.md` | `P1` | `docs/enterprise-deployment.md`, `README.md`, `examples/vetlock.yaml` | 0.5d | `FAIL` |
| `TD-009` | Zero stdlib `logging` adoption and missing SQLite `busy_timeout` / `user_version` migrations | `P2` | `src/vetlock/observatory/store.py`, `src/vetlock/**` | 1.5d | `NOT IMPLEMENTED` |
| `TD-010` | Untracked runtime test coverage (`pytest-cov` not in `[project.optional-dependencies].dev` or CI) | `P1` | `pyproject.toml`, `.github/workflows/ci.yml` | 0.5d | `NOT IMPLEMENTED` |

---

## 2. Detailed Technical Debt Findings

### TD-001: Seven Duplicated Atomic File-Write Implementations
- **Priority:** `P0`
- **Affected Files:** `src/vetlock/guard/installer.py`, `src/vetlock/observatory/scoring.py`, `src/vetlock/observatory/client.py`, `src/vetlock/cli.py` (2 helpers), `src/vetlock/inventory/bundle.py`, `src/vetlock/pins.py`, `src/vetlock/sandbox/gvisor_exec.py`
- **Supporting Evidence:** Code scan confirmed 7 separate temp-file + `os.replace` implementations with inconsistent security flags (some use `O_NOFOLLOW`, some use `NamedTemporaryFile`, some use `mkstemp`), inconsistent cleanup, and identical Windows `MAX_PATH` bugs (`prefix=f".{path.name}."`).
- **User Impact:** Causes Windows long-path crashes and increases security regression surface across file-writing commands.
- **Recommended Action:** Extract `src/vetlock/atomic_io.py` and migrate all 7 callers cleanly in Phase 1 (`VL-001`).
- **Estimated Effort:** 0.5–1 day.
- **Acceptance Criteria:** Single shared atomic-write & Windows extended-path helper used across all callers with full regression test coverage.
- **Current Status:** `FAIL` (targeted for Phase 1 `VL-001`).

### TD-002: Hardcoded `VetLock-Observatory/0.4.0` User-Agent
- **Priority:** `P2`
- **Affected Files:** `src/vetlock/observatory/poller.py:29`, `README.md:19`, `tests/test_observatory_poller.py` (check assertions)
- **Supporting Evidence:** `RESEARCH_USER_AGENT = "VetLock-Observatory/0.4.0 (+https://vetlock.dev/observatory-optout)"` is hardcoded rather than derived from `vetlock.__version__`.
- **User Impact:** Remote server operators see outdated version `0.4.0` in HTTP logs instead of `1.0.1`.
- **Recommended Action:** Derive `RESEARCH_USER_AGENT = f"VetLock-Observatory/{__version__} (+https://vetlock.dev/observatory-optout)"` and update README/tests.
- **Estimated Effort:** 15 minutes.
- **Acceptance Criteria:** `RESEARCH_USER_AGENT` automatically tracks `vetlock.__version__` and passes poller/harvester tests.
- **Current Status:** `FAIL` (targeted for Phase 1 `VL-009`).

### TD-003: Incomplete Packaging Metadata & Stale Local Editable Metadata
- **Priority:** `P1`
- **Affected Files:** `pyproject.toml`, local `.venv`
- **Supporting Evidence:** `pip list` reports `vetlock 0.2.0` in `.venv` while `pyproject.toml` declares `1.0.0`. `pyproject.toml` lacks `authors`, `keywords`, `classifiers`, `project.urls`, and `build`/`pytest-cov` in `dev` extras, and retains the v0.1 one-line description. `hatchling` and `build` are absent from the local environment.
- **User Impact:** Built wheel/sdist metadata would appear incomplete on PyPI; `importlib.metadata.version("vetlock")` returns stale `0.2.0` in stale dev installs; `python -m vetlock` fails due to missing `__main__.py`.
- **Recommended Action:** Complete `pyproject.toml` metadata, add `src/vetlock/__main__.py`, verify wheel + sdist build and fresh-venv installs (`VL-004`, `VL-005`).
- **Estimated Effort:** 0.5 day.
- **Acceptance Criteria:** `pyproject.toml` metadata complete and consistent; wheel + sdist build cleanly; fresh venv install passes `importlib.metadata.version("vetlock") == "1.0.1"` and CLI smoke tests.
- **Current Status:** `FAIL` (targeted for Phase 1 `VL-004` / `VL-005`).

### TD-004: Eager Imports & Monolithic Size in `src/vetlock/cli.py`
- **Priority:** `P2`
- **Affected Files:** `src/vetlock/cli.py` (2,923 LOC)
- **Supporting Evidence:** Cold `vetlock --version` takes 2.2s due to importing every subcommand subsystem unconditionally at import time.
- **User Impact:** Slower interactive CLI responsiveness and higher per-invocation latency for `vetlock guard eval` IDE hooks.
- **Recommended Action:** Benchmark cold startup in Phase 2 (`v1.1.0`), introduce lazy imports for subcommands, and split `cli.py` into focused subcommand modules cleanly without changing public `vetlock.cli:app`.
- **Estimated Effort:** 1–2 days.
- **Acceptance Criteria:** Measurable cold-startup reduction (`<300 ms` target for `--version` / `guard eval`) with zero CLI regressions.
- **Current Status:** `NOT IMPLEMENTED` (deferred to Phase 2/3 per stabilization-first mandate).

### TD-005: Complex Multi-Responsibility Functions
- **Priority:** `P2`
- **Affected Files:** `src/vetlock/sandbox/gvisor_exec.py` (`run_in_gvisor`, 320L), `src/vetlock/sandbox/runner.py` (`_run_stateful_probe_detailed`, 253L), `src/vetlock/cli.py` (`scan`, 225L), `src/vetlock/mcp_client.py` (`_run_with_session`, 177L)
- **Supporting Evidence:** AST metrics identified 4 functions exceeding 175 lines combining input validation, process/session orchestration, error mapping, and report assembly.
- **User Impact:** Higher defect risk when modifying live inspection or sandbox orchestration paths.
- **Recommended Action:** Refactor opportunistically only when modifying those functions or during v1.1.0 testing/coverage pass (avoid unnecessary churn during v1.0.1 stabilization).
- **Estimated Effort:** 2 days.
- **Acceptance Criteria:** Each orchestration stage is unit-testable in isolation without behavior change.
- **Current Status:** `NOT IMPLEMENTED`.

### TD-006: Unnecessary `# type: ignore[return-value]` in `guard/installer.py`
- **Priority:** `P3`
- **Affected Files:** `src/vetlock/guard/installer.py:141`
- **Supporting Evidence:** Static grep found only 1 `# type: ignore` in the entire 22,214-LOC codebase (`return client  # type: ignore[return-value]`).
- **User Impact:** Negligible; replaceable with an explicit `dict[str, ClientName]` lookup table for zero `# type: ignore` comments across `src/`.
- **Recommended Action:** Replace with typed dict lookup in Phase 1 (`VL-003`).
- **Estimated Effort:** 15 minutes.
- **Acceptance Criteria:** Zero `# type: ignore` comments in `src/vetlock/guard/installer.py`.
- **Current Status:** `PARTIALLY VERIFIED` (targeted for Phase 1 `VL-003`).

### TD-007: Legacy `AgentShield` Naming & Broken Absolute Links in Historical Docs
- **Priority:** `P2`
- **Affected Files:** `docs/PROJECT_PLAN.md`, `docs/superpowers/specs/2026-12-25-agentshield-design.md`
- **Supporting Evidence:** `docs/PROJECT_PLAN.md` still refers to `AgentShield` / `agentshield` and contains hardcoded `file:///C:/Users/nnyam/.../scratch/agentshield/...` links that do not exist.
- **User Impact:** Confuses contributors and reviewers inspecting `docs/`.
- **Recommended Action:** Add a clear historical-archive banner to `docs/PROJECT_PLAN.md` (preserving history without fabricating edits) and direct readers to `README.md`, `docs/PROJECT_STATUS.md`, and `docs/assessment/IMPLEMENTATION_ROADMAP.md`.
- **Estimated Effort:** 30 minutes.
- **Acceptance Criteria:** No misleading active links or unlabelled legacy naming in top-level `docs/`.
- **Current Status:** `FAIL` (targeted for Phase 1 `VL-009`).

### TD-008: Stale Enterprise Deployment Guide & Contradictory README Claims
- **Priority:** `P1`
- **Affected Files:** `docs/enterprise-deployment.md`, `README.md`
- **Supporting Evidence:** `docs/enterprise-deployment.md` is titled `(v0.3.0)` and omits `vetlock guard --managed`, `vetlock inventory mdm-template`, and `vetlock policy check --verify-mdm-perms`. `README.md:62` still describes `--runtime gvisor` as a "command generator" while lines 26/34 describe real container execution, and `README.md` recommends `pipx install vetlock` despite VetLock not yet being published on PyPI.
- **User Impact:** Misleads first-time developers (failing `pipx install vetlock`) and enterprise admins following deployment guidance.
- **Recommended Action:** Update `README.md` (clearly distinguish local source/wheel install vs future PyPI release, fix v0.5 gVisor carryover line, align versions) and update `docs/enterprise-deployment.md` for `v1.0.1` (`VL-008`, `VL-009`).
- **Estimated Effort:** 0.5 day.
- **Acceptance Criteria:** Every command, version reference, and product claim in `README.md` and `docs/enterprise-deployment.md` matches verified `v1.0.1` behavior.
- **Current Status:** `FAIL` (targeted for Phase 1 `VL-008` / `VL-009`).

### TD-009: Missing Structured Logging & SQLite Operational Hardening
- **Priority:** `P2`
- **Affected Files:** `src/vetlock/observatory/store.py`, `src/vetlock/**`
- **Supporting Evidence:** Zero `logging` imports in `src/vetlock/`; `ObservatoryStore` omits `PRAGMA busy_timeout` and `PRAGMA user_version`.
- **User Impact:** Harder field diagnostics and potential lock contention under concurrent CLI invocations.
- **Recommended Action:** Add `PRAGMA busy_timeout = 5000` and `PRAGMA user_version` in v1.1.0; adopt redacted stdlib `logging` in v1.2.0.
- **Estimated Effort:** 1.5 days.
- **Acceptance Criteria:** Lock-contention test passes; debug logging emits zero unredacted secrets.
- **Current Status:** `NOT IMPLEMENTED`.

### TD-010: Missing Coverage Instrumentation & CI Packaging Checks
- **Priority:** `P1`
- **Affected Files:** `pyproject.toml`, `.github/workflows/ci.yml`
- **Supporting Evidence:** Neither `pytest-cov` nor `build` is configured in `dev` extras or `.github/workflows/ci.yml`; CI does not currently emit JUnit XML artifacts, coverage reports, wheel/sdist build verification, or fresh-venv CLI smoke tests.
- **User Impact:** Regressions in packaging, entry points, or test coverage can slip into release tags undetected.
- **Recommended Action:** Harden `.github/workflows/ci.yml` (`VL-002`) with read-only permissions, timeouts, JUnit XML & coverage artifacts, wheel/sdist build, fresh-venv install, and CLI smoke tests.
- **Estimated Effort:** 0.5 day.
- **Acceptance Criteria:** Validated CI workflow includes build + fresh-venv + smoke-test + coverage steps while preserving cost-optimized Ubuntu PR / tag cross-platform matrix.
- **Current Status:** `NOT IMPLEMENTED` (targeted for Phase 1 `VL-002`).
