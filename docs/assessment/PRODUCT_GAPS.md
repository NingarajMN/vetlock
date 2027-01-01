# VetLock — Product Gaps Assessment (Phase 0 Baseline)

**Baseline Commit:** `19132ee` (`main`, v1.0.0)  
**Assessment Date:** 2026-12-31

---

## 1. Gap Summary

| ID | Title | Priority | Affected Area | Effort | Status |
|---|---|---|---|---|---|
| `PG-001` | MDM templates generate `PolicyPath` / `FailMode` keys that the CLI/guard runtime does not read | `P1` | `inventory/mdm.py`, `guard/evaluator.py`, `cli.py` | 0.5d | `NOT IMPLEMENTED` |
| `PG-002` | README advertises `pipx install vetlock` before PyPI publication | `P1` | `README.md` | 15m | `FAIL` |
| `PG-003` | No live Linux + gVisor (`runsc`) E2E verification executed yet | `P1` | `sandbox/gvisor_exec.py`, `tests/test_gvisor_exec.py` | 0.5d (on Linux) | `BLOCKED` |
| `PG-004` | No automated live verification against real proprietary IDE binaries (Claude Code, Cursor, Codex, Copilot) | `P1` | `guard/installer.py`, `guard/evaluator.py` | 1–2d | `NOT TESTED` |
| `PG-005` | Small internal regression corpus (50 fixtures) — insufficient for external accuracy claims | `P2` | `tests/fixtures/corpus/` | 1–2w | `PARTIALLY VERIFIED` |
| `PG-006` | No performance benchmark suite (startup, 10–10,000 configs, memory, SQLite) | `P2` | `benchmarks/` (not yet created) | 2–3d | `NOT IMPLEMENTED` |
| `PG-007` | Missing community/OSS release essentials (`CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`, GitHub templates) | `P2` | Repo root, `.github/` | 1d | `NOT IMPLEMENTED` |
| `PG-008` | No local interactive dashboard UI for non-CLI stakeholders | `P3` | Planned Phase 4 (`v1.3.0`) | 2–3w | `NOT IMPLEMENTED` |
| `PG-009` | No centralized enterprise fleet control plane / SSO / RBAC / SIEM pipeline | `P3` | Planned Phase 5 | 4–8w | `NOT IMPLEMENTED` |
| `PG-010` | Linux ELF binary signature verification returns `unverified` (SHA-256 only) | `P3` | `inventory/collector.py` | 2–3d | `PARTIALLY VERIFIED` |

---

## 2. Detailed Product Gap Findings

### PG-001: Disconnected MDM Configuration Lifecycle (Template Generation vs. Runtime Ingestion)
- **Priority:** `P1`
- **Affected Files:** `src/vetlock/inventory/mdm.py`, `src/vetlock/guard/evaluator.py`, `src/vetlock/cli.py`, `docs/enterprise-deployment.md`
- **Supporting Evidence:** `vetlock inventory mdm-template` writes `PolicyPath` and `FailMode` to macOS `.mobileconfig` (`dev.vetlock.managed`), Intune OMA-URI (`HKLM/SOFTWARE/Policies/VetLock`), and Windows GPO `.reg`, yet no module in `src/vetlock/` reads those managed keys at runtime.
- **User Impact:** Enterprise evaluators testing MDM templates cannot observe managed `PolicyPath` / `FailMode` taking effect in `vetlock guard eval` or `vetlock guard status`.
- **Recommended Action:** Implement read-only `load_managed_mdm_settings()` ingestion for macOS Managed Preferences plist and Windows Registry `HKLM\SOFTWARE\Policies\VetLock` (with test overrides and clear CLI-flag precedence), wire into `vetlock guard eval` / `vetlock guard status`, and document the 4 deployment maturity layers honestly in `docs/enterprise-deployment.md`.
- **Estimated Effort:** 0.5 day.
- **Acceptance Criteria:** Explicit tests prove `PolicyPath` and `FailMode` are ingested from mocked macOS plist & Windows Registry when CLI flags are omitted, while real enterprise MDM enrollment remains clearly classified as `NOT TESTED`.
- **Current Status:** `NOT IMPLEMENTED` (targeted for Phase 1 `VL-008`).

### PG-002: README Installation Instructions Assume Unpublished PyPI Package
- **Priority:** `P1`
- **Affected Files:** `README.md`
- **Supporting Evidence:** `README.md` lists `pipx install vetlock` and `python -m pip install vetlock` as primary install commands, but `vetlock` has not been published to PyPI yet.
- **User Impact:** A new developer following `README.md` immediately hits a package-not-found error or installs an unrelated package if name squatting occurs.
- **Recommended Action:** Update `README.md` to present verified local wheel / Git checkout installation first, explicitly label PyPI `pipx install vetlock` as pending PyPI release, and prepare release/PyPI trusted publishing documentation (`VL-004`, `VL-009`).
- **Estimated Effort:** 30 minutes.
- **Acceptance Criteria:** Every documented installation command works verbatim against the current repository state.
- **Current Status:** `FAIL` (targeted for Phase 1 `VL-009`).

### PG-003: Unverified Live Rootless Docker + gVisor Execution
- **Priority:** `P1`
- **Affected Files:** `src/vetlock/sandbox/gvisor_exec.py`, `tests/test_gvisor_exec.py`
- **Supporting Evidence:** All 13 mocked unit tests pass, but the live `@pytest.mark.gvisor` test is skipped on this Windows host (no Docker, no WSL2, no `runsc`). Also, default image `python:3.12-slim` does not include `strace` or a sinkhole wrapper, meaning full `VL501`/`VL503`/`VL504`/`VL505` requires an instrumented container image/entrypoint.
- **User Impact:** Cannot claim production-verified live gVisor container execution until executed on a real Linux host with rootless Docker + `runsc`.
- **Recommended Action:** Produce a reproducible Linux validation runbook (`docs/gvisor-validation-runbook.md`), keep status honestly marked `BLOCKED` / `PARTIALLY VERIFIED`, and do not claim live validation from mocked tests (`VL-006`).
- **Estimated Effort:** 0.5 day (runbook now) + 0.5 day (live run once Linux host available).
- **Acceptance Criteria:** Clear, reproducible Linux validation runbook committed and linked from docs; live status honestly recorded as `BLOCKED`.
- **Current Status:** `BLOCKED` (infrastructure unavailable on Windows host).

### PG-004: Proprietary IDE Binary Integration Not Automated
- **Priority:** `P1`
- **Affected Files:** `src/vetlock/guard/installer.py`, `src/vetlock/guard/evaluator.py`, `src/vetlock/policy/compiler.py`
- **Supporting Evidence:** All 99 guard tests and policy compiler tests verify file generation, schema compliance, round-trip uninstall, and fixture hook payloads — none execute live Claude Code, Cursor, Codex, or GitHub Copilot IDE binaries.
- **User Impact:** Vendor schema changes in new IDE releases could break hook invocation or native policy enforcement silently.
- **Recommended Action:** Run isolated temporary-profile lifecycle verification (`VL-007`), build an explicit IDE compatibility matrix separating fixture verification from real IDE binary verification, and keep real binary verification classified as `NOT TESTED`.
- **Estimated Effort:** 0.5 day (matrix & isolated lifecycle verification).
- **Acceptance Criteria:** Compatibility matrix published with explicit `Fixture Verified` vs `Real IDE Binary Verified` columns.
- **Current Status:** `NOT TESTED` (real binaries); `PARTIALLY VERIFIED` (fixtures).

### PG-005: Detection Evaluation Corpus Too Small for External Accuracy Claims
- **Priority:** `P2`
- **Affected Files:** `tests/fixtures/corpus/`, `tests/test_corpus.py`
- **Supporting Evidence:** Corpus contains 50 fixtures (15 benign MCP, 15 malicious MCP, 10 benign skills, 10 malicious skills).
- **User Impact:** Sufficient as an internal regression floor (as README already notes), but inadequate for statistical precision/recall/FPR claims with enterprise buyers.
- **Recommended Action:** Build a versioned, provenance-tracked 1,000+ sample evaluation governance framework in Phase 2 (`v1.1.0`).
- **Estimated Effort:** 1–2 weeks.
- **Acceptance Criteria:** Versioned dataset metadata, dev/eval split, reproducible precision/recall/F1/FPR/FNR report with confidence intervals.
- **Current Status:** `PARTIALLY VERIFIED` (50-item regression floor only).

### PG-006 through PG-010: Planned Post-Stabilization Product Milestones
- **PG-006 (Benchmarks):** Planned for Phase 2 (`v1.1.0`) — 10 to 10,000 config workloads. Status: `NOT IMPLEMENTED`.
- **PG-007 (OSS Community/DX Docs):** `CHANGELOG.md` and release checklist started in Phase 1 (`v1.0.1`); full `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`, and `docs/*` overhaul planned for Phase 3 (`v1.2.0`) & Phase 7. Status: `NOT IMPLEMENTED`.
- **PG-008 (Local Dashboard):** Design specification planned for Phase 4 (`v1.3.0`); no implementation during stabilization. Status: `NOT IMPLEMENTED`.
- **PG-009 (Enterprise Control Plane):** Architecture specification planned for Phase 5; no implementation during stabilization. Status: `NOT IMPLEMENTED`.
- **PG-010 (Linux ELF Signature Verification):** Linux ELF binaries currently return SHA-256 + `unverified`; GPG/cosign/dpkg/rpm verification deferred to post-v1.1. Status: `PARTIALLY VERIFIED`.
