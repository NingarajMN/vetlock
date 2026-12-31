# VetLock — Production Readiness Assessment (Phase 0 Baseline)

**Baseline Commit:** `19132ee` (`main`, v1.0.0)  
**Assessment Date:** 2026-12-31

---

## 1. Honest Readiness Scorecard (Baseline `v1.0.0`)

| Dimension | Baseline Score (0–10) | Status | Evidence |
|---|---|---|---|
| **Architecture** | **7.5 / 10** | `PARTIALLY VERIFIED` | Clean domain subpackages, strict offline-by-default boundary, centralized SSRF/redaction; penalized by 7× duplicated atomic-write helpers (`F-001`), monolithic `cli.py` (2,923 LOC, 2.2s cold startup), and disconnected MDM template ingestion (`F-004`). |
| **Maintainability** | **7.0 / 10** | `PARTIALLY VERIFIED` | Strong typing hygiene (1 `# type: ignore` in 22k LOC), 0 `TODO`/`FIXME` debt comments, ruff clean; penalized by duplicated I/O primitives, missing stdlib `logging`, missing SQLite schema migrations, and large orchestration functions. |
| **Reliability** | **6.0 / 10** | `FAIL` | Fails deterministically on Windows paths `>= 247` chars (`F-001`, 10 pytest failures under long temp dir); `python -m vetlock` fails (`F-003`); remote CI has not run on `v0.8.0`–`v1.0.0` due to billing block. |
| **Test Quality** | **7.5 / 10** | `PARTIALLY VERIFIED` | 800 tests (23.4k LOC) with strong security regression assertions; penalized by missing coverage reports (`TD-010`), 50-item corpus ceiling, skipped live gVisor (`BLOCKED`), and untested real IDE binaries (`NOT TESTED`). |
| **Documentation** | **6.0 / 10** | `FAIL` | Strong `docs/threat-model.md` and `docs/security-migration-v07.md`; penalized by stale `v0.3.0` `docs/enterprise-deployment.md`, contradictory v0.5/v1.0 gVisor text and unpublished `pipx install vetlock` in `README.md`, and legacy `AgentShield` `docs/PROJECT_PLAN.md`. |
| **Installation Experience** | **5.0 / 10** | `FAIL` | `pipx install vetlock` not yet published on PyPI; local `.venv` metadata stale at `0.2.0`; missing `src/vetlock/__main__.py`; wheel/sdist build & fresh-venv install not yet verified. |
| **Enterprise Readiness** | **5.5 / 10** | `PARTIALLY VERIFIED` | Strong offline policy compiler, `--verify-mdm-perms`, and env-isolated fleet inventory; penalized by MDM `PolicyPath`/`FailMode` not yet ingested at runtime (`PG-001`), untested live MDM enrollment (`NOT TESTED`), and untested live gVisor (`BLOCKED`). |
| **Commercial Readiness** | **4.0 / 10** | `NOT IMPLEMENTED` | Zero customer interviews, zero design partners, no local dashboard or Team SaaS yet, no PyPI release, no community files (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`). |

---

## 2. Production Release Gate Checklist (Baseline vs Target `v1.0.1`)

| Gate | Baseline (`19132ee`) | Target for `v1.0.1` RC |
|---|---|---|
| Windows long-path atomic write compatibility (`85`–`300+` chars) | `FAIL` (`F-001`) | `PASS` |
| CI workflow hardened (read-only perms, timeouts, build/smoke/coverage) | `PARTIALLY VERIFIED` | `PASS` (local YAML validation) / `BLOCKED` (remote runner billing) |
| Strict type checking (`mypy src`) | `BLOCKED` (local WDAC & remote billing) | `BLOCKED` (documented; strict static audit + remove `# type: ignore`) |
| Wheel & sdist packaging + fresh-venv installation + `python -m vetlock` | `NOT TESTED` / `FAIL` (`F-003`) | `PASS` (or `BLOCKED` if offline build backend unavailable, clearly evidenced) |
| Live Linux gVisor execution | `BLOCKED` (no Linux/Docker/`runsc`) | `BLOCKED` + reproducible runbook (`docs/gvisor-validation-runbook.md`) |
| IDE hook lifecycle (isolated temp profiles) & compatibility matrix | `PARTIALLY VERIFIED` | `PASS` (isolated profiles) / `NOT TESTED` (real proprietary binaries) |
| MDM template generation vs. runtime ingestion clarity | `FAIL` (`PG-001` / `TD-008`) | `PASS` (ingestion implemented + 4-layer docs) / `NOT TESTED` (live MDM fleet) |
| Documentation & version consistency (`1.0.1`) | `FAIL` (`TD-002`, `TD-007`, `TD-008`) | `PASS` |

---

## 3. Baseline Release Recommendation

**DO NOT deploy `v1.0.0` (`19132ee`) to production Windows endpoints** until `P0` (`F-001` Windows long-path atomic write failures) and `P1` items (`F-003` `__main__.py`, `F-004` MDM ingestion/docs, `TD-003` packaging & fresh-venv verification, `TD-008` README/enterprise doc accuracy) are resolved in `v1.0.1`, and remote Linux/macOS CI + `mypy --strict` execute green once GitHub Actions allowance resumes or an authorized Linux runner is connected.
