# VetLock — Production & Product Implementation Roadmap

**Created:** 2026-12-31  
**Baseline:** `v1.0.0` (`19132ee`)

---

## Phase Overview

| Phase | Target Version | Objective | Current Status |
|---|---|---|---|
| **Phase 0** | Baseline (`1.0.0`) | Full repository, architecture, technical debt, test, and readiness assessment | `PASS` (this document set) |
| **Phase 1** | **`v1.0.1`** | Production stabilization: Windows long paths, CI hardening, strict typing audit, packaging & fresh installs, IDE lifecycle matrix, MDM ingestion & docs, gVisor runbook | `IN PROGRESS` |
| **Phase 2** | `v1.1.0` | Testing & quality engineering: 90%+ statement / 85%+ branch coverage, 1,000+ evaluation corpus governance, 10–10,000 config performance benchmarks, SQLite `busy_timeout`/`user_version` | `PENDING` (awaiting Phase 1 review) |
| **Phase 3** | `v1.2.0` | Developer experience: CLI lazy-import startup optimization, modular `cli/` split, complete `docs/*` handbook, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md` | `PENDING` |
| **Phase 4** | `v1.3.0` | Local Dashboard Design (`docs/product/*` PRD, FastAPI + React/Vite/Tailwind architecture, API & data model, UX spec) — design first, build only after approval | `PENDING` |
| **Phase 5** | Enterprise Design | Enterprise architecture (`docs/enterprise/*` PRD, modular monolith, enrollment, privacy, capacity, cost, MVP scope) — no unvalidated implementation | `PENDING` |
| **Phase 6** | Market Validation | Competitive research (`docs/market/*`), ICP, interview guide, pricing hypotheses, 20-interview / 5-design-partner / 3-pilot plan | `PENDING` |
| **Phase 7** | Public OSS Launch | Issue/PR templates, launch posts, blog/tutorial drafts, release readiness (external publishing requires explicit approval) | `PENDING` |

---

## Phase 1 (`v1.0.1`) Task Breakdown

| Task ID | Title | Priority | Dependencies | Acceptance Criteria |
|---|---|---|---|---|
| `VL-001` | Windows long-path atomic I/O compatibility | `P0` | Phase 0 | Shared `src/vetlock/atomic_io.py` fixes all 7 atomic writers & `pins.py` corrupt backup; regression tests pass across 85–300+ char paths, Unicode, spaces, deep nesting, existing files, and failure cleanup without OS registry changes. |
| `VL-002` | CI workflow hardening & failure root-cause audit | `P1` | Phase 0 | Verbatim billing root cause recorded for runs `52977203382` & `52491590497`; `.github/workflows/ci.yml` adds read-only perms, timeouts, JUnit XML & coverage artifacts, wheel/sdist build, fresh-venv install, and CLI smoke tests while preserving cost-optimized matrix. |
| `VL-003` | Strict type-checking audit & `# type: ignore` cleanup | `P1` | `VL-001` | WDAC blocker recorded without circumvention; zero `# type: ignore` comments in `src/vetlock/`; static typing audit verifies Python 3.12 `mypy --strict` readiness across all modified and existing modules. |
| `VL-004` | Package metadata, `__main__.py`, changelog & release docs | `P1` | `VL-001` | `pyproject.toml` bumped to `1.0.1` with complete metadata; `src/vetlock/__main__.py` enables `python -m vetlock`; wheel/sdist build verified (or explicitly classified if offline backend missing); `CHANGELOG.md`, release checklist, SBOM/provenance & PyPI trusted publishing docs added. |
| `VL-005` | Fresh virtual environment installation & CLI smoke tests | `P1` | `VL-004` | Fresh venv install + uninstall + CLI smoke tests executed and recorded across available installation scenarios (local wheel, core, `[live]`, dev). |
| `VL-006` | Live gVisor environment check & validation runbook | `P1` | Phase 0 | Absence of Linux/Docker/`runsc` verified; reproducible `docs/gvisor-validation-runbook.md` created; live gVisor status honestly marked `BLOCKED`. |
| `VL-007` | Isolated IDE integration lifecycle verification & matrix | `P1` | `VL-001` | All 4 IDEs (Claude Code, Cursor, Codex, Copilot) verified on isolated temporary profiles across install/status/reinstall/policy/backup/uninstall/recovery/missing/unsupported; `docs/ide-compatibility-matrix.md` distinguishes fixture vs real IDE binary verification. |
| `VL-008` | Enterprise MDM configuration ingestion & deployment docs | `P1` | `VL-001` | Read-only `load_managed_mdm_settings()` ingests `PolicyPath` & `FailMode` from macOS Managed Preferences plist and Windows `HKLM\SOFTWARE\Policies\VetLock` into `vetlock guard eval` / `status` (explicit CLI flags take precedence); `docs/enterprise-deployment.md` updated to `v1.0.1` with clear 4-layer separation. |
| `VL-009` | Documentation consistency & version alignment | `P1` | `VL-004`–`VL-008` | `README.md`, `docs/threat-model.md`, `docs/enterprise-deployment.md`, `docs/PROJECT_PLAN.md`, `examples/vetlock.yaml`, and `observatory/poller.py` User-Agent aligned cleanly to `v1.0.1` with accurate claims. |
| `VL-010` | Final verification, self-review & release readiness report | `P0` | `VL-001`–`VL-009` | Full test suite (default + long temp dir), `ruff check .`, package/install verification, full git diff self-review, updated `docs/PROJECT_STATUS.md`, and complete Phase 1 final report delivered without merging/tagging/publishing. |
