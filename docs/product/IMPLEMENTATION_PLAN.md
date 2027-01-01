# VetLock Local Dashboard — Implementation Plan (`v1.3.0`)

**Status:** **PLANNED — DO NOT START IMPLEMENTATION UNTIL EXPLICIT PRODUCT APPROVAL**  
**Estimated Duration:** 3–4 engineering sprints (incremental, independently testable milestones)

---

## Milestone 1 — Backend Foundation & Security Middleware (`src/vetlock/dashboard/`)
- **Scope:**
  - Add `[ui]` optional dependency group (`fastapi`, `uvicorn`) in `pyproject.toml`.
  - Implement `DashboardStore` (`src/vetlock/dashboard/store.py`) with WAL, `busy_timeout = 5000`, `user_version = 1` fail-closed check, and `0o600` permissions.
  - Implement FastAPI app (`app.py`) with loopback-only default (`127.0.0.1`), random 256-bit `X-VetLock-Token`, strict `Host`/`Origin` validation, strict offline CSP headers, and centralized response redaction.
  - Add `vetlock ui` CLI subcommand (with `--host 127.0.0.1`, `--port`, `--no-open`).
- **Tests & Exit Gate:** FastAPI `TestClient` security suite verifying CSRF/Origin rejection, Host header rebinding refusal, secret redaction across all API responses, and `mypy --strict` + `ruff` pass.

## Milestone 2 — Read-Only Core APIs (Overview, Inventory, Scans, Findings, Reports)
- **Scope:**
  - Wire thin service layer calling `vetlock.scanner.run_offline_scan`, `vetlock.inventory.collector.collect_fleet_inventory`, `vetlock.report.{RULE_CATALOG,render_json,render_sarif}`, and `vetlock.pins`.
  - Implement `/api/v1/{health,overview,inventory,scans,findings,rules,reports}` with single-flight background scan queue.
- **Tests & Exit Gate:** API contract tests against synthetic fixtures confirming zero business-logic divergence from CLI outputs and exact JSON v1 / SARIF 2.1.0 download parity.

## Milestone 3 — Governance & History APIs (Policies, Registry, History, Guard, Settings)
- **Scope:**
  - Wire `/api/v1/{policies,registry,history,guard,settings}` calling `vetlock.policy.{load_policy,evaluate_policy,compile_policy}`, read-only `ObservatoryStore`, `vetlock.guard.guard_status`, and `load_managed_mdm_settings`.
- **Tests & Exit Gate:** Regression tests verifying read-only safety on `observatory.db`/`pins.json`, symlink path refusal in `/settings`, and honest Grade `U` / incomplete-scan states.

## Milestone 4 — Frontend Scaffold & Core Views (`apps/dashboard-web/`)
- **Scope:**
  - Initialize Vite + React + TypeScript (`strict: true`) + Tailwind CSS + accessible headless primitives + TanStack Query.
  - Implement Light/Dark design tokens, responsive navigation shell, Offline Mode badge, and first 5 views: **Overview**, **AI Inventory**, **Scan Results**, **Findings (+ Remediation Drawer)**, and **Reports**.
- **Tests & Exit Gate:** `tsc --noEmit`, Vitest unit tests, and automated network audit verifying **0 external requests** during load and interaction.

## Milestone 5 — Governance Views, Packaging & End-to-End Verification
- **Scope:**
  - Complete remaining 5 views: **Policies (+ Compatibility Matrix)**, **Trust Registry**, **Configuration History**, **Guard Status**, and **Settings**.
  - Build static frontend assets into `src/vetlock/dashboard/static/`, verify wheel packaging (`python -m build`) serves the SPA completely offline, and run WCAG 2.1 AA accessibility & keyboard navigation audit.
- **Tests & Exit Gate:** Full Python + frontend CI green across Linux/Windows/macOS, fresh-venv wheel smoke test launching `vetlock ui` and probing `/api/v1/health` + `/` offline, and independent review prior to `v1.3.0` release.
