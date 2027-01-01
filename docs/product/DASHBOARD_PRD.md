# VetLock Local Dashboard — Product Requirements Document (PRD)

**Target Release:** `v1.3.0` (Design Specification — **NOT IMPLEMENTED**, pending product approval)  
**Owner:** Product & Engineering  
**License:** Apache-2.0 (Community Edition — free, local-first, open source)

---

## 1. Problem Statement

VetLock (`v1.2.0`) provides deep CLI coverage across offline scanning, cryptographic pinning, policy compilation, guard hooks, fleet inventory, Observatory trust scores, and behavioral sandboxing. However, developers and security engineers reviewing dozens of MCP servers, skills, historical configuration changes, and SARIF findings in a terminal face friction:

- Comparing findings across multiple AI clients and repositories requires parsing large JSON outputs or switching terminals.
- Tracking configuration drift, pin baselines, and guard hook health over time is easier visually than through repeated CLI queries.
- Explaining risk posture to engineering leads or security reviewers requires visual summaries and one-click report exports without uploading confidential workspace data to a third-party cloud SaaS.

---

## 2. Product Vision & Non-Negotiable Constraints

**Vision:** Provide an enterprise-grade, **100% local, offline-capable web UI** (`vetlock ui` / `vetlock dashboard`) that visualizes and orchestrates VetLock's existing Python engine on `127.0.0.1` without ever requiring a cloud account or transmitting local data.

### Mandatory Invariants
1. **Local-first & offline-capable:** Must work completely offline in air-gapped environments (bundled static frontend assets; zero external CDN fonts, icons, or scripts).
2. **Loopback binding by default:** Bind strictly to `127.0.0.1` with a per-session random bearer token / CSRF protection; never expose to `0.0.0.0` by default.
3. **Zero telemetry:** Zero analytics, error reporting, or silent outbound calls.
4. **Zero duplicated security logic:** Every scan, policy check, pin diff, inventory collection, and rule explanation calls existing `src/vetlock/` Python modules directly.
5. **CLI parity & compatibility:** Everything shown in the dashboard remains 100% accessible from the CLI; CLI workflows never depend on the dashboard daemon.
6. **Zero fabricated data:** Empty states must honestly display zero counts and clear next actions — never mock customer telemetry or placeholder scores.
7. **Consent preserved:** Opt-in live MCP `--connect` or sandbox execution remains explicitly disabled by default and requires explicit per-target UI confirmation mirroring `vetlock.consent`.

---

## 3. Target Personas

| Persona | Primary Jobs-to-Be-Done |
|---|---|
| **Individual Developer / Tech Lead** | Inspect discovered AI clients & MCP servers, triage scan findings with remediation guidance (`RULE_CATALOG`), approve pin baselines, and verify guard hook status. |
| **AppSec / DevSecOps Engineer** | Review historical scan trends, test `vetlock.yaml` policies against local workspaces, inspect IDE compatibility matrices, and export redacted JSON / SARIF 2.1.0 reports. |
| **Platform / IT Security Evaluator** | Inspect local fleet inventory metadata, verify MDM `PolicyPath` / `FailMode` ingestion status, and evaluate VetLock before enterprise rollout. |

---

## 4. Functional Scope (10 Dashboard Sections)

### 4.1 Overview (Landing Page)
Displays real local state from the latest completed scan and live host inspection:
1. Total discovered AI clients (across the 9 supported `AgentDiscoverer` clients)
2. MCP server count (split by stdio vs HTTP/remote transport)
3. Installed skill & rule count (`SKILL.md`, companion scripts, workspace rules)
4. Findings breakdown by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`)
5. Policy compliance summary (`vetlock.yaml` pass/fail + `VL401`–`VL404` count)
6. Recent configuration & pin baseline changes (local timeline)
7. Last successful scan timestamp
8. Scan completeness badge (`Complete` vs `Incomplete` with exact `CoverageStats` and `VL_E001`–`VL_E009` failures)
9. Guard hook installation status across Claude Code, Cursor, Codex, and GitHub Copilot (user vs `--managed`)

### 4.2 AI Inventory
Searchable, filterable inventory of discovered AI clients, MCP servers, stdio binary SHA-256 / OS signature status, environment variable **key names only** (never values), and installed skills. Calls `vetlock.inventory.collector.collect_fleet_inventory`.

### 4.3 Scan Results
History of local scan runs stored in SQLite, trigger button for offline scans (with workspace selector), live status indicator, exact `CoverageStats`, warnings, errors (`VL_E001`–`VL_E009`), and side-by-side run diffing.

### 4.4 Findings
Filterable table by severity, rule ID (`VL001`–`VL603`), client, target, and status; detail drawer displaying redacted evidence, source file path, deterministic fingerprint, and built-in remediation steps from `vetlock.report.RULE_CATALOG`.

### 4.5 Policies
Inspect loaded `vetlock.yaml` (local or MDM `PolicyPath`), run offline `evaluate_policy()`, preview cross-IDE compilation (`claude-code`, `copilot`, `cursor`) and compatibility matrix (`supported`/`partial`/`unsupported`/`requires_admin_deployment`) via `compile_policy()`.

### 4.6 Trust Registry
Browse locally cached Observatory SQLite targets (`~/.vetlock/observatory.db`) or local `index.json` feeds: Grades `A`–`F` and honest `U` (`UNRATED`, `score: null`), freshness status (`fresh`/`stale`/`expired`/`never_polled`), confidence levels, and longitudinal `drift_events`.

### 4.7 Configuration History
Chronological timeline of `pins.json` baselines, config SHA-256 snapshots across runs, and detected mutations (`VL301`–`VL305`), allowing side-by-side metadata diffs without storing raw secrets.

### 4.8 Guard Status
Read-only status view of `vetlock guard status` across Claude Code, Cursor, Codex, and Copilot (user & `--managed` scopes), active MDM `PolicyPath`/`FailMode` provenance, and recent redacted `--audit-log` JSONL events (opt-in install/uninstall actions require explicit confirmation dialog).

### 4.9 Reports
One-click download of redacted VetLock JSON v1 (`render_json`) and SARIF 2.1.0 (`render_sarif`) reports from any historical scan run, plus copyable CLI reproduction commands.

### 4.10 Settings
Configure local workspace scan paths, policy file path, `pins.json` path, Observatory DB path, theme preference (`light` / `dark` / `system`), and inspect privacy guarantees (explicit indicator confirming offline-only mode and zero telemetry).

---

## 5. Non-Goals (`v1.3.0`)
- Multi-tenant authentication, SSO, RBAC, or centralized cloud fleet aggregation (deferred to Phase 5 Enterprise specification).
- Billing, licensing gates, or telemetry collection.
- Editing raw MCP server secrets inside the browser UI.
- Automatic background live `--connect` polling without explicit user initiation.

---

## 6. Success Criteria (Once Approved & Built)
- First-time user launches `vetlock ui` offline and views real workspace inventory & scan findings in `< 3` seconds with zero external network requests (verified via browser network audit).
- `100%` of security calculations delegate to existing `vetlock.*` Python modules (`0` duplicated rule or redaction logic in TypeScript).
- WCAG 2.1 AA contrast compliance across Light and Dark themes; full keyboard navigation.
- Zero raw secret values emitted in any API response or stored in the local dashboard SQLite database (verified by automated redaction regression tests).
