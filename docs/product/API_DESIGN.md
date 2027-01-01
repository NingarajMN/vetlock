# VetLock Local Dashboard — API Design Specification

**Target Release:** `v1.3.0` (Design Specification — **NOT IMPLEMENTED**)  
**Base URL:** `http://127.0.0.1:<port>/api/v1`  
**Authentication:** Mandatory per-session `X-VetLock-Token: <token>` header (generated at `vetlock ui` startup; prevents local CSRF and unauthorized local-port access).

---

## 1. Conventions

- **Content-Type:** `application/json; charset=utf-8` (except SARIF/file downloads).
- **Redaction Invariant:** Every JSON response passes through `vetlock.redaction.redact_json_value()` before serialization.
- **Standard Error Envelope:**
  ```json
  {
    "error": {
      "code": "POLICY_LOAD_ERROR",
      "message": "Redacted human-readable explanation",
      "remediation": "Actionable next step for the developer"
    }
  }
  ```
- **Pagination:** Collection endpoints support `?limit=50&offset=0` (max `limit=500`) and return `{ "items": [...], "total": 123, "limit": 50, "offset": 0 }`.

---

## 2. Endpoints by Domain

### 2.1 Health & Overview
- **`GET /api/v1/health`** — Returns `{ "status": "ok", "vetlock_version": "1.3.0", "offline_mode": true, "telemetry_enabled": false }`.
- **`GET /api/v1/overview`** — Aggregates the 9 required overview metrics from the latest completed scan, live inventory cache, guard status, and pin history:
  - `discovered_clients_count`, `mcp_server_count` (`stdio`, `http`), `installed_skills_count`
  - `findings_by_severity` (`critical`, `high`, `medium`, `low`, `info`)
  - `policy_compliance` (`configured`, `status`, `violation_count`, `policy_path`)
  - `recent_changes` (last 10 config/pin mutations)
  - `last_successful_scan_at`, `scan_completeness` (`complete`, `coverage`, `error_count`)
  - `guard_summary` (`installed_clients`, `managed_clients`, `mdm_active`)

### 2.2 AI Inventory
- **`GET /api/v1/inventory`** — Returns latest redacted `FleetInventoryReport` (`?refresh=true` re-runs `collect_fleet_inventory(all_users=False, verify_signatures=False, include_skills=True)` offline).
- **`GET /api/v1/inventory/clients`** — Per-client breakdown (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Codex, OpenCode, Antigravity).

### 2.3 Scans
- **`GET /api/v1/scans`** — Lists historical scan runs (`id`, `started_at`, `finished_at`, `status`, `workspace_path`, `incomplete_scan`, `summary`, `coverage`).
- **`POST /api/v1/scans`** — Triggers a new **strictly offline** scan (`workspace_path`, `include_configs`, `include_skills`, `include_pins`, `policy_path`). Returns `202 Accepted` with `scan_id`.
- **`GET /api/v1/scans/{scan_id}`** — Returns full scan run metadata, `CoverageStats`, warnings, typed errors (`VL_E001`–`VL_E009`), and summary counts.
- **`GET /api/v1/scans/{scan_id}/diff/{other_scan_id}`** — Returns added, resolved, and unchanged findings matched by deterministic 16-hex `fingerprint`.

### 2.4 Findings & Rule Catalog
- **`GET /api/v1/findings`** — Lists findings across the latest scan (or `?scan_id=<id>`), filterable by `severity`, `rule_id`, `client`, `q` (search), and sortable by `severity`, `rule_id`, `target_key`.
- **`GET /api/v1/findings/{finding_id}`** — Full finding detail merged with `RULE_CATALOG[rule_id]` (`name`, `shortDescription`, `remediation`).
- **`GET /api/v1/rules`** / **`GET /api/v1/rules/{rule_id}`** — Exposes `vetlock.report.RULE_CATALOG` directly (exact parity with `vetlock explain`).

### 2.5 Policies
- **`GET /api/v1/policies/current`** — Loads and returns the active `vetlock.yaml` (resolved via UI setting → MDM `PolicyPath` → `<workspace>/vetlock.yaml`), validation status, and last check findings (`VL401`–`VL404`).
- **`POST /api/v1/policies/check`** — Runs `evaluate_policy()` offline against the specified policy path and returns findings + coverage.
- **`POST /api/v1/policies/compile-preview`** — Runs `compile_policy()` in memory (does not write files unless explicitly requested) and returns compiled JSON previews + full `CompatibilityItem` matrix for Claude Code, GitHub Copilot, and Cursor.

### 2.6 Trust Registry (Local Observatory)
- **`GET /api/v1/registry/targets`** — Read-only paginated query over `~/.vetlock/observatory.db` or configured local `index.json`, filterable by `grade` (`A`–`F`, `U`), `kind`, `freshness_status`, and `q`.
- **`GET /api/v1/registry/targets/{canonical_id_hash}`** — Target trust score breakdown, reasons, freshness, confidence, and recorded `drift_events`.

### 2.7 Configuration History
- **`GET /api/v1/history`** — Chronological timeline of observed MCP config SHA-256 changes, skill SHA-256 changes, and `pins.json` drift (`VL300`–`VL305`), filterable by target and date range.

### 2.8 Guard Status
- **`GET /api/v1/guard/status`** — Calls `guard_status()` across all 4 supported clients (user and `--managed` scopes) plus `load_managed_mdm_settings()`.
- **`GET /api/v1/guard/audit-log`** — Streams/paginates redacted entries from the configured JSONL guard audit log (read-only).

### 2.9 Reports
- **`GET /api/v1/reports/{scan_id}/json`** — Downloads canonical VetLock JSON v1 report (`Content-Disposition: attachment; filename="vetlock-scan-<id>.json"`).
- **`GET /api/v1/reports/{scan_id}/sarif`** — Downloads SARIF 2.1.0 report (`Content-Type: application/sarif+json`, `filename="vetlock-scan-<id>.sarif"`).

### 2.10 Settings
- **`GET /api/v1/settings`** — Returns local dashboard preferences (`workspace_paths`, `policy_path`, `pins_path`, `observatory_db_path`, `guard_audit_log_path`, `theme`).
- **`PUT /api/v1/settings`** — Validates paths (rejecting NUL/symlinks) and persists preferences atomically into `dashboard.db`.
