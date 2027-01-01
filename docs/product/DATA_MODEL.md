# VetLock Local Dashboard — Data Model Specification

**Target Release:** `v1.3.0` (Design Specification — **NOT IMPLEMENTED**)  
**Database Engine:** Local SQLite (`~/.vetlock/dashboard.db`)  
**Pragmas:** `PRAGMA busy_timeout = 5000`, `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA user_version = 1`  
**File Permissions:** Owner-only (`0o600` on database and `-wal`/`-shm` sidecars via `vetlock.redaction.enforce_owner_only_permissions`).

---

## 1. Entity Relationship Diagram

```mermaid
erDiagram
    SCAN_RUNS ||--o{ SCAN_FINDINGS : contains
    SCAN_RUNS ||--o{ SCAN_ERRORS : records
    SCAN_RUNS ||--o{ CONFIG_SNAPSHOTS : captures
    UI_SETTINGS {
        text key PK
        text value_json
        text updated_at
    }
    SCAN_RUNS {
        integer id PK
        text started_at
        text finished_at
        text status
        text vetlock_version
        text workspace_path
        text policy_path
        integer incomplete_scan
        text coverage_json
        text summary_json
        text warnings_json
        text report_json
    }
    SCAN_FINDINGS {
        integer id PK
        integer scan_run_id FK
        text rule_id
        integer severity
        text severity_name
        text target_key
        text tool_name
        text source_path
        text message
        text evidence
        text fingerprint
    }
    SCAN_ERRORS {
        integer id PK
        integer scan_run_id FK
        text target_kind
        text path
        text message
        text failure_code
        integer is_failure
    }
    CONFIG_SNAPSHOTS {
        integer id PK
        integer scan_run_id FK
        text client
        text target_kind
        text target_key
        text source_path
        text sha256
        text metadata_json
        text observed_at
    }
```

---

## 2. Schema DDL (Proposed `user_version = 1`)

```sql
CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    vetlock_version TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    policy_path TEXT,
    incomplete_scan INTEGER NOT NULL DEFAULT 0,
    coverage_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    warnings_json TEXT NOT NULL,
    report_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_started_at
    ON scan_runs (started_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    severity INTEGER NOT NULL,
    severity_name TEXT NOT NULL,
    target_key TEXT NOT NULL,
    tool_name TEXT,
    source_path TEXT,
    message TEXT NOT NULL,
    evidence TEXT NOT NULL,
    fingerprint TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_run_sev
    ON scan_findings (scan_run_id, severity DESC, rule_id);

CREATE INDEX IF NOT EXISTS idx_scan_findings_fingerprint
    ON scan_findings (fingerprint);

CREATE TABLE IF NOT EXISTS scan_errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL,
    path TEXT NOT NULL,
    message TEXT NOT NULL,
    failure_code TEXT,
    is_failure INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS config_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    client TEXT NOT NULL,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('mcp_config', 'skill', 'pin_baseline')),
    target_key TEXT NOT NULL,
    source_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    observed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_config_snapshots_target_time
    ON config_snapshots (target_key, observed_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS ui_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
```

---

## 3. Privacy, Retention & Compatibility Rules

1. **Zero Secret Persistence:** Every string column (`workspace_path`, `source_path`, `message`, `evidence`, `warnings_json`, `report_json`, `metadata_json`) passes through `vetlock.redaction` prior to `INSERT`. Raw environment variable values, HTTP headers, source code, and prompt contents are **never** stored.
2. **Retention Cap:** Default retention keeps the latest `200` scan runs (configurable in `ui_settings`); older rows cascade-delete cleanly and run periodic `PRAGMA incremental_vacuum` to keep disk footprint bounded.
3. **Read-Only Coupling to Observatory & PinStore:** The dashboard **never** writes directly to `~/.vetlock/observatory.db` or `~/.vetlock/pins.json` via raw SQL/JSON — Trust Registry reads open `ObservatoryStore` read-only, and any future pin action invokes `vetlock.pins.PinStore` directly.
4. **Fail-Closed Version Check:** Just like `ObservatoryStore` (`v1.1.0`), `DashboardStore` checks `PRAGMA user_version` **before** enabling WAL mode and refuses to open databases created by a newer incompatible schema version.
