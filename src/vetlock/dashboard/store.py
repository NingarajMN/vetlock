"""Local SQLite persistence for the VetLock dashboard (scan history, snapshots, settings).

Every string persisted here passes through :mod:`vetlock.redaction` first. The database is
created owner-only (``0o600`` on POSIX), uses WAL with a 5 second busy timeout, and checks
``PRAGMA user_version`` *before* enabling WAL so newer incompatible schemas fail closed.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Self

from vetlock.atomic_io import os_is_symlink
from vetlock.redaction import enforce_owner_only_permissions, redact_json_value, redact_text

__all__ = [
    "DEFAULT_RETENTION_SCANS",
    "SCHEMA_VERSION",
    "ConfigSnapshotRow",
    "DashboardStore",
    "ScanErrorRow",
    "ScanFindingRow",
]

SCHEMA_VERSION: int = 1
DEFAULT_RETENTION_SCANS: int = 200
_BUSY_TIMEOUT_MS: int = 5000

_SCHEMA_SQL = """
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
"""

SnapshotKind = Literal["mcp_config", "skill", "pin_baseline"]


@dataclass(frozen=True)
class ScanFindingRow:
    """A redacted finding row ready to persist for a scan run."""

    rule_id: str
    severity: int
    severity_name: str
    target_key: str
    tool_name: str | None
    source_path: str | None
    message: str
    evidence: str
    fingerprint: str


@dataclass(frozen=True)
class ScanErrorRow:
    """A redacted target error row ready to persist for a scan run."""

    target_kind: str
    path: str
    message: str
    failure_code: str | None
    is_failure: bool


@dataclass(frozen=True)
class ConfigSnapshotRow:
    """A redacted configuration/skill hash observation captured during a scan run."""

    client: str
    target_kind: SnapshotKind
    target_key: str
    source_path: str
    sha256: str
    metadata: dict[str, Any]


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _dumps(value: Any) -> str:
    return json.dumps(redact_json_value(value), sort_keys=True, ensure_ascii=False)


def _loads(raw: str) -> Any:
    return json.loads(raw)


class DashboardStore:
    """Thread-safe SQLite WAL store backing the local dashboard."""

    def __init__(self, db_path: Path) -> None:
        self._lock = threading.RLock()
        is_memory = str(db_path) == ":memory:"
        self._path = db_path
        if not is_memory:
            if os_is_symlink(db_path):
                raise ValueError(
                    redact_text(f"Refusing to open symlinked dashboard database: {db_path}")
                )
            parent = db_path.parent
            parent_existed = parent.exists()
            parent.mkdir(parents=True, exist_ok=True)
            if not parent_existed:
                enforce_owner_only_permissions(parent, is_dir=True)
            if not db_path.exists():
                fd = os.open(
                    db_path,
                    os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                os.close(fd)
        self._conn = sqlite3.connect(
            db_path,
            timeout=_BUSY_TIMEOUT_MS / 1000.0,
            check_same_thread=False,
        )
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
            current_version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            if current_version > SCHEMA_VERSION:
                raise ValueError(
                    redact_text(
                        f"Dashboard database schema version {current_version} is newer than "
                        f"supported version {SCHEMA_VERSION}; upgrade VetLock to open {db_path}."
                    )
                )
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.executescript(_SCHEMA_SQL)
            if current_version < SCHEMA_VERSION:
                self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                self._conn.commit()
            if not is_memory:
                for suffix in ("", "-wal", "-shm"):
                    sidecar = Path(f"{db_path}{suffix}")
                    if sidecar.exists():
                        enforce_owner_only_permissions(sidecar)
            # A previous process may have crashed mid-scan; never leave rows "running".
            self._conn.execute(
                "UPDATE scan_runs SET status = 'failed', finished_at = ? WHERE status = 'running'",
                (_now(),),
            )
            self._conn.commit()
        except Exception:
            self._conn.close()
            raise

    # ------------------------------------------------------------------ lifecycle
    @property
    def path(self) -> Path:
        return self._path

    @property
    def schema_version(self) -> int:
        with self._lock:
            return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    # ------------------------------------------------------------------ scan runs
    def create_scan_run(
        self,
        *,
        vetlock_version: str,
        workspace_path: str,
        policy_path: str | None = None,
    ) -> int:
        """Insert a new ``running`` scan row and return its id."""
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO scan_runs (
                    started_at, status, vetlock_version, workspace_path, policy_path,
                    incomplete_scan, coverage_json, summary_json, warnings_json, report_json
                ) VALUES (?, 'running', ?, ?, ?, 0, '{}', '{}', '[]', '{}')
                """,
                (
                    _now(),
                    redact_text(vetlock_version),
                    redact_text(workspace_path),
                    redact_text(policy_path) if policy_path is not None else None,
                ),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
            return int(row_id)

    def complete_scan_run(
        self,
        scan_id: int,
        *,
        report_payload: dict[str, Any],
        findings: list[ScanFindingRow],
        errors: list[ScanErrorRow],
        snapshots: list[ConfigSnapshotRow],
        retention: int = DEFAULT_RETENTION_SCANS,
    ) -> None:
        """Persist a completed scan's redacted report, findings, errors, and snapshots."""
        safe_report: dict[str, Any] = redact_json_value(report_payload)
        observed_at = _now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE scan_runs
                SET status = 'completed', finished_at = ?, incomplete_scan = ?,
                    coverage_json = ?, summary_json = ?, warnings_json = ?, report_json = ?
                WHERE id = ?
                """,
                (
                    observed_at,
                    int(bool(safe_report.get("incomplete_scan", False))),
                    _dumps(safe_report.get("coverage", {})),
                    _dumps(safe_report.get("summary", {})),
                    _dumps(safe_report.get("warnings", [])),
                    json.dumps(safe_report, indent=2, ensure_ascii=False),
                    scan_id,
                ),
            )
            self._conn.executemany(
                """
                INSERT INTO scan_findings (
                    scan_run_id, rule_id, severity, severity_name, target_key, tool_name,
                    source_path, message, evidence, fingerprint
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        redact_text(f.rule_id),
                        int(f.severity),
                        redact_text(f.severity_name),
                        redact_text(f.target_key),
                        redact_text(f.tool_name) if f.tool_name is not None else None,
                        redact_text(f.source_path) if f.source_path is not None else None,
                        redact_text(f.message),
                        redact_text(f.evidence),
                        redact_text(f.fingerprint),
                    )
                    for f in findings
                ],
            )
            self._conn.executemany(
                """
                INSERT INTO scan_errors (
                    scan_run_id, target_kind, path, message, failure_code, is_failure
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        redact_text(e.target_kind),
                        redact_text(e.path),
                        redact_text(e.message),
                        redact_text(e.failure_code) if e.failure_code is not None else None,
                        int(e.is_failure),
                    )
                    for e in errors
                ],
            )
            self._conn.executemany(
                """
                INSERT INTO config_snapshots (
                    scan_run_id, client, target_kind, target_key, source_path, sha256,
                    metadata_json, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        redact_text(s.client),
                        s.target_kind,
                        redact_text(s.target_key),
                        redact_text(s.source_path),
                        s.sha256,
                        _dumps(s.metadata),
                        observed_at,
                    )
                    for s in snapshots
                ],
            )
            self._apply_retention(max(1, retention))

    def fail_scan_run(self, scan_id: int, message: str) -> None:
        """Mark a scan as failed, recording a redacted reason as a warning."""
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE scan_runs
                SET status = 'failed', finished_at = ?, warnings_json = ?
                WHERE id = ?
                """,
                (_now(), _dumps([message]), scan_id),
            )

    def _apply_retention(self, retention: int) -> None:
        self._conn.execute(
            """
            DELETE FROM scan_runs
            WHERE id NOT IN (
                SELECT id FROM scan_runs ORDER BY started_at DESC, id DESC LIMIT ?
            )
            """,
            (retention,),
        )

    @staticmethod
    def _scan_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "status": row["status"],
            "vetlock_version": row["vetlock_version"],
            "workspace_path": row["workspace_path"],
            "policy_path": row["policy_path"],
            "incomplete_scan": bool(row["incomplete_scan"]),
            "coverage": _loads(row["coverage_json"]),
            "summary": _loads(row["summary_json"]),
            "warnings": _loads(row["warnings_json"]),
        }

    def list_scan_runs(
        self, *, limit: int = 50, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            total = int(self._conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0])
            rows = self._conn.execute(
                """
                SELECT id, started_at, finished_at, status, vetlock_version, workspace_path,
                       policy_path, incomplete_scan, coverage_json, summary_json, warnings_json
                FROM scan_runs ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [self._scan_row_to_dict(row) for row in rows], total

    def get_scan_run(self, scan_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id, started_at, finished_at, status, vetlock_version, workspace_path,
                       policy_path, incomplete_scan, coverage_json, summary_json, warnings_json
                FROM scan_runs WHERE id = ?
                """,
                (scan_id,),
            ).fetchone()
        return self._scan_row_to_dict(row) if row is not None else None

    def get_report_json(self, scan_id: int) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT report_json, status FROM scan_runs WHERE id = ?", (scan_id,)
            ).fetchone()
        if row is None or row["status"] != "completed":
            return None
        return str(row["report_json"])

    def latest_completed_scan_id(self) -> int | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id FROM scan_runs WHERE status = 'completed'
                ORDER BY started_at DESC, id DESC LIMIT 1
                """
            ).fetchone()
        return int(row["id"]) if row is not None else None

    def completed_scan_ids(self, *, limit: int = DEFAULT_RETENTION_SCANS) -> list[int]:
        """Return completed scan ids oldest-first (bounded)."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id FROM (
                    SELECT id, started_at FROM scan_runs WHERE status = 'completed'
                    ORDER BY started_at DESC, id DESC LIMIT ?
                ) ORDER BY started_at ASC, id ASC
                """,
                (limit,),
            ).fetchall()
        return [int(row["id"]) for row in rows]

    # ------------------------------------------------------------------ findings/errors
    def list_findings(self, scan_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, rule_id, severity, severity_name, target_key, tool_name,
                       source_path, message, evidence, fingerprint
                FROM scan_findings WHERE scan_run_id = ?
                ORDER BY severity DESC, rule_id ASC, target_key ASC, id ASC
                """,
                (scan_id,),
            ).fetchall()
        return [
            {
                "id": int(row["id"]),
                "scan_id": scan_id,
                "rule_id": row["rule_id"],
                "severity": row["severity_name"],
                "severity_rank": int(row["severity"]),
                "target_key": row["target_key"],
                "tool": row["tool_name"],
                "source": row["source_path"],
                "message": row["message"],
                "evidence": row["evidence"],
                "fingerprint": row["fingerprint"],
            }
            for row in rows
        ]

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT scan_run_id FROM scan_findings WHERE id = ?", (finding_id,)
            ).fetchone()
        if row is None:
            return None
        for item in self.list_findings(int(row["scan_run_id"])):
            if item["id"] == finding_id:
                return item
        return None

    def list_errors(self, scan_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT target_kind, path, message, failure_code, is_failure
                FROM scan_errors WHERE scan_run_id = ? ORDER BY id ASC
                """,
                (scan_id,),
            ).fetchall()
        return [
            {
                "target_kind": row["target_kind"],
                "path": row["path"],
                "message": row["message"],
                "failure_code": row["failure_code"],
                "is_failure": bool(row["is_failure"]),
            }
            for row in rows
        ]

    # ------------------------------------------------------------------ snapshots
    def list_snapshots(self, scan_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT client, target_kind, target_key, source_path, sha256, metadata_json,
                       observed_at
                FROM config_snapshots WHERE scan_run_id = ?
                ORDER BY target_kind ASC, target_key ASC, id ASC
                """,
                (scan_id,),
            ).fetchall()
        return [
            {
                "client": row["client"],
                "target_kind": row["target_kind"],
                "target_key": row["target_key"],
                "source_path": row["source_path"],
                "sha256": row["sha256"],
                "metadata": _loads(row["metadata_json"]),
                "observed_at": row["observed_at"],
            }
            for row in rows
        ]

    # ------------------------------------------------------------------ settings
    def get_setting(self, key: str) -> Any:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM ui_settings WHERE key = ?", (key,)
            ).fetchone()
        return _loads(row["value_json"]) if row is not None else None

    def set_settings(self, values: dict[str, Any]) -> None:
        """Atomically upsert multiple redacted settings in one transaction."""
        now = _now()
        with self._lock, self._conn:
            self._conn.executemany(
                """
                INSERT INTO ui_settings (key, value_json, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json,
                                               updated_at = excluded.updated_at
                """,
                [(key, _dumps(value), now) for key, value in values.items()],
            )
