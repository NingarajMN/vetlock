from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self, cast

from vetlock.models import Severity
from vetlock.observatory.models import (
    DriftEvent,
    DriftTier,
    SnapshotRecord,
    TargetKind,
    TargetRecord,
)
from vetlock.redaction import redact_text

__all__ = ["ObservatoryStore"]

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS targets (
    canonical_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    display_name TEXT NOT NULL,
    endpoint_or_pkg TEXT NOT NULL,
    sources_json TEXT NOT NULL,
    repo_url TEXT,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_targets_kind_active
    ON targets (kind, active);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_id TEXT NOT NULL REFERENCES targets(canonical_id),
    captured_at TEXT NOT NULL,
    server_version TEXT,
    tools_sha256 TEXT NOT NULL,
    tools_json TEXT NOT NULL,
    error TEXT
);

CREATE INDEX IF NOT EXISTS idx_snapshots_canonical_captured
    ON snapshots (canonical_id, captured_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS drift_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_id TEXT NOT NULL REFERENCES targets(canonical_id),
    detected_at TEXT NOT NULL,
    old_snapshot_id INTEGER NOT NULL REFERENCES snapshots(id),
    new_snapshot_id INTEGER NOT NULL REFERENCES snapshots(id),
    tool_name TEXT NOT NULL,
    tier TEXT NOT NULL,
    severity INTEGER NOT NULL,
    unversioned_mutation INTEGER NOT NULL,
    added_text TEXT NOT NULL,
    rule_ids_json TEXT NOT NULL,
    summary TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drift_events_canonical_detected
    ON drift_events (canonical_id, detected_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_drift_events_detected_at
    ON drift_events (detected_at DESC, id DESC);
"""


def _row_to_target(row: sqlite3.Row) -> TargetRecord:
    raw_sources = json.loads(str(row["sources_json"]))
    return TargetRecord(
        canonical_id=str(row["canonical_id"]),
        kind=cast(TargetKind, str(row["kind"])),
        display_name=str(row["display_name"]),
        endpoint_or_pkg=str(row["endpoint_or_pkg"]),
        sources=tuple(str(item) for item in raw_sources),
        repo_url=str(row["repo_url"]) if row["repo_url"] is not None else None,
        active=bool(row["active"]),
    )


def _row_to_snapshot(row: sqlite3.Row) -> SnapshotRecord:
    return SnapshotRecord(
        id=int(row["id"]),
        canonical_id=str(row["canonical_id"]),
        captured_at=str(row["captured_at"]),
        server_version=str(row["server_version"]) if row["server_version"] is not None else None,
        tools_sha256=str(row["tools_sha256"]),
        tools_json=str(row["tools_json"]),
        error=str(row["error"]) if row["error"] is not None else None,
    )


def _row_to_drift(row: sqlite3.Row) -> DriftEvent:
    raw_rule_ids = json.loads(str(row["rule_ids_json"]))
    return DriftEvent(
        id=int(row["id"]),
        canonical_id=str(row["canonical_id"]),
        detected_at=str(row["detected_at"]),
        old_snapshot_id=int(row["old_snapshot_id"]),
        new_snapshot_id=int(row["new_snapshot_id"]),
        tool_name=str(row["tool_name"]),
        tier=cast(DriftTier, str(row["tier"])),
        severity=Severity(int(row["severity"])),
        unversioned_mutation=bool(row["unversioned_mutation"]),
        added_text=str(row["added_text"]),
        rule_ids=tuple(str(item) for item in raw_rule_ids),
        summary=str(row["summary"]),
    )


class ObservatoryStore:
    """Append-only SQLite WAL store for observatory targets, snapshots, and drift events."""

    def __init__(self, db_path: Path) -> None:
        if str(db_path) != ":memory:":
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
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

    def upsert_target(self, record: TargetRecord) -> bool:
        """Insert or update a catalog target, merging and sorting source identifiers.

        Returns True when a new target row is inserted, or False when an existing row is updated.
        """
        with self._conn:
            existing = self._conn.execute(
                "SELECT sources_json, repo_url FROM targets WHERE canonical_id = ?",
                (record.canonical_id,),
            ).fetchone()
            if existing is None:
                merged_sources = sorted(set(record.sources))
                self._conn.execute(
                    """
                    INSERT INTO targets (
                        canonical_id, kind, display_name, endpoint_or_pkg,
                        sources_json, repo_url, active
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.canonical_id,
                        record.kind,
                        record.display_name,
                        record.endpoint_or_pkg,
                        json.dumps(merged_sources),
                        record.repo_url,
                        int(record.active),
                    ),
                )
                return True

            existing_sources = json.loads(str(existing["sources_json"]))
            merged_sources = sorted(
                {str(item) for item in existing_sources} | set(record.sources)
            )
            repo_url = (
                record.repo_url
                if record.repo_url is not None
                else (str(existing["repo_url"]) if existing["repo_url"] is not None else None)
            )
            self._conn.execute(
                """
                UPDATE targets
                SET kind = ?, display_name = ?, endpoint_or_pkg = ?,
                    sources_json = ?, repo_url = ?, active = ?
                WHERE canonical_id = ?
                """,
                (
                    record.kind,
                    record.display_name,
                    record.endpoint_or_pkg,
                    json.dumps(merged_sources),
                    repo_url,
                    int(record.active),
                    record.canonical_id,
                ),
            )
            return False

    def list_targets(
        self,
        kind: TargetKind | None = None,
        active_only: bool = True,
    ) -> list[TargetRecord]:
        """List registered targets filtered optionally by kind and active status."""
        conditions: list[str] = []
        params: list[object] = []
        if kind is not None:
            conditions.append("kind = ?")
            params.append(kind)
        if active_only:
            conditions.append("active = 1")
        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        rows = self._conn.execute(
            f"""
            SELECT canonical_id, kind, display_name, endpoint_or_pkg,
                   sources_json, repo_url, active
            FROM targets
            {where_clause}
            ORDER BY canonical_id ASC
            """,
            params,
        ).fetchall()
        return [_row_to_target(row) for row in rows]

    def record_snapshot(
        self,
        canonical_id: str,
        *,
        server_version: str | None,
        tools_sha256: str,
        tools_json: str,
        error: str | None = None,
        captured_at: str | None = None,
    ) -> SnapshotRecord:
        """Append an immutable snapshot observation for a target, redacting any error text."""
        timestamp = captured_at if captured_at is not None else datetime.now(UTC).isoformat()
        safe_error = redact_text(error) if error is not None else None
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO snapshots (
                    canonical_id, captured_at, server_version,
                    tools_sha256, tools_json, error
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    canonical_id,
                    timestamp,
                    server_version,
                    tools_sha256,
                    tools_json,
                    safe_error,
                ),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
        return SnapshotRecord(
            id=int(row_id),
            canonical_id=canonical_id,
            captured_at=timestamp,
            server_version=server_version,
            tools_sha256=tools_sha256,
            tools_json=tools_json,
            error=safe_error,
        )

    def latest_successful_snapshot(self, canonical_id: str) -> SnapshotRecord | None:
        """Return the most recent snapshot without an error for a target, if any."""
        row = self._conn.execute(
            """
            SELECT id, canonical_id, captured_at, server_version,
                   tools_sha256, tools_json, error
            FROM snapshots
            WHERE canonical_id = ? AND error IS NULL
            ORDER BY captured_at DESC, id DESC
            LIMIT 1
            """,
            (canonical_id,),
        ).fetchone()
        return _row_to_snapshot(row) if row is not None else None

    def list_snapshots(self, canonical_id: str, limit: int = 20) -> list[SnapshotRecord]:
        """Return newest-first snapshot history (both successful and failed) for a target."""
        rows = self._conn.execute(
            """
            SELECT id, canonical_id, captured_at, server_version,
                   tools_sha256, tools_json, error
            FROM snapshots
            WHERE canonical_id = ?
            ORDER BY captured_at DESC, id DESC
            LIMIT ?
            """,
            (canonical_id, limit),
        ).fetchall()
        return [_row_to_snapshot(row) for row in rows]

    def record_drift(self, event: DriftEvent) -> int:
        """Append a drift event after redacting added_text and summary; return its row id."""
        safe_added_text = redact_text(event.added_text)
        safe_summary = redact_text(event.summary)
        detected_at = event.detected_at or datetime.now(UTC).isoformat()
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO drift_events (
                    canonical_id, detected_at, old_snapshot_id, new_snapshot_id,
                    tool_name, tier, severity, unversioned_mutation,
                    added_text, rule_ids_json, summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.canonical_id,
                    detected_at,
                    event.old_snapshot_id,
                    event.new_snapshot_id,
                    event.tool_name,
                    event.tier,
                    int(event.severity),
                    int(event.unversioned_mutation),
                    safe_added_text,
                    json.dumps(list(event.rule_ids)),
                    safe_summary,
                ),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
        return int(row_id)

    def list_drifts(
        self,
        canonical_id: str | None = None,
        min_severity: Severity | None = None,
        limit: int = 100,
    ) -> list[DriftEvent]:
        """List drift events ordered newest-first, filtered by target and minimum severity."""
        conditions: list[str] = []
        params: list[object] = []
        if canonical_id is not None:
            conditions.append("canonical_id = ?")
            params.append(canonical_id)
        if min_severity is not None:
            conditions.append("severity >= ?")
            params.append(int(min_severity))
        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        params.append(limit)
        rows = self._conn.execute(
            f"""
            SELECT id, canonical_id, detected_at, old_snapshot_id, new_snapshot_id,
                   tool_name, tier, severity, unversioned_mutation,
                   added_text, rule_ids_json, summary
            FROM drift_events
            {where_clause}
            ORDER BY detected_at DESC, id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [_row_to_drift(row) for row in rows]
