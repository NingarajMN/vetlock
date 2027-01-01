from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self, cast

from vetlock.atomic_io import os_is_symlink
from vetlock.models import Severity
from vetlock.observatory.models import (
    DriftEvent,
    DriftTier,
    SnapshotRecord,
    TargetKind,
    TargetRecord,
)
from vetlock.redaction import (
    enforce_owner_only_permissions,
    redact_json_value,
    redact_text,
)

__all__ = ["SCHEMA_VERSION", "ObservatoryStore"]

SCHEMA_VERSION: int = 1
_BUSY_TIMEOUT_MS: int = 5000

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


def _redact_tools_json(tools_json: str) -> str:
    try:
        parsed = json.loads(tools_json)
    except json.JSONDecodeError:
        return redact_text(tools_json)
    return json.dumps(redact_json_value(parsed), sort_keys=True)


class ObservatoryStore:
    """Append-only SQLite WAL store for observatory targets, snapshots, and drift events."""

    _conn: sqlite3.Connection

    def __init__(self, db_path: Path, *, read_only: bool = False) -> None:
        is_memory = str(db_path) == ":memory:"
        if read_only:
            if is_memory:
                raise ValueError("read_only=True requires an on-disk observatory database path.")
            self._init_read_only(db_path)
            return
        if not is_memory:
            parent = db_path.parent
            parent_existed = parent.exists()
            parent.mkdir(parents=True, exist_ok=True)
            if not parent_existed:
                enforce_owner_only_permissions(parent, is_dir=True)
            if not db_path.exists() and not db_path.is_symlink():
                fd = os.open(
                    db_path,
                    os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                os.close(fd)
        self._conn = sqlite3.connect(db_path, timeout=_BUSY_TIMEOUT_MS / 1000.0)
        try:
            if not is_memory:
                enforce_owner_only_permissions(db_path)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
            current_version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            if current_version > SCHEMA_VERSION:
                raise ValueError(
                    redact_text(
                        f"Observatory database schema version {current_version} is newer than "
                        f"supported version {SCHEMA_VERSION}; upgrade VetLock to open {db_path}."
                    )
                )
            self._conn.execute("PRAGMA journal_mode = WAL")
            if not is_memory:
                for suffix in ("", "-wal", "-shm"):
                    sidecar = Path(f"{db_path}{suffix}")
                    if sidecar.exists():
                        enforce_owner_only_permissions(sidecar)
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.executescript(_SCHEMA_SQL)
            if current_version < SCHEMA_VERSION:
                self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                self._conn.commit()
        except Exception:
            self._conn.close()
            raise

    def _init_read_only(self, db_path: Path) -> None:
        """Open an existing database strictly read-only (no create, migrate, or WAL toggle)."""
        if os_is_symlink(db_path):
            raise ValueError(
                redact_text(f"Refusing to open symlinked observatory database: {db_path}")
            )
        if not db_path.is_file():
            raise FileNotFoundError(
                redact_text(f"Observatory database does not exist: {db_path}")
            )
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True, timeout=_BUSY_TIMEOUT_MS / 1000.0)
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
            current_version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            if current_version != SCHEMA_VERSION:
                raise ValueError(
                    redact_text(
                        f"Observatory database schema version {current_version} does not match "
                        f"supported version {SCHEMA_VERSION}; open it once with the VetLock "
                        f"CLI (or upgrade VetLock) before viewing {db_path} read-only."
                    )
                )
        except Exception:
            self._conn.close()
            raise

    @property
    def schema_version(self) -> int:
        """Return the current SQLite PRAGMA user_version stored in the database."""
        return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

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
        safe_canonical_id = redact_text(record.canonical_id)
        safe_display_name = redact_text(record.display_name)
        safe_endpoint_or_pkg = redact_text(record.endpoint_or_pkg)
        safe_repo_url = redact_text(record.repo_url) if record.repo_url is not None else None
        safe_sources = tuple(redact_text(item) for item in record.sources)
        with self._conn:
            existing = self._conn.execute(
                "SELECT sources_json, repo_url FROM targets WHERE canonical_id = ?",
                (safe_canonical_id,),
            ).fetchone()
            if existing is None:
                merged_sources = sorted(set(safe_sources))
                self._conn.execute(
                    """
                    INSERT INTO targets (
                        canonical_id, kind, display_name, endpoint_or_pkg,
                        sources_json, repo_url, active
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        safe_canonical_id,
                        record.kind,
                        safe_display_name,
                        safe_endpoint_or_pkg,
                        json.dumps(merged_sources),
                        safe_repo_url,
                        int(record.active),
                    ),
                )
                return True

            existing_sources = json.loads(str(existing["sources_json"]))
            merged_sources = sorted(
                {redact_text(str(item)) for item in existing_sources} | set(safe_sources)
            )
            repo_url = (
                safe_repo_url
                if safe_repo_url is not None
                else (
                    redact_text(str(existing["repo_url"]))
                    if existing["repo_url"] is not None
                    else None
                )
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
                    safe_display_name,
                    safe_endpoint_or_pkg,
                    json.dumps(merged_sources),
                    repo_url,
                    int(record.active),
                    safe_canonical_id,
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
        """Append an immutable snapshot observation for a target, redacting secrets."""
        timestamp = captured_at if captured_at is not None else datetime.now(UTC).isoformat()
        safe_canonical_id = redact_text(canonical_id)
        safe_server_version = (
            redact_text(server_version) if server_version is not None else None
        )
        safe_tools_json = _redact_tools_json(tools_json)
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
                    safe_canonical_id,
                    timestamp,
                    safe_server_version,
                    tools_sha256,
                    safe_tools_json,
                    safe_error,
                ),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
        return SnapshotRecord(
            id=int(row_id),
            canonical_id=safe_canonical_id,
            captured_at=timestamp,
            server_version=safe_server_version,
            tools_sha256=tools_sha256,
            tools_json=safe_tools_json,
            error=safe_error,
        )

    def latest_successful_snapshot(self, canonical_id: str) -> SnapshotRecord | None:
        """Return the most recent snapshot without an error for a target, if any."""
        safe_canonical_id = redact_text(canonical_id)
        row = self._conn.execute(
            """
            SELECT id, canonical_id, captured_at, server_version,
                   tools_sha256, tools_json, error
            FROM snapshots
            WHERE canonical_id = ? AND error IS NULL
            ORDER BY captured_at DESC, id DESC
            LIMIT 1
            """,
            (safe_canonical_id,),
        ).fetchone()
        return _row_to_snapshot(row) if row is not None else None

    def list_snapshots(self, canonical_id: str, limit: int = 20) -> list[SnapshotRecord]:
        """Return newest-first snapshot history (both successful and failed) for a target."""
        safe_canonical_id = redact_text(canonical_id)
        rows = self._conn.execute(
            """
            SELECT id, canonical_id, captured_at, server_version,
                   tools_sha256, tools_json, error
            FROM snapshots
            WHERE canonical_id = ?
            ORDER BY captured_at DESC, id DESC
            LIMIT ?
            """,
            (safe_canonical_id, limit),
        ).fetchall()
        return [_row_to_snapshot(row) for row in rows]

    def record_drift(self, event: DriftEvent) -> int:
        """Append a drift event after redacting secret-bearing text fields; return its row id."""
        safe_canonical_id = redact_text(event.canonical_id)
        safe_tool_name = redact_text(event.tool_name)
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
                    safe_canonical_id,
                    detected_at,
                    event.old_snapshot_id,
                    event.new_snapshot_id,
                    safe_tool_name,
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
            params.append(redact_text(canonical_id))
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
