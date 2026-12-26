from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from vetlock.checks.heuristics import check_tool_heuristics
from vetlock.models import Finding, Severity, ToolDef
from vetlock.observatory.models import DriftEvent, TargetRecord
from vetlock.observatory.store import ObservatoryStore
from vetlock.redaction import redact_text

__all__ = [
    "Grade",
    "TrustScore",
    "compute_trust_score",
    "export_registry_json",
]

Grade = Literal["A", "B", "C", "D", "F"]

_SCHEMA_VERSION = 1
_DRIFT_QUERY_LIMIT = 1000
_SNAPSHOT_FAILURE_WINDOW = 20
_REPEATED_FAILURE_THRESHOLD = 2
_REPEATED_FAILURE_PENALTY = 10
_UNVERSIONED_MUTATION_PENALTY = 45
_MALICIOUS_DRIFT_PENALTY = 50
_SUSPICIOUS_DRIFT_PENALTY = 20

_STATIC_SEVERITY_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
    Severity.INFO: 0,
}

_OBSERVATORY_SOURCE = Path("<observatory>")


@dataclass(frozen=True)
class TrustScore:
    """Deterministic behavioral trust assessment for an observatory target."""

    canonical_id: str
    grade: Grade
    score: int
    reasons: tuple[str, ...]
    latest_snapshot_at: str | None
    drift_count: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reasons",
            tuple(redact_text(reason) for reason in self.reasons),
        )


def _score_to_grade(score: int) -> Grade:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _deserialize_tools(tools_json: str, server_key: str) -> list[ToolDef]:
    """Parse serialized snapshot tools_json into deterministically sorted ToolDef objects."""
    try:
        raw: object = json.loads(tools_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(raw, list):
        return []

    tools: list[ToolDef] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        raw_schema = item.get("input_schema")
        input_schema = dict(raw_schema) if isinstance(raw_schema, Mapping) else {}
        raw_name = item.get("name")
        raw_desc = item.get("description")
        tools.append(
            ToolDef(
                server_key=server_key,
                name="" if raw_name is None else str(raw_name),
                description="" if raw_desc is None else str(raw_desc),
                input_schema=input_schema,
                source=_OBSERVATORY_SOURCE,
            )
        )

    return sorted(
        tools,
        key=lambda tool: (
            tool.name,
            tool.description,
            json.dumps(tool.input_schema, sort_keys=True),
        ),
    )


def _collect_static_findings(tools: list[ToolDef]) -> list[Finding]:
    """Run static tool poisoning heuristics across all tools in deterministic order."""
    all_names = {tool.name for tool in tools}
    findings: list[Finding] = []
    for tool in tools:
        other_names = all_names - {tool.name}
        findings.extend(check_tool_heuristics(tool, other_names))
    return sorted(
        findings,
        key=lambda finding: (
            -int(finding.severity),
            finding.rule_id,
            finding.tool or "",
            finding.message,
        ),
    )


def compute_trust_score(target: TargetRecord, store: ObservatoryStore) -> TrustScore:
    """Compute a deterministic A-F behavioral trust score from SQLite observatory history."""
    raw_score = 100
    reasons: list[str] = []

    latest_snapshot = store.latest_successful_snapshot(target.canonical_id)
    latest_snapshot_at = latest_snapshot.captured_at if latest_snapshot is not None else None

    if latest_snapshot is not None:
        tools = _deserialize_tools(latest_snapshot.tools_json, target.canonical_id)
        for finding in _collect_static_findings(tools):
            penalty = _STATIC_SEVERITY_PENALTIES.get(finding.severity, 0)
            if penalty <= 0:
                continue
            raw_score -= penalty
            tool_ctx = f" on tool '{finding.tool}'" if finding.tool else ""
            reasons.append(
                f"{finding.rule_id} ({finding.severity.name}){tool_ctx}: {finding.message}"
            )

    drifts = store.list_drifts(canonical_id=target.canonical_id, limit=_DRIFT_QUERY_LIMIT)
    for event in drifts:
        if event.tier == "malicious":
            raw_score -= _MALICIOUS_DRIFT_PENALTY
            reasons.append(
                f"Malicious drift on tool '{event.tool_name}' "
                f"({event.detected_at}): {event.summary}"
            )
        elif event.tier == "suspicious":
            raw_score -= _SUSPICIOUS_DRIFT_PENALTY
            reasons.append(
                f"Suspicious drift on tool '{event.tool_name}' "
                f"({event.detected_at}): {event.summary}"
            )

        if event.unversioned_mutation:
            raw_score -= _UNVERSIONED_MUTATION_PENALTY
            reasons.append(
                f"Unversioned mutation on tool '{event.tool_name}' ({event.detected_at})"
            )

    recent_snapshots = store.list_snapshots(
        target.canonical_id,
        limit=_SNAPSHOT_FAILURE_WINDOW,
    )
    failure_count = sum(1 for snap in recent_snapshots if snap.error is not None)
    if failure_count >= _REPEATED_FAILURE_THRESHOLD:
        raw_score -= _REPEATED_FAILURE_PENALTY
        reasons.append(
            f"Repeated poll failures: {failure_count} of last "
            f"{len(recent_snapshots)} snapshots failed"
        )

    score = max(0, min(100, raw_score))
    return TrustScore(
        canonical_id=target.canonical_id,
        grade=_score_to_grade(score),
        score=score,
        reasons=tuple(redact_text(reason) for reason in reasons),
        latest_snapshot_at=latest_snapshot_at,
        drift_count=len(drifts),
    )


def _write_json_atomic(path: Path, payload: object) -> None:
    """Atomically write JSON to disk using a sibling temp file, fsync, and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def _serialize_drift_event(event: DriftEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "detected_at": redact_text(event.detected_at),
        "old_snapshot_id": event.old_snapshot_id,
        "new_snapshot_id": event.new_snapshot_id,
        "tool_name": redact_text(event.tool_name),
        "tier": event.tier,
        "severity": event.severity.name,
        "unversioned_mutation": event.unversioned_mutation,
        "added_text": redact_text(event.added_text),
        "rule_ids": [redact_text(rule_id) for rule_id in event.rule_ids],
        "summary": redact_text(event.summary),
    }


def export_registry_json(store: ObservatoryStore, out_dir: Path) -> Path:
    """Export static redacted registry index.json and per-target detail JSON feeds."""
    targets = sorted(
        store.list_targets(active_only=True),
        key=lambda target: target.canonical_id,
    )
    targets_dir = out_dir / "targets"
    targets_dir.mkdir(parents=True, exist_ok=True)

    index_targets: list[dict[str, Any]] = []
    active_target_files: set[str] = set()
    for target in targets:
        trust = compute_trust_score(target, store)
        drifts = store.list_drifts(canonical_id=target.canonical_id, limit=_DRIFT_QUERY_LIMIT)
        sha256_prefix = hashlib.sha256(target.canonical_id.encode("utf-8")).hexdigest()[:16]
        detail_filename = f"{sha256_prefix}.json"
        detail_rel_path = f"targets/{detail_filename}"
        active_target_files.add(detail_filename)

        safe_canonical_id = redact_text(target.canonical_id)
        safe_display_name = redact_text(target.display_name)
        safe_latest_snapshot_at = (
            redact_text(trust.latest_snapshot_at)
            if trust.latest_snapshot_at is not None
            else None
        )

        detail_payload: dict[str, Any] = {
            "canonical_id": safe_canonical_id,
            "kind": target.kind,
            "display_name": safe_display_name,
            "endpoint_or_pkg": redact_text(target.endpoint_or_pkg),
            "repo_url": (
                redact_text(target.repo_url) if target.repo_url is not None else None
            ),
            "sources": [redact_text(source) for source in target.sources],
            "trust_score": {
                "grade": trust.grade,
                "score": trust.score,
                "reasons": [redact_text(reason) for reason in trust.reasons],
                "latest_snapshot_at": safe_latest_snapshot_at,
                "drift_count": trust.drift_count,
            },
            "drifts": [_serialize_drift_event(event) for event in drifts],
        }
        _write_json_atomic(out_dir / detail_rel_path, detail_payload)

        index_targets.append(
            {
                "canonical_id": safe_canonical_id,
                "kind": target.kind,
                "display_name": safe_display_name,
                "grade": trust.grade,
                "score": trust.score,
                "drift_count": trust.drift_count,
                "latest_snapshot_at": safe_latest_snapshot_at,
                "detail_path": detail_rel_path,
            }
        )

    index_path = out_dir / "index.json"
    index_payload: dict[str, Any] = {
        "schema_version": _SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "total_targets": len(index_targets),
        "targets": index_targets,
    }
    _write_json_atomic(index_path, index_payload)
    for existing_file in targets_dir.glob("*.json"):
        if existing_file.name not in active_target_files:
            existing_file.unlink(missing_ok=True)
    return index_path
