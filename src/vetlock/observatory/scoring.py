from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from vetlock import __version__
from vetlock.atomic_io import atomic_write_text, os_makedirs, os_scandir_names, os_unlink
from vetlock.checks.heuristics import check_tool_heuristics
from vetlock.models import Finding, Severity, ToolDef
from vetlock.observatory.models import DriftEvent, TargetRecord
from vetlock.observatory.store import ObservatoryStore
from vetlock.redaction import redact_text

__all__ = [
    "SCORING_VERSION",
    "ConfidenceLevel",
    "FreshnessStatus",
    "Grade",
    "TrustScore",
    "compute_trust_score",
    "export_registry_json",
]

Grade = Literal["A", "B", "C", "D", "F", "U"]
FreshnessStatus = Literal["fresh", "stale", "expired", "never_polled"]
ConfidenceLevel = Literal["high", "medium", "low", "none"]

SCORING_VERSION = 2
_SCHEMA_VERSION = 2
_DRIFT_QUERY_LIMIT = 1000
_SNAPSHOT_FAILURE_WINDOW = 20
_REPEATED_FAILURE_THRESHOLD = 2
_REPEATED_FAILURE_PENALTY = 10
_UNVERSIONED_MUTATION_PENALTY = 45
_MALICIOUS_DRIFT_PENALTY = 50
_SUSPICIOUS_DRIFT_PENALTY = 20
_FRESH_MAX_AGE = timedelta(days=7)
_STALE_MAX_AGE = timedelta(days=30)
_FUTURE_SKEW_TOLERANCE = timedelta(minutes=5)
_STALE_PENALTY = 10
_EXPIRED_PENALTY = 25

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
    score: int | None
    reasons: tuple[str, ...]
    latest_snapshot_at: str | None
    drift_count: int
    snapshot_count: int = 0
    poll_success_rate: float | None = None
    last_attempt_at: str | None = None
    freshness_status: FreshnessStatus = "never_polled"
    confidence: ConfidenceLevel = "none"
    drifts_truncated: bool = False
    scoring_version: int = SCORING_VERSION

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


def _normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _parse_iso_timestamp(raw: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return _normalize_utc(parsed)


def _assess_freshness(
    captured_at: str,
    ref_now: datetime,
) -> tuple[FreshnessStatus, int, str | None]:
    parsed = _parse_iso_timestamp(captured_at)
    if parsed is None:
        return (
            "stale",
            _STALE_PENALTY,
            f"Latest snapshot timestamp could not be parsed ({captured_at}); treated as stale.",
        )

    age = _normalize_utc(ref_now) - parsed
    if age < -_FUTURE_SKEW_TOLERANCE:
        return (
            "stale",
            _STALE_PENALTY,
            f"Latest snapshot timestamp is in the future ({captured_at}); treated as stale.",
        )
    if age <= _FRESH_MAX_AGE:
        return ("fresh", 0, None)
    age_days = age.days
    if age <= _STALE_MAX_AGE:
        return (
            "stale",
            _STALE_PENALTY,
            f"Latest snapshot is stale ({age_days} days old; > 7 days).",
        )
    return (
        "expired",
        _EXPIRED_PENALTY,
        f"Latest snapshot is expired ({age_days} days old; > 30 days).",
    )


def _compute_confidence(
    *,
    success_count: int,
    freshness_status: FreshnessStatus,
    poll_success_rate: float | None,
) -> ConfidenceLevel:
    if (
        success_count <= 1
        or freshness_status == "expired"
        or (poll_success_rate is not None and poll_success_rate < 0.5)
    ):
        return "low"
    if (
        success_count < 5
        or freshness_status == "stale"
        or (poll_success_rate is not None and poll_success_rate < 0.8)
    ):
        return "medium"
    return "high"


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


def _compute_trust_score_with_drifts(
    target: TargetRecord,
    store: ObservatoryStore,
    *,
    now: datetime | None = None,
) -> tuple[TrustScore, list[DriftEvent]]:
    """Compute TrustScore and return the queried DriftEvents to avoid duplicate SQLite reads."""
    recent_snapshots = store.list_snapshots(
        target.canonical_id,
        limit=_SNAPSHOT_FAILURE_WINDOW,
    )
    latest_snapshot = next((snap for snap in recent_snapshots if snap.error is None), None)
    if latest_snapshot is None and len(recent_snapshots) == _SNAPSHOT_FAILURE_WINDOW:
        latest_snapshot = store.latest_successful_snapshot(target.canonical_id)
    snapshot_count = len(recent_snapshots)
    last_attempt_at = recent_snapshots[0].captured_at if recent_snapshots else None
    success_count = sum(1 for snap in recent_snapshots if snap.error is None)
    failure_count = snapshot_count - success_count
    poll_success_rate = round(success_count / snapshot_count, 4) if snapshot_count > 0 else None

    raw_drifts = store.list_drifts(canonical_id=target.canonical_id, limit=_DRIFT_QUERY_LIMIT + 1)
    drifts_truncated = len(raw_drifts) > _DRIFT_QUERY_LIMIT
    drifts = raw_drifts[:_DRIFT_QUERY_LIMIT]

    if latest_snapshot is None:
        if snapshot_count == 0:
            unrated_reason = "Target has never been successfully polled; trust score is unrated."
        else:
            unrated_reason = (
                f"All {failure_count} recent poll attempt(s) failed; trust score is unrated."
            )
        return (
            TrustScore(
                canonical_id=target.canonical_id,
                grade="U",
                score=None,
                reasons=(unrated_reason,),
                latest_snapshot_at=None,
                drift_count=len(drifts),
                snapshot_count=snapshot_count,
                poll_success_rate=poll_success_rate,
                last_attempt_at=last_attempt_at,
                freshness_status="never_polled",
                confidence="none",
                drifts_truncated=drifts_truncated,
                scoring_version=SCORING_VERSION,
            ),
            drifts,
        )

    raw_score = 100
    reasons: list[str] = []
    latest_snapshot_at = latest_snapshot.captured_at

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

    if failure_count >= _REPEATED_FAILURE_THRESHOLD:
        raw_score -= _REPEATED_FAILURE_PENALTY
        reasons.append(
            f"Repeated poll failures: {failure_count} of last "
            f"{snapshot_count} snapshots failed"
        )

    ref_now = now if now is not None else datetime.now(UTC)
    freshness_status, freshness_penalty, freshness_reason = _assess_freshness(
        latest_snapshot_at,
        ref_now,
    )
    if freshness_penalty > 0:
        raw_score -= freshness_penalty
    if freshness_reason is not None:
        reasons.append(freshness_reason)

    confidence = _compute_confidence(
        success_count=success_count,
        freshness_status=freshness_status,
        poll_success_rate=poll_success_rate,
    )
    score = max(0, min(100, raw_score))
    return (
        TrustScore(
            canonical_id=target.canonical_id,
            grade=_score_to_grade(score),
            score=score,
            reasons=tuple(redact_text(reason) for reason in reasons),
            latest_snapshot_at=latest_snapshot_at,
            drift_count=len(drifts),
            snapshot_count=snapshot_count,
            poll_success_rate=poll_success_rate,
            last_attempt_at=last_attempt_at,
            freshness_status=freshness_status,
            confidence=confidence,
            drifts_truncated=drifts_truncated,
            scoring_version=SCORING_VERSION,
        ),
        drifts,
    )


def compute_trust_score(
    target: TargetRecord,
    store: ObservatoryStore,
    *,
    now: datetime | None = None,
) -> TrustScore:
    """Compute a deterministic A-F (or unrated U) behavioral trust score from SQLite history."""
    trust, _drifts = _compute_trust_score_with_drifts(target, store, now=now)
    return trust


def _write_json_atomic(path: Path, payload: object) -> None:
    """Atomically write JSON to disk using a compact sibling temp file, fsync, and os.replace."""
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    atomic_write_text(path, serialized)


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
    ref_now = datetime.now(UTC)
    targets = sorted(
        store.list_targets(active_only=True),
        key=lambda target: target.canonical_id,
    )
    targets_dir = out_dir / "targets"
    os_makedirs(targets_dir)

    index_targets: list[dict[str, Any]] = []
    active_target_files: set[str] = set()
    for target in targets:
        trust, drifts = _compute_trust_score_with_drifts(target, store, now=ref_now)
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
        safe_last_attempt_at = (
            redact_text(trust.last_attempt_at)
            if trust.last_attempt_at is not None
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
                "snapshot_count": trust.snapshot_count,
                "poll_success_rate": trust.poll_success_rate,
                "last_attempt_at": safe_last_attempt_at,
                "freshness_status": trust.freshness_status,
                "confidence": trust.confidence,
                "drifts_truncated": trust.drifts_truncated,
                "scoring_version": trust.scoring_version,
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
                "snapshot_count": trust.snapshot_count,
                "poll_success_rate": trust.poll_success_rate,
                "last_attempt_at": safe_last_attempt_at,
                "freshness_status": trust.freshness_status,
                "confidence": trust.confidence,
                "drifts_truncated": trust.drifts_truncated,
                "scoring_version": trust.scoring_version,
                "detail_path": detail_rel_path,
            }
        )

    index_path = out_dir / "index.json"
    index_payload: dict[str, Any] = {
        "schema_version": _SCHEMA_VERSION,
        "scoring_version": SCORING_VERSION,
        "tool_version": redact_text(__version__),
        "generated_at": ref_now.isoformat(),
        "total_targets": len(index_targets),
        "targets": index_targets,
    }
    _write_json_atomic(index_path, index_payload)
    for existing_name in os_scandir_names(targets_dir):
        if existing_name.endswith(".json") and existing_name not in active_target_files:
            os_unlink(targets_dir / existing_name, missing_ok=True)
    return index_path
