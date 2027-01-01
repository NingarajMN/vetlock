from __future__ import annotations

import contextlib
import hashlib
import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from vetlock import __version__
from vetlock.discovery import load_schema_file
from vetlock.models import SchemaSnapshot, Severity, SkillArtifact
from vetlock.scanner import run_offline_scan
from vetlock.skill_discovery import load_skill_file

ArtifactType = Literal["mcp_schema", "skill_markdown"]
SampleLabel = Literal["benign", "adverse"]
DatasetSplit = Literal["dev", "eval"]

_WILSON_Z_95: float = 1.959963984540054


@dataclass(frozen=True)
class ConfidenceInterval:
    """95% Wilson score confidence interval for a binomial proportion."""

    low: float
    high: float

    def to_dict(self) -> dict[str, float]:
        return {"low": round(self.low, 4), "high": round(self.high, 4)}


@dataclass(frozen=True)
class EvaluationSample:
    """Single versioned, provenance-tracked dataset record."""

    sample_id: str
    artifact_type: ArtifactType
    label: SampleLabel
    split: DatasetSplit
    relative_path: str
    sha256: str
    provenance: str
    license: str
    reviewer_id: str
    reviewed_at: str
    rule_categories: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "artifact_type": self.artifact_type,
            "label": self.label,
            "split": self.split,
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "provenance": self.provenance,
            "license": self.license,
            "reviewer_id": self.reviewer_id,
            "reviewed_at": self.reviewed_at,
            "rule_categories": list(self.rule_categories),
            "notes": self.notes,
        }


@dataclass(frozen=True)
class DatasetManifest:
    """Versioned dataset manifest with provenance and license records."""

    schema_version: int
    dataset_id: str
    dataset_version: str
    created_at: str
    license: str
    provenance: str
    samples: tuple[EvaluationSample, ...]
    notes: str = ""


@dataclass(frozen=True)
class GovernanceCheckResult:
    """Validation result for manifest provenance, deduplication, and split separation."""

    valid: bool
    duplicate_sample_ids: tuple[str, ...]
    duplicate_hashes: tuple[str, ...]
    dev_eval_leakage_hashes: tuple[str, ...]
    hash_mismatches: tuple[str, ...]
    missing_files: tuple[str, ...]
    metadata_errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "duplicate_sample_ids": list(self.duplicate_sample_ids),
            "duplicate_hashes": list(self.duplicate_hashes),
            "dev_eval_leakage_hashes": list(self.dev_eval_leakage_hashes),
            "hash_mismatches": list(self.hash_mismatches),
            "missing_files": list(self.missing_files),
            "metadata_errors": list(self.metadata_errors),
        }


@dataclass(frozen=True)
class SplitMetrics:
    """Confusion matrix, classification rates, coverage, and 95% Wilson CIs."""

    scope: str
    total_samples: int
    scanned_samples: int
    failed_samples: int
    dataset_coverage: float | None
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float | None
    precision_ci95: ConfidenceInterval | None
    recall: float | None
    recall_ci95: ConfidenceInterval | None
    f1_score: float | None
    false_positive_rate: float | None
    fpr_ci95: ConfidenceInterval | None
    false_negative_rate: float | None
    fnr_ci95: ConfidenceInterval | None
    false_positive_ids: tuple[str, ...]
    false_negative_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "total_samples": self.total_samples,
            "scanned_samples": self.scanned_samples,
            "failed_samples": self.failed_samples,
            "dataset_coverage": (
                round(self.dataset_coverage, 4) if self.dataset_coverage is not None else None
            ),
            "confusion_matrix": {
                "tp": self.tp,
                "fp": self.fp,
                "tn": self.tn,
                "fn": self.fn,
            },
            "precision": round(self.precision, 4) if self.precision is not None else None,
            "precision_ci95": self.precision_ci95.to_dict() if self.precision_ci95 else None,
            "recall": round(self.recall, 4) if self.recall is not None else None,
            "recall_ci95": self.recall_ci95.to_dict() if self.recall_ci95 else None,
            "f1_score": round(self.f1_score, 4) if self.f1_score is not None else None,
            "false_positive_rate": (
                round(self.false_positive_rate, 4)
                if self.false_positive_rate is not None
                else None
            ),
            "fpr_ci95": self.fpr_ci95.to_dict() if self.fpr_ci95 else None,
            "false_negative_rate": (
                round(self.false_negative_rate, 4)
                if self.false_negative_rate is not None
                else None
            ),
            "fnr_ci95": self.fnr_ci95.to_dict() if self.fnr_ci95 else None,
            "false_positive_ids": list(self.false_positive_ids),
            "false_negative_ids": list(self.false_negative_ids),
        }


def wilson_ci_95(successes: int, total: int) -> ConfidenceInterval | None:
    """Compute a 95% Wilson score confidence interval for ``successes / total``."""
    if total <= 0 or successes < 0 or successes > total:
        return None
    z = _WILSON_Z_95
    z2 = z * z
    phat = successes / total
    denom = 1.0 + z2 / total
    center = (phat + z2 / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * total)) / total)
    return ConfidenceInterval(
        low=max(0.0, center - margin),
        high=min(1.0, center + margin),
    )


def sha256_file(path: Path) -> str:
    """Compute canonical LF-normalized lowercase SHA-256 hex digest of a text fixture file."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_manifest(manifest_path: Path) -> DatasetManifest:
    """Load and structurally validate a dataset manifest JSON file."""
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Evaluation manifest must be a JSON object")
    if raw.get("schema_version") != 1:
        raise ValueError(f"Unsupported manifest schema_version: {raw.get('schema_version')!r}")

    samples: list[EvaluationSample] = []
    raw_samples = raw.get("samples")
    if not isinstance(raw_samples, list):
        raise ValueError("Manifest 'samples' must be a list")

    for item in raw_samples:
        if not isinstance(item, dict):
            raise ValueError("Each manifest sample must be a JSON object")
        art_type = item.get("artifact_type")
        if art_type not in ("mcp_schema", "skill_markdown"):
            raise ValueError(f"Invalid artifact_type: {art_type!r}")
        label = item.get("label")
        if label not in ("benign", "adverse"):
            raise ValueError(f"Invalid label: {label!r}")
        split = item.get("split")
        if split not in ("dev", "eval"):
            raise ValueError(f"Invalid split: {split!r}")
        raw_cats = item.get("rule_categories", [])
        cats = tuple(str(c) for c in raw_cats) if isinstance(raw_cats, list) else ()
        samples.append(
            EvaluationSample(
                sample_id=str(item["sample_id"]),
                artifact_type=art_type,
                label=label,
                split=split,
                relative_path=str(item["relative_path"]),
                sha256=str(item["sha256"]),
                provenance=str(item["provenance"]),
                license=str(item["license"]),
                reviewer_id=str(item["reviewer_id"]),
                reviewed_at=str(item["reviewed_at"]),
                rule_categories=cats,
                notes=str(item.get("notes", "")),
            )
        )

    return DatasetManifest(
        schema_version=1,
        dataset_id=str(raw["dataset_id"]),
        dataset_version=str(raw["dataset_version"]),
        created_at=str(raw["created_at"]),
        license=str(raw["license"]),
        provenance=str(raw["provenance"]),
        samples=tuple(samples),
        notes=str(raw.get("notes", "")),
    )


def validate_manifest_governance(
    manifest: DatasetManifest,
    dataset_root: Path,
) -> GovernanceCheckResult:
    """Verify metadata completeness, file hashes, deduplication, and dev/eval separation."""
    seen_ids: set[str] = set()
    dup_ids: list[str] = []
    seen_hashes: set[str] = set()
    dup_hashes: list[str] = []
    dev_hashes: set[str] = set()
    eval_hashes: set[str] = set()
    hash_mismatches: list[str] = []
    missing_files: list[str] = []
    metadata_errors: list[str] = []

    for sample in manifest.samples:
        if sample.sample_id in seen_ids:
            dup_ids.append(sample.sample_id)
        seen_ids.add(sample.sample_id)

        for field_name, val in (
            ("provenance", sample.provenance),
            ("license", sample.license),
            ("reviewer_id", sample.reviewer_id),
            ("reviewed_at", sample.reviewed_at),
        ):
            if not val.strip():
                metadata_errors.append(f"{sample.sample_id}: empty {field_name}")

        if sample.sha256 in seen_hashes:
            dup_hashes.append(sample.sha256)
        seen_hashes.add(sample.sha256)

        if sample.split == "dev":
            dev_hashes.add(sample.sha256)
        else:
            eval_hashes.add(sample.sha256)

        rel = Path(sample.relative_path)
        target_path = dataset_root / rel
        try:
            root_resolved = dataset_root.resolve()
            target_resolved = target_path.resolve()
            escapes = rel.is_absolute() or not target_resolved.is_relative_to(root_resolved)
        except OSError:
            escapes = True
        if escapes:
            metadata_errors.append(
                f"{sample.sample_id}: relative_path escapes dataset_root ({sample.relative_path})"
            )
            continue

        if not target_path.is_file():
            missing_files.append(sample.sample_id)
        else:
            actual_sha = sha256_file(target_path)
            if actual_sha != sample.sha256:
                hash_mismatches.append(
                    f"{sample.sample_id}: expected {sample.sha256}, got {actual_sha}"
                )

    leakage = sorted(dev_hashes & eval_hashes)
    valid = not (
        dup_ids
        or dup_hashes
        or leakage
        or hash_mismatches
        or missing_files
        or metadata_errors
    )
    return GovernanceCheckResult(
        valid=valid,
        duplicate_sample_ids=tuple(sorted(set(dup_ids))),
        duplicate_hashes=tuple(sorted(set(dup_hashes))),
        dev_eval_leakage_hashes=tuple(leakage),
        hash_mismatches=tuple(sorted(hash_mismatches)),
        missing_files=tuple(sorted(missing_files)),
        metadata_errors=tuple(sorted(metadata_errors)),
    )


def compute_split_metrics(
    *,
    scope: str,
    total_samples: int,
    failed_samples: int,
    tp: int,
    fp: int,
    tn: int,
    fn: int,
    false_positive_ids: Sequence[str] = (),
    false_negative_ids: Sequence[str] = (),
) -> SplitMetrics:
    """Compute exact classification metrics and 95% Wilson CIs without inventing missing rates."""
    scanned = total_samples - failed_samples
    coverage = (scanned / total_samples) if total_samples > 0 else None

    pred_pos = tp + fp
    actual_pos = tp + fn
    actual_neg = tn + fp

    precision = (tp / pred_pos) if pred_pos > 0 else None
    recall = (tp / actual_pos) if actual_pos > 0 else None
    f1 = (
        (2.0 * precision * recall / (precision + recall))
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else None
    )
    fpr = (fp / actual_neg) if actual_neg > 0 else None
    fnr = (fn / actual_pos) if actual_pos > 0 else None

    return SplitMetrics(
        scope=scope,
        total_samples=total_samples,
        scanned_samples=scanned,
        failed_samples=failed_samples,
        dataset_coverage=coverage,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        precision_ci95=wilson_ci_95(tp, pred_pos),
        recall=recall,
        recall_ci95=wilson_ci_95(tp, actual_pos),
        f1_score=f1,
        false_positive_rate=fpr,
        fpr_ci95=wilson_ci_95(fp, actual_neg),
        false_negative_rate=fnr,
        fnr_ci95=wilson_ci_95(fn, actual_pos),
        false_positive_ids=tuple(sorted(false_positive_ids)),
        false_negative_ids=tuple(sorted(false_negative_ids)),
    )


def evaluate_manifest(
    manifest: DatasetManifest,
    dataset_root: Path,
    *,
    min_severity: Severity = Severity.MEDIUM,
) -> dict[str, Any]:
    """Run VetLock offline scanner across a governed manifest and emit reproducible metrics."""
    gov = validate_manifest_governance(manifest, dataset_root)

    # Pre-load benign MCP snapshots as peer context for cross-tool shadowing checks (VL104).
    benign_mcp_context: list[SchemaSnapshot] = []
    for sample in manifest.samples:
        if sample.artifact_type == "mcp_schema" and sample.label == "benign":
            p = dataset_root / sample.relative_path
            if p.is_file():
                with contextlib.suppress(Exception):
                    benign_mcp_context.append(load_schema_file(p))

    def _eval_subset(scope: str, subset: Sequence[EvaluationSample]) -> SplitMetrics:
        tp = fp = tn = fn = failed = 0
        fp_ids: list[str] = []
        fn_ids: list[str] = []

        for sample in subset:
            target = dataset_root / sample.relative_path
            if not target.is_file():
                failed += 1
                continue
            try:
                if sample.artifact_type == "mcp_schema":
                    snap: SchemaSnapshot = load_schema_file(target)
                    peers = [s for s in benign_mcp_context if s.server != snap.server]
                    report = run_offline_scan(schemas=[*peers, snap])
                    hits = [
                        f
                        for f in report.findings
                        if f.target_key == snap.server and f.severity >= min_severity
                    ]
                else:
                    art: SkillArtifact = load_skill_file(target, "rule")
                    report = run_offline_scan(skills=[art])
                    hits = [f for f in report.findings if f.severity >= min_severity]
            except Exception:
                failed += 1
                continue

            flagged = bool(hits)
            if sample.label == "adverse":
                if flagged:
                    tp += 1
                else:
                    fn += 1
                    fn_ids.append(sample.sample_id)
            else:
                if flagged:
                    fp += 1
                    fp_ids.append(sample.sample_id)
                else:
                    tn += 1

        return compute_split_metrics(
            scope=scope,
            total_samples=len(subset),
            failed_samples=failed,
            tp=tp,
            fp=fp,
            tn=tn,
            fn=fn,
            false_positive_ids=fp_ids,
            false_negative_ids=fn_ids,
        )

    all_metrics = _eval_subset("all", manifest.samples)
    by_slice: dict[str, dict[str, Any]] = {
        "all": all_metrics.to_dict(),
        "mcp_schema": _eval_subset(
            "mcp_schema",
            [s for s in manifest.samples if s.artifact_type == "mcp_schema"],
        ).to_dict(),
        "skill_markdown": _eval_subset(
            "skill_markdown",
            [s for s in manifest.samples if s.artifact_type == "skill_markdown"],
        ).to_dict(),
        "dev": _eval_subset(
            "dev",
            [s for s in manifest.samples if s.split == "dev"],
        ).to_dict(),
        "eval": _eval_subset(
            "eval",
            [s for s in manifest.samples if s.split == "eval"],
        ).to_dict(),
    }

    return {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "vetlock_version": __version__,
        "min_severity": min_severity.name.lower(),
        "dataset": {
            "dataset_id": manifest.dataset_id,
            "dataset_version": manifest.dataset_version,
            "license": manifest.license,
            "provenance": manifest.provenance,
            "total_samples": len(manifest.samples),
        },
        "governance": gov.to_dict(),
        "metrics": by_slice,
    }
