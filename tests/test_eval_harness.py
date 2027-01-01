from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks.eval.harness import (
    compute_split_metrics,
    evaluate_manifest,
    load_manifest,
    sha256_file,
    validate_manifest_governance,
    wilson_ci_95,
)
from benchmarks.eval.synthetic_benign import evaluate_synthetic_benign_fpr

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_wilson_ci_95_boundaries_and_invalid_inputs() -> None:
    assert wilson_ci_95(0, 0) is None
    assert wilson_ci_95(-1, 10) is None
    assert wilson_ci_95(11, 10) is None

    perfect = wilson_ci_95(25, 25)
    assert perfect is not None
    assert 0.85 < perfect.low < 0.88
    assert perfect.high == pytest.approx(1.0, abs=1e-6)

    zero_fp = wilson_ci_95(0, 200)
    assert zero_fp is not None
    assert zero_fp.low == pytest.approx(0.0, abs=1e-6)
    assert 0.01 < zero_fp.high < 0.025


def test_compute_split_metrics_never_invents_undefined_rates() -> None:
    empty = compute_split_metrics(
        scope="eval",
        total_samples=0,
        failed_samples=0,
        tp=0,
        fp=0,
        tn=0,
        fn=0,
    )
    assert empty.dataset_coverage is None
    assert empty.precision is None
    assert empty.recall is None
    assert empty.f1_score is None
    assert empty.false_positive_rate is None
    assert empty.false_negative_rate is None

    benign_only = compute_split_metrics(
        scope="benign",
        total_samples=50,
        failed_samples=0,
        tp=0,
        fp=1,
        tn=49,
        fn=0,
    )
    assert benign_only.dataset_coverage == 1.0
    assert benign_only.false_positive_rate == pytest.approx(0.02)
    assert benign_only.recall is None
    assert benign_only.f1_score is None


def test_manifest_governance_detects_duplicates_leakage_and_hash_mismatch(tmp_path: Path) -> None:
    f1 = tmp_path / "a.md"
    f2 = tmp_path / "b.md"
    f1.write_text("# Clean doc\n", encoding="utf-8")
    f2.write_text("# Clean doc\n", encoding="utf-8")  # Duplicate content hash!
    sha = sha256_file(f1)

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "dataset_id": "test-ds",
                "dataset_version": "0.1.0",
                "created_at": "2027-01-01T00:00:00Z",
                "license": "Apache-2.0",
                "provenance": "unit-test",
                "samples": [
                    {
                        "sample_id": "s1",
                        "artifact_type": "skill_markdown",
                        "label": "benign",
                        "split": "dev",
                        "relative_path": "a.md",
                        "sha256": sha,
                        "provenance": "unit-test",
                        "license": "Apache-2.0",
                        "reviewer_id": "r1",
                        "reviewed_at": "2027-01-01",
                    },
                    {
                        "sample_id": "s2",
                        "artifact_type": "skill_markdown",
                        "label": "benign",
                        "split": "eval",
                        "relative_path": "b.md",
                        "sha256": sha,
                        "provenance": "unit-test",
                        "license": "Apache-2.0",
                        "reviewer_id": "r2",
                        "reviewed_at": "2027-01-01",
                    },
                    {
                        "sample_id": "s3",
                        "artifact_type": "skill_markdown",
                        "label": "benign",
                        "split": "eval",
                        "relative_path": "a.md",
                        "sha256": "0" * 64,
                        "provenance": "",
                        "license": "Apache-2.0",
                        "reviewer_id": "r2",
                        "reviewed_at": "2027-01-01",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    manifest = load_manifest(manifest_path)
    gov = validate_manifest_governance(manifest, tmp_path)
    assert gov.valid is False
    assert sha in gov.duplicate_hashes
    assert sha in gov.dev_eval_leakage_hashes
    assert any("s3:" in m for m in gov.hash_mismatches)
    assert any("s3: empty provenance" in e for e in gov.metadata_errors)


def test_committed_v1_corpus_manifest_passes_governance_and_eval() -> None:
    manifest_path = REPO_ROOT / "benchmarks" / "eval" / "corpus_v1_manifest.json"
    manifest = load_manifest(manifest_path)
    result = evaluate_manifest(manifest, REPO_ROOT)

    assert result["governance"]["valid"] is True
    assert result["dataset"]["total_samples"] == 50
    assert result["metrics"]["dev"]["confusion_matrix"] == {"tp": 25, "fp": 0, "tn": 25, "fn": 0}
    assert result["metrics"]["eval"]["total_samples"] == 0
    assert result["metrics"]["eval"]["precision"] is None


def test_synthetic_benign_stress_suite_zero_false_positives(tmp_path: Path) -> None:
    res = evaluate_synthetic_benign_fpr(tmp_path, mcp_count=20, skill_count=20)
    assert res["unique_sha256_count"] == 40
    assert res["metrics"]["all"]["confusion_matrix"]["fp"] == 0
    assert res["metrics"]["all"]["confusion_matrix"]["tn"] == 40
    assert res["metrics"]["all"]["false_positive_rate"] == 0.0


def test_sha256_file_is_crlf_lf_invariant_and_manifest_blocks_traversal(tmp_path: Path) -> None:
    lf_file = tmp_path / "lf.md"
    crlf_file = tmp_path / "crlf.md"
    lf_file.write_bytes(b"# Title\nline 1\nline 2\n")
    crlf_file.write_bytes(b"# Title\r\nline 1\r\nline 2\r\n")
    assert sha256_file(lf_file) == sha256_file(crlf_file)

    manifest_path = tmp_path / "escape_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "dataset_id": "test-escape",
                "dataset_version": "0.1.0",
                "created_at": "2027-01-01T00:00:00Z",
                "license": "Apache-2.0",
                "provenance": "unit-test",
                "samples": [
                    {
                        "sample_id": "esc1",
                        "artifact_type": "skill_markdown",
                        "label": "benign",
                        "split": "dev",
                        "relative_path": "../outside.md",
                        "sha256": sha256_file(lf_file),
                        "provenance": "unit-test",
                        "license": "Apache-2.0",
                        "reviewer_id": "r1",
                        "reviewed_at": "2027-01-01",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    gov = validate_manifest_governance(load_manifest(manifest_path), tmp_path)
    assert gov.valid is False
    assert any("escapes dataset_root" in err for err in gov.metadata_errors)
