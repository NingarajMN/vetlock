from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def main(argv: list[str] | None = None) -> int:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))

    from benchmarks.eval.harness import evaluate_manifest, load_manifest
    from benchmarks.eval.synthetic_benign import evaluate_synthetic_benign_fpr
    from vetlock.models import Severity

    severity_map: dict[str, Severity] = {
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }

    parser = argparse.ArgumentParser(description="Run VetLock governed detection evaluation.")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "eval" / "corpus_v1_manifest.json",
        help="Path to dataset manifest JSON.",
    )
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=REPO_ROOT,
        help="Root directory resolving sample relative_path entries.",
    )
    parser.add_argument(
        "--min-severity",
        choices=sorted(severity_map),
        default="medium",
        help="Minimum severity threshold counting as a detection.",
    )
    parser.add_argument(
        "--synthetic-benign-count",
        type=int,
        default=100,
        help="Per-modality synthetic benign stress sample count (0 to skip).",
    )
    parser.add_argument("--out-json", type=Path, default=None, help="Optional JSON report path.")
    args = parser.parse_args(argv)

    manifest = load_manifest(args.manifest)
    severity = severity_map[args.min_severity]
    result = evaluate_manifest(manifest, args.dataset_root, min_severity=severity)

    if args.synthetic_benign_count > 0:
        with tempfile.TemporaryDirectory(prefix="vetlock_eval_benign_") as tmp:
            result["synthetic_benign_stress"] = evaluate_synthetic_benign_fpr(
                Path(tmp),
                mcp_count=args.synthetic_benign_count,
                skill_count=args.synthetic_benign_count,
                min_severity=severity,
            )

    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0 if result["governance"]["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
