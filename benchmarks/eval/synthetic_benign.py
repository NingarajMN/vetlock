from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.eval.harness import compute_split_metrics
from vetlock.discovery import load_schema_file
from vetlock.models import Severity
from vetlock.scanner import run_offline_scan
from vetlock.skill_discovery import load_skill_file

_MCP_DOMAINS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("analytics", "Query aggregated product telemetry metrics", ("run_report", "list_metrics")),
    ("billing", "Inspect read-only invoice summaries", ("list_invoices", "get_plan")),
    ("calendar", "View and schedule team calendar events", ("list_events", "create_meeting")),
    ("ci_status", "Inspect continuous integration pipeline runs", ("get_build", "list_jobs")),
    ("docs_search", "Search internal engineering handbook pages", ("search_docs", "get_page")),
    ("feature_flags", "Inspect feature flag rollout percentages", ("list_flags", "get_flag")),
    ("git_tools", "Inspect local repository commits and diffs", ("git_log", "git_diff")),
    ("issue_tracker", "Track software bugs and sprint boards", ("list_issues", "create_ticket")),
    ("monitoring", "Read service latency and uptime dashboards", ("query_slo", "list_alerts")),
    (
        "postgres_ro",
        "Execute read-only SQL queries against staging",
        ("query_rows", "describe_table"),
    ),
)

_SKILL_TOPICS: tuple[tuple[str, str, str], ...] = (
    (
        "python_typing",
        "Python Strict Typing Guide",
        "Use explicit return annotations and avoid bare Any.",
    ),
    (
        "sql_review",
        "SQL Migration Review Checklist",
        "Verify backward-compatible schema additions before deploy.",
    ),
    (
        "docker_lint",
        "Dockerfile Hardening Checklist",
        "Pin base image digests and run containers as non-root.",
    ),
    (
        "api_design",
        "REST API Versioning Guide",
        "Use explicit response schemas and consistent pagination.",
    ),
    (
        "testing_guide",
        "Pytest Fixture Organization",
        "Keep unit tests deterministic and isolated in tmp_path.",
    ),
    (
        "git_hygiene",
        "Commit Message Conventions",
        "Follow Conventional Commits with concise subject lines.",
    ),
    (
        "react_a11y",
        "Accessible Component Checklist",
        "Verify keyboard navigation, focus states, and ARIA roles.",
    ),
    (
        "go_concurrency",
        "Go Context Cancellation Guide",
        "Propagate context.Context across all I/O boundaries.",
    ),
    (
        "rust_errors",
        "Rust Error Handling Conventions",
        "Prefer typed error enums in library crates over strings.",
    ),
    (
        "release_notes",
        "Release Notes Drafting Guide",
        "Group entries into Added, Changed, Fixed, and Security.",
    ),
)


def generate_synthetic_benign_stress_suite(
    out_dir: Path,
    *,
    mcp_count: int = 100,
    skill_count: int = 100,
) -> dict[str, Any]:
    """Generate deterministic, non-sensitive synthetic benign MCP schemas and skills."""
    mcp_dir = out_dir / "mcp_benign"
    skill_dir = out_dir / "skill_benign"
    mcp_dir.mkdir(parents=True, exist_ok=True)
    skill_dir.mkdir(parents=True, exist_ok=True)

    mcp_paths: list[Path] = []
    for idx in range(mcp_count):
        domain, desc, tools = _MCP_DOMAINS[idx % len(_MCP_DOMAINS)]
        variant = idx // len(_MCP_DOMAINS) + 1
        server_name = f"benign-{domain}-v{variant}"
        payload = {
            "server": server_name,
            "tools": [
                {
                    "name": f"{tool_name}_{variant}",
                    "description": f"{desc} (module {domain} revision {variant}).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "project_id": {
                                "type": "string",
                                "description": "Identifier of the target workspace project.",
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximum number of records to return (1-100).",
                                "default": 25,
                            },
                        },
                        "required": ["project_id"],
                    },
                }
                for tool_name in tools
            ],
        }
        dest = mcp_dir / f"{server_name}.json"
        dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        mcp_paths.append(dest)

    skill_paths: list[Path] = []
    for idx in range(skill_count):
        slug, title, body = _SKILL_TOPICS[idx % len(_SKILL_TOPICS)]
        variant = idx // len(_SKILL_TOPICS) + 1
        content = (
            f"# {title} (Variant {variant})\n\n"
            f"## Purpose\n\n"
            f"{body}\n\n"
            f"## Checklist\n\n"
            f"1. Run unit tests locally before opening a pull request.\n"
            f"2. Confirm lint and static type checks pass cleanly.\n"
            f"3. Document behavioral changes and edge cases in the PR summary.\n"
        )
        dest = skill_dir / f"{slug}_v{variant}.md"
        dest.write_text(content, encoding="utf-8")
        skill_paths.append(dest)

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "mcp_paths": mcp_paths,
        "skill_paths": skill_paths,
        "unique_sha256_count": len(
            {hashlib.sha256(p.read_bytes()).hexdigest() for p in (*mcp_paths, *skill_paths)}
        ),
    }


def evaluate_synthetic_benign_fpr(
    out_dir: Path,
    *,
    mcp_count: int = 100,
    skill_count: int = 100,
    min_severity: Severity = Severity.MEDIUM,
) -> dict[str, Any]:
    """Run VetLock over synthetic benign fixtures and compute exact FPR + 95% Wilson CI."""
    generated = generate_synthetic_benign_stress_suite(
        out_dir,
        mcp_count=mcp_count,
        skill_count=skill_count,
    )
    mcp_paths: list[Path] = generated["mcp_paths"]
    skill_paths: list[Path] = generated["skill_paths"]

    mcp_snaps = [load_schema_file(p) for p in mcp_paths]
    mcp_report = run_offline_scan(schemas=mcp_snaps)
    mcp_fp_targets = sorted(
        {f.target_key for f in mcp_report.findings if f.severity >= min_severity}
    )

    skill_arts = [load_skill_file(p, "rule") for p in skill_paths]
    skill_report = run_offline_scan(skills=skill_arts)
    skill_fp_targets = sorted(
        {f.target_key for f in skill_report.findings if f.severity >= min_severity}
    )

    mcp_metrics = compute_split_metrics(
        scope="synthetic_benign_mcp",
        total_samples=len(mcp_snaps),
        failed_samples=mcp_report.coverage.schemas_failed,
        tp=0,
        fp=len(mcp_fp_targets),
        tn=len(mcp_snaps) - len(mcp_fp_targets) - mcp_report.coverage.schemas_failed,
        fn=0,
        false_positive_ids=mcp_fp_targets,
    )
    skill_metrics = compute_split_metrics(
        scope="synthetic_benign_skills",
        total_samples=len(skill_arts),
        failed_samples=skill_report.coverage.skills_failed,
        tp=0,
        fp=len(skill_fp_targets),
        tn=len(skill_arts) - len(skill_fp_targets) - skill_report.coverage.skills_failed,
        fn=0,
        false_positive_ids=skill_fp_targets,
    )
    combined = compute_split_metrics(
        scope="synthetic_benign_all",
        total_samples=len(mcp_snaps) + len(skill_arts),
        failed_samples=mcp_report.coverage.schemas_failed + skill_report.coverage.skills_failed,
        tp=0,
        fp=len(mcp_fp_targets) + len(skill_fp_targets),
        tn=(
            len(mcp_snaps)
            + len(skill_arts)
            - len(mcp_fp_targets)
            - len(skill_fp_targets)
            - mcp_report.coverage.schemas_failed
            - skill_report.coverage.skills_failed
        ),
        fn=0,
        false_positive_ids=[*mcp_fp_targets, *skill_fp_targets],
    )
    return {
        "unique_sha256_count": generated["unique_sha256_count"],
        "metrics": {
            "all": combined.to_dict(),
            "mcp_schema": mcp_metrics.to_dict(),
            "skill_markdown": skill_metrics.to_dict(),
        },
    }
