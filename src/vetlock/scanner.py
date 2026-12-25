from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from vetlock.checks.heuristics import check_tool_heuristics
from vetlock.checks.secrets import check_config_secrets
from vetlock.checks.skills import check_skill
from vetlock.models import (
    CoverageStats,
    Finding,
    SchemaSnapshot,
    ServerConfig,
    Severity,
    SkillArtifact,
    TargetError,
)
from vetlock.redaction import redact_finding, redact_text

__all__ = ["ScanReport", "run_offline_scan"]

_SEVERITY_KEYS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


def _finding_sort_key(finding: Finding) -> tuple[int, str, str, str]:
    """Sort findings deterministically from highest severity to lowest."""
    return (-int(finding.severity), finding.rule_id, finding.target_key, finding.tool or "")


@dataclass(frozen=True)
class ScanReport:
    """Immutable result of an offline VetLock scan run."""

    findings: tuple[Finding, ...]
    errors: tuple[TargetError, ...]
    warnings: tuple[str, ...]
    coverage: CoverageStats

    def max_severity(self) -> Severity | None:
        """Return the highest finding severity, or None when no findings exist."""
        return max((finding.severity for finding in self.findings), default=None)

    def counts(self) -> dict[str, int]:
        """Return finding counts keyed by lowercase severity name."""
        result: dict[str, int] = dict.fromkeys(_SEVERITY_KEYS, 0)
        for finding in self.findings:
            result[finding.severity.name.lower()] += 1
        return result


def run_offline_scan(
    configs: Sequence[ServerConfig] = (),
    schemas: Sequence[SchemaSnapshot] = (),
    skills: Sequence[SkillArtifact] = (),
    errors: Sequence[TargetError] = (),
    warnings: Sequence[str] = (),
    skipped: int = 0,
) -> ScanReport:
    """Run all v0.1 offline checks and return a redacted, immutable ScanReport."""
    raw_findings: list[Finding] = []

    for config in configs:
        raw_findings.extend(check_config_secrets(config))

    tool_names_by_schema = [frozenset(tool.name for tool in schema.tools) for schema in schemas]
    for idx, schema in enumerate(schemas):
        other_tool_names = {
            name
            for other_idx, names in enumerate(tool_names_by_schema)
            if other_idx != idx
            for name in names
        }
        for tool in schema.tools:
            raw_findings.extend(check_tool_heuristics(tool, other_tool_names))

    skill_errors: list[TargetError] = []
    for skill in skills:
        raw_findings.extend(check_skill(skill, errors=skill_errors))

    redacted_findings = tuple(
        sorted((redact_finding(finding) for finding in raw_findings), key=_finding_sort_key)
    )
    redacted_errors = tuple(
        replace(err, message=redact_text(err.message)) for err in (*errors, *skill_errors)
    )
    redacted_warnings = tuple(redact_text(warning) for warning in warnings)

    coverage = CoverageStats(
        configs_scanned=len(configs),
        configs_failed=sum(1 for err in redacted_errors if err.target_kind == "config"),
        schemas_scanned=len(schemas),
        schemas_failed=sum(1 for err in redacted_errors if err.target_kind == "schema"),
        skills_scanned=len(skills),
        skills_failed=sum(1 for err in redacted_errors if err.target_kind == "skill"),
        skipped=skipped,
    )

    return ScanReport(
        findings=redacted_findings,
        errors=redacted_errors,
        warnings=redacted_warnings,
        coverage=coverage,
    )
