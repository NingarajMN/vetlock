from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from vetlock.checks.classifier import InjectionClassifier, classify_skill, classify_tool
from vetlock.checks.heuristics import (
    check_server_inspection_heuristics,
    check_tool_heuristics,
)
from vetlock.checks.secrets import check_config_secrets
from vetlock.checks.skills import check_skill
from vetlock.errors import is_failure_code
from vetlock.mcp_client import ServerConnectError, inspect_server
from vetlock.models import (
    CoverageStats,
    Finding,
    SchemaSnapshot,
    ServerConfig,
    ServerInspection,
    Severity,
    SkillArtifact,
    TargetError,
    ToolDef,
)
from vetlock.pins import PinStore, project_pin_key
from vetlock.redaction import redact_finding, redact_text

__all__ = ["ScanReport", "run_live_scan", "run_offline_scan"]

_SEVERITY_KEYS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_CONFIG_FAILURE_KINDS: frozenset[str] = frozenset(
    {"config", "pin_store", "registry", "live_server", "policy", "sandbox"}
)


def _is_effective_failure(err: TargetError) -> bool:
    """Return True when a TargetError represents an incomplete-scan failure."""
    return err.is_failure and is_failure_code(err.failure_code)


def _finding_sort_key(finding: Finding) -> tuple[int, str, str, str]:
    """Sort findings deterministically from highest severity to lowest."""
    return (-int(finding.severity), finding.rule_id, finding.target_key, finding.tool or "")


@dataclass(frozen=True)
class ScanReport:
    """Immutable result of a VetLock scan run."""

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


def _evaluate_targets(
    *,
    configs: Sequence[ServerConfig],
    schemas: Sequence[SchemaSnapshot],
    fetched: Mapping[str, tuple[ServerConfig, tuple[ToolDef, ...]]],
    skills: Sequence[SkillArtifact],
    errors: Sequence[TargetError],
    warnings: Sequence[str],
    skipped: int,
    pins: PinStore | None,
    classifier: InjectionClassifier | None,
    inspections: Mapping[str, ServerInspection] | None = None,
) -> ScanReport:
    raw_findings: list[Finding] = []

    for config in configs:
        raw_findings.extend(check_config_secrets(config))

    tool_groups: list[tuple[ToolDef, ...]] = [
        *(tools for _, tools in fetched.values()),
        *(schema.tools for schema in schemas),
    ]
    tool_names_by_group = [frozenset(tool.name for tool in group) for group in tool_groups]
    for idx, group in enumerate(tool_groups):
        other_tool_names = {
            name
            for other_idx, names in enumerate(tool_names_by_group)
            if other_idx != idx
            for name in names
        }
        for tool in group:
            raw_findings.extend(check_tool_heuristics(tool, other_tool_names))
            if classifier is not None:
                raw_findings.extend(classify_tool(tool, classifier))

    if inspections:
        for pin_key, inspection in inspections.items():
            cfg_source = fetched[pin_key][0].source if pin_key in fetched else None
            # Tool heuristics already run above with cross-server VL104 scoping;
            # evaluate instructions, prompts, and resources without duplicating tool findings.
            surface_inspection = replace(inspection, tools=())
            for finding in check_server_inspection_heuristics(surface_inspection):
                if finding.source is None and cfg_source is not None:
                    finding = replace(finding, source=cfg_source)
                raw_findings.append(finding)

    skill_errors: list[TargetError] = []
    for skill in skills:
        raw_findings.extend(check_skill(skill, errors=skill_errors))
        if classifier is not None:
            raw_findings.extend(classify_skill(skill, classifier))

    all_warnings: list[str] = list(warnings)
    if pins is not None:
        for pin_key, (cfg, tools) in fetched.items():
            raw_findings.extend(
                pins.diff_server(pin_key, cfg.key, tools, source=cfg.source)
            )
        for schema in schemas:
            raw_findings.extend(
                pins.diff_server(
                    project_pin_key(schema.server, schema.source),
                    schema.server,
                    schema.tools,
                    source=schema.source,
                )
            )
        for skill in skills:
            raw_findings.extend(
                pins.diff_skill(project_pin_key(skill.key, skill.path), skill)
            )
        all_warnings.extend(pins.warnings)

    redacted_findings = tuple(
        sorted((redact_finding(finding) for finding in raw_findings), key=_finding_sort_key)
    )
    redacted_errors = tuple(
        replace(err, message=redact_text(err.message)) for err in (*errors, *skill_errors)
    )
    redacted_warnings = tuple(redact_text(warning) for warning in all_warnings)

    coverage = CoverageStats(
        configs_scanned=len(configs),
        configs_failed=sum(
            1
            for err in redacted_errors
            if err.target_kind in _CONFIG_FAILURE_KINDS and _is_effective_failure(err)
        ),
        schemas_scanned=len(schemas),
        schemas_failed=sum(
            1
            for err in redacted_errors
            if err.target_kind == "schema" and _is_effective_failure(err)
        ),
        skills_scanned=len(skills),
        skills_failed=sum(
            1
            for err in redacted_errors
            if err.target_kind == "skill" and _is_effective_failure(err)
        ),
        skipped=skipped,
    )

    return ScanReport(
        findings=redacted_findings,
        errors=redacted_errors,
        warnings=redacted_warnings,
        coverage=coverage,
    )


def run_offline_scan(
    configs: Sequence[ServerConfig] = (),
    schemas: Sequence[SchemaSnapshot] = (),
    skills: Sequence[SkillArtifact] = (),
    errors: Sequence[TargetError] = (),
    warnings: Sequence[str] = (),
    skipped: int = 0,
    *,
    pins: PinStore | None = None,
    classifier: InjectionClassifier | None = None,
) -> ScanReport:
    """Run offline static checks plus optional read-only pin diffing and ML classification."""
    return _evaluate_targets(
        configs=configs,
        schemas=schemas,
        fetched={},
        skills=skills,
        errors=errors,
        warnings=warnings,
        skipped=skipped,
        pins=pins,
        classifier=classifier,
    )


async def run_live_scan(
    configs: Sequence[ServerConfig] = (),
    schemas: Sequence[SchemaSnapshot] = (),
    skills: Sequence[SkillArtifact] = (),
    errors: Sequence[TargetError] = (),
    warnings: Sequence[str] = (),
    skipped: int = 0,
    *,
    pins: PinStore | None = None,
    classifier: InjectionClassifier | None = None,
    timeout_s: float = 15.0,
    concurrency: int = 4,
) -> tuple[ScanReport, dict[str, tuple[ServerConfig, tuple[ToolDef, ...]]]]:
    """Explicitly fetch live MCP tools concurrently and run all checks with read-only pins."""
    sem = asyncio.Semaphore(max(1, concurrency))

    async def _fetch_one(
        cfg: ServerConfig,
    ) -> tuple[str, ServerConfig, ServerInspection] | TargetError:
        async with sem:
            try:
                inspection = await inspect_server(cfg, timeout_s=timeout_s)
            except ServerConnectError as exc:
                detail = str(exc)
                msg = detail if cfg.key in detail else f"{cfg.key}: {detail}"
                return TargetError(
                    target_kind="live_server",
                    path=cfg.source,
                    message=redact_text(msg),
                    failure_code="VL_E001",
                    is_failure=True,
                )
            return (project_pin_key(cfg.key, cfg.source, scope=cfg.scope), cfg, inspection)

    tasks = [asyncio.create_task(_fetch_one(cfg)) for cfg in configs]
    try:
        results = await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        raise

    live_errors: list[TargetError] = []
    fetched: dict[str, tuple[ServerConfig, tuple[ToolDef, ...]]] = {}
    inspections: dict[str, ServerInspection] = {}
    for item in results:
        if isinstance(item, TargetError):
            live_errors.append(item)
        else:
            base_pin_key, cfg, inspection = item
            pin_key = base_pin_key
            if pin_key in fetched:
                suffix = 2
                while f"{base_pin_key}#{suffix}" in fetched:
                    suffix += 1
                pin_key = f"{base_pin_key}#{suffix}"
            fetched[pin_key] = (cfg, inspection.tools)
            inspections[pin_key] = inspection
            for partial_msg in inspection.partial_errors:
                live_errors.append(
                    TargetError(
                        target_kind="live_server",
                        path=cfg.source,
                        message=redact_text(partial_msg),
                        failure_code="VL_E008",
                        is_failure=True,
                    )
                )

    report = _evaluate_targets(
        configs=configs,
        schemas=schemas,
        fetched=fetched,
        skills=skills,
        errors=(*errors, *live_errors),
        warnings=warnings,
        skipped=skipped,
        pins=pins,
        classifier=classifier,
        inspections=inspections,
    )
    return report, fetched
