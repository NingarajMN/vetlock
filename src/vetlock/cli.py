from __future__ import annotations

import asyncio
import math
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from vetlock import __version__
from vetlock.checks.classifier import (
    InjectionClassifier,
    get_load_error,
    load_default_classifier,
)
from vetlock.discovery import discover_mcp_configs, discover_schema_paths, load_config_file
from vetlock.mcp_client import is_live_available
from vetlock.models import (
    Finding,
    SchemaSnapshot,
    ServerConfig,
    Severity,
    SkillArtifact,
    TargetError,
    ToolDef,
)
from vetlock.pins import PinStore, default_pins_path, project_pin_key
from vetlock.redaction import redact_text
from vetlock.report import render_json, render_sarif, render_text
from vetlock.scanner import ScanReport, run_live_scan, run_offline_scan
from vetlock.skill_discovery import discover_skills

app = typer.Typer(
    name="vetlock",
    help="Local-first offline static security scanner for AI coding environments.",
    no_args_is_help=True,
)

_FAIL_ON_SEVERITIES: dict[str, Severity] = {
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"vetlock {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the VetLock version and exit.",
        ),
    ] = False,
) -> None:
    """VetLock CLI entrypoint."""


def _infer_client(path: Path) -> str:
    """Infer the MCP client name from standard config filenames and parent directories."""
    name = path.name.lower()
    parent = path.parent.name.lower()
    if name == "mcp.json":
        if parent == ".vscode":
            return "vscode"
        if parent == ".cursor":
            return "cursor"
        return "custom"
    if name in (".claude.json", ".mcp.json"):
        return "claude-code"
    if name == "claude_desktop_config.json":
        return "claude-desktop"
    if name == "mcp_config.json":
        return "windsurf"
    if name == "settings.json" and parent == ".gemini":
        return "gemini-cli"
    return "custom"


def _write_stdout_utf8(text: str) -> None:
    """Write UTF-8 text to stdout without failing on non-UTF-8 (e.g. cp1252) streams."""
    raw_encoding = getattr(sys.stdout, "encoding", None) or ""
    encoding = raw_encoding.lower().replace("-", "").replace("_", "")
    buffer = getattr(sys.stdout, "buffer", None)
    if encoding != "utf8" and buffer is not None:
        sys.stdout.flush()
        buffer.write((text + "\n").encode("utf-8"))
        buffer.flush()
        return
    typer.echo(text)


def _load_explicit_configs(paths: list[Path]) -> tuple[list[ServerConfig], list[TargetError]]:
    """Load explicitly provided MCP config files without executing any server commands."""
    configs: list[ServerConfig] = []
    errors: list[TargetError] = []
    seen: set[Path] = set()
    for cfg_path in paths:
        try:
            resolved = cfg_path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            configs.extend(load_config_file(cfg_path, client=_infer_client(cfg_path)))
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="config",
                    path=cfg_path,
                    message=redact_text(str(exc)),
                )
            )
    return configs, errors


def _load_explicit_skills(dirs: list[Path]) -> tuple[list[SkillArtifact], list[TargetError]]:
    """Load skills only from explicit directories without sweeping host home/cwd paths."""
    with tempfile.TemporaryDirectory() as empty_dir:
        empty_root = Path(empty_dir)
        return discover_skills(home=empty_root, cwd=empty_root, extra_dirs=dirs)


def _discover_targets(
    *,
    config: list[Path] | None,
    schema_file: list[Path] | None,
    skills_dir: list[Path] | None,
    no_configs: bool,
    no_skills: bool,
) -> tuple[
    list[ServerConfig],
    list[SchemaSnapshot],
    list[SkillArtifact],
    list[TargetError],
    list[str],
]:
    """Discover MCP configs, schema snapshots, and skills using explicit or host mode."""
    explicit_configs = config or []
    explicit_schemas = schema_file or []
    explicit_skills = skills_dir or []
    explicit_mode = bool(explicit_configs or explicit_schemas or explicit_skills)

    configs: list[ServerConfig] = []
    schemas: list[SchemaSnapshot] = []
    skills: list[SkillArtifact] = []
    errors: list[TargetError] = []
    warnings: list[str] = []

    if explicit_mode:
        if explicit_configs:
            if no_configs:
                warnings.append("Skipping --config paths because --no-configs was set.")
            else:
                loaded_configs, config_errors = _load_explicit_configs(explicit_configs)
                configs.extend(loaded_configs)
                errors.extend(config_errors)
        if explicit_schemas:
            loaded_schemas, schema_errors = discover_schema_paths(explicit_schemas)
            schemas.extend(loaded_schemas)
            errors.extend(schema_errors)
        if explicit_skills:
            if no_skills:
                warnings.append("Skipping --skills-dir paths because --no-skills was set.")
            else:
                loaded_skills, skill_errors = _load_explicit_skills(explicit_skills)
                skills.extend(loaded_skills)
                errors.extend(skill_errors)
    else:
        home = Path.home()
        cwd = Path.cwd()
        if not no_configs:
            appdata_env = os.environ.get("APPDATA")
            appdata = Path(appdata_env) if appdata_env else None
            discovered_configs, config_errors = discover_mcp_configs(
                home=home,
                cwd=cwd,
                appdata=appdata,
            )
            configs.extend(discovered_configs)
            errors.extend(config_errors)
        if not no_skills:
            discovered_skills, skill_errors = discover_skills(home=home, cwd=cwd)
            skills.extend(discovered_skills)
            errors.extend(skill_errors)

    return configs, schemas, skills, errors, warnings


def _validate_timeout_and_live(timeout: float, connect: bool) -> None:
    """Validate --timeout and [live] availability before scanning or pinning."""
    if not math.isfinite(timeout) or timeout <= 0:
        typer.echo(
            "Error: --timeout must be a positive finite number of seconds.",
            err=True,
        )
        raise typer.Exit(code=2)
    if connect and not is_live_available():
        typer.echo(
            "Error: --connect requires the [live] extra: pip install vetlock[live]",
            err=True,
        )
        raise typer.Exit(code=2)


def _resolve_classifier(ml: bool) -> InjectionClassifier | None:
    """Load the optional ML classifier when --ml is set, warning on stderr if unavailable."""
    if not ml:
        return None
    classifier = load_default_classifier()
    if classifier is None:
        reason = get_load_error() or "unavailable"
        typer.echo(
            redact_text(
                f"Warning: ML classifier unavailable ({reason}); "
                "install vetlock[ml] to enable."
            ),
            err=True,
        )
    return classifier


def _format_connect_notice(configs: Sequence[ServerConfig]) -> str:
    """Build a redacted stderr notice listing up to 5 server commands or URLs."""
    descriptions: list[str] = []
    for cfg in configs[:5]:
        if cfg.transport == "http" and cfg.url:
            descriptions.append(cfg.url)
        elif cfg.command:
            cmd = f"{cfg.command} {' '.join(cfg.args)}".strip()
            descriptions.append(cmd)
        else:
            descriptions.append("<unconfigured>")
    preview = ", ".join(descriptions)
    if len(configs) > 5:
        preview = f"{preview}, ... (+{len(configs) - 5} more)"
    return redact_text(f"Connecting to {len(configs)} server(s); this launches: {preview}")


def _run_evaluation(
    *,
    configs: Sequence[ServerConfig],
    schemas: Sequence[SchemaSnapshot],
    skills: Sequence[SkillArtifact],
    errors: Sequence[TargetError],
    warnings: Sequence[str],
    pins: PinStore | None,
    classifier: InjectionClassifier | None,
    connect: bool,
    timeout: float,
) -> tuple[ScanReport, dict[str, tuple[ServerConfig, tuple[ToolDef, ...]]]]:
    """Execute offline or live scan evaluation."""
    if connect:
        if configs:
            typer.echo(_format_connect_notice(configs), err=True)
        return asyncio.run(
            run_live_scan(
                configs=configs,
                schemas=schemas,
                skills=skills,
                errors=errors,
                warnings=warnings,
                pins=pins,
                classifier=classifier,
                timeout_s=timeout,
            )
        )
    report = run_offline_scan(
        configs=configs,
        schemas=schemas,
        skills=skills,
        errors=errors,
        warnings=warnings,
        pins=pins,
        classifier=classifier,
    )
    return report, {}


def _blocking_rule_ids_for_schema(
    schema: SchemaSnapshot,
    blocking_findings: Sequence[Finding],
) -> tuple[str, ...]:
    target_keys = {
        schema.server,
        redact_text(schema.server),
        *(tool.server_key for tool in schema.tools),
        *(redact_text(tool.server_key) for tool in schema.tools),
    }
    return tuple(
        sorted(
            {
                finding.rule_id
                for finding in blocking_findings
                if finding.target_key in target_keys
                and finding.source in (None, schema.source)
            }
        )
    )


def _blocking_rule_ids_for_server(
    cfg: ServerConfig,
    blocking_findings: Sequence[Finding],
) -> tuple[str, ...]:
    target_keys = {cfg.key, redact_text(cfg.key)}
    return tuple(
        sorted(
            {
                finding.rule_id
                for finding in blocking_findings
                if finding.target_key in target_keys and finding.source in (None, cfg.source)
            }
        )
    )


def _blocking_rule_ids_for_skill(
    artifact: SkillArtifact,
    blocking_findings: Sequence[Finding],
) -> tuple[str, ...]:
    target_keys = {artifact.key, redact_text(artifact.key)}
    return tuple(
        sorted(
            {
                finding.rule_id
                for finding in blocking_findings
                if finding.target_key in target_keys
                and (
                    finding.source is None
                    or finding.source == artifact.path
                    or finding.source in artifact.companion_scripts
                )
            }
        )
    )


def _safe_resolve(path: Path) -> Path:
    """Resolve path without raising on OS or symlink-loop errors."""
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return path


def _skill_has_unreadable_error(
    artifact: SkillArtifact,
    skill_errors: Sequence[TargetError],
) -> bool:
    """Return True when any skill TargetError affects artifact or its scripts/ tree."""
    if not skill_errors:
        return False

    exact_paths = {artifact.path, *artifact.companion_scripts}
    exact_resolved = {_safe_resolve(p) for p in exact_paths}
    scripts_dir = artifact.path.parent / "scripts" if artifact.path.name == "SKILL.md" else None
    scripts_resolved = _safe_resolve(scripts_dir) if scripts_dir is not None else None

    for err in skill_errors:
        if err.target_kind != "skill":
            continue
        err_path = err.path
        err_resolved = _safe_resolve(err_path)
        if err_path in exact_paths or err_resolved in exact_resolved:
            return True
        if scripts_dir is not None and (
            err_path == scripts_dir or err_path.is_relative_to(scripts_dir)
        ):
            return True
        if scripts_resolved is not None and (
            err_resolved == scripts_resolved or err_resolved.is_relative_to(scripts_resolved)
        ):
            return True
    return False


@app.command("scan")
def scan(
    config: Annotated[
        list[Path] | None,
        typer.Option("--config", help="Path to an MCP config file to scan (repeatable)."),
    ] = None,
    schema_file: Annotated[
        list[Path] | None,
        typer.Option(
            "--schema-file",
            help="Path to an offline MCP tool schema JSON file or directory (repeatable).",
        ),
    ] = None,
    skills_dir: Annotated[
        list[Path] | None,
        typer.Option("--skills-dir", help="Path to a skills or rules directory (repeatable)."),
    ] = None,
    no_configs: Annotated[
        bool,
        typer.Option("--no-configs", help="Skip MCP configuration scanning."),
    ] = False,
    no_skills: Annotated[
        bool,
        typer.Option("--no-skills", help="Skip skill and rule scanning."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit VetLock JSON report v1 to stdout."),
    ] = False,
    sarif_output: Annotated[
        bool,
        typer.Option("--sarif", help="Emit SARIF 2.1.0 report to stdout."),
    ] = False,
    ci: Annotated[
        bool,
        typer.Option("--ci", help="Enable fail-closed CI exit codes."),
    ] = False,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            metavar="{low,medium,high,critical}",
            help="Minimum severity that causes exit code 1 under --ci.",
        ),
    ] = "medium",
    connect: Annotated[
        bool,
        typer.Option(
            "--connect",
            help="Explicitly connect to configured MCP servers and inspect live tools/list.",
        ),
    ] = False,
    pins: Annotated[
        Path | None,
        typer.Option("--pins", help="Path to a PinStore JSON baseline file to diff against."),
    ] = None,
    no_pins: Annotated[
        bool,
        typer.Option("--no-pins", help="Disable pin baseline diffing even if pins.json exists."),
    ] = False,
    ml: Annotated[
        bool,
        typer.Option(
            "--ml",
            help="Run optional local Llama Prompt Guard 2 ML prompt-injection classifier.",
        ),
    ] = False,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Per-server timeout in seconds when --connect is used."),
    ] = 15.0,
) -> None:
    """Run an offline static security scan (or explicit --connect/--ml scan) across targets."""
    if json_output and sarif_output:
        typer.echo("Error: --json and --sarif are mutually exclusive.", err=True)
        raise typer.Exit(code=2)

    fail_on_severity = _FAIL_ON_SEVERITIES.get(fail_on.lower())
    if fail_on_severity is None:
        typer.echo("Error: --fail-on must be one of: low, medium, high, critical.", err=True)
        raise typer.Exit(code=2)

    _validate_timeout_and_live(timeout, connect)

    pin_store: PinStore | None
    if no_pins:
        pin_store = None
    elif pins is not None:
        pin_store = PinStore(pins, read_only=True)
    else:
        default_path = default_pins_path()
        pin_store = PinStore(default_path, read_only=True) if default_path.exists() else None

    classifier = _resolve_classifier(ml)

    configs, schemas, skills, errors, warnings = _discover_targets(
        config=config,
        schema_file=schema_file,
        skills_dir=skills_dir,
        no_configs=no_configs,
        no_skills=no_skills,
    )

    if pin_store is not None and pin_store.load_failed:
        msg = (
            pin_store.warnings[0]
            if pin_store.warnings
            else f"Failed to load pin store at {pin_store.path}"
        )
        errors.append(
            TargetError(
                target_kind="config",
                path=pin_store.path,
                message=redact_text(msg),
            )
        )

    report, _ = _run_evaluation(
        configs=configs,
        schemas=schemas,
        skills=skills,
        errors=errors,
        warnings=warnings,
        pins=pin_store,
        classifier=classifier,
        connect=connect,
        timeout=timeout,
    )

    total_scanned = (
        report.coverage.configs_scanned
        + report.coverage.schemas_scanned
        + report.coverage.skills_scanned
    )
    if total_scanned == 0 and not report.coverage.has_failures:
        typer.echo("Error: no MCP configs, schemas, or skills found to scan.", err=True)
        raise typer.Exit(code=2)

    if json_output:
        _write_stdout_utf8(render_json(report))
    elif sarif_output:
        _write_stdout_utf8(render_sarif(report))
    else:
        render_text(report, Console())

    if ci:
        max_severity = report.max_severity()
        if max_severity is not None and max_severity >= fail_on_severity:
            raise typer.Exit(code=1)
        if report.coverage.has_failures:
            raise typer.Exit(code=3)


@app.command("pin")
def pin(
    config: Annotated[
        list[Path] | None,
        typer.Option("--config", help="Path to an MCP config file to pin with --connect."),
    ] = None,
    schema_file: Annotated[
        list[Path] | None,
        typer.Option(
            "--schema-file",
            help="Path to an offline MCP tool schema JSON file or directory (repeatable).",
        ),
    ] = None,
    skills_dir: Annotated[
        list[Path] | None,
        typer.Option("--skills-dir", help="Path to a skills or rules directory (repeatable)."),
    ] = None,
    no_configs: Annotated[
        bool,
        typer.Option("--no-configs", help="Skip MCP configuration discovery."),
    ] = False,
    no_skills: Annotated[
        bool,
        typer.Option("--no-skills", help="Skip skill and rule discovery."),
    ] = False,
    connect: Annotated[
        bool,
        typer.Option(
            "--connect",
            help="Explicitly connect to configured MCP servers to pin live tools/list.",
        ),
    ] = False,
    ml: Annotated[
        bool,
        typer.Option(
            "--ml",
            help="Run optional local Llama Prompt Guard 2 ML classifier during pin gating.",
        ),
    ] = False,
    pins: Annotated[
        Path | None,
        typer.Option(
            "--pins",
            help="Path to the PinStore JSON baseline file (defaults to ~/.vetlock/pins.json).",
        ),
    ] = None,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Pin targets even when unresolved HIGH or CRITICAL findings are present.",
        ),
    ] = False,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Per-server timeout in seconds when --connect is used."),
    ] = 15.0,
) -> None:
    """Approve and record cryptographic hash baselines for schemas, skills, and live servers."""
    _validate_timeout_and_live(timeout, connect)

    configs, schemas, skills, errors, warnings = _discover_targets(
        config=config,
        schema_file=schema_file,
        skills_dir=skills_dir,
        no_configs=no_configs,
        no_skills=no_skills,
    )

    classifier = _resolve_classifier(ml)

    report, fetched = _run_evaluation(
        configs=configs,
        schemas=schemas,
        skills=skills,
        errors=errors,
        warnings=warnings,
        pins=None,
        classifier=classifier,
        connect=connect,
        timeout=timeout,
    )

    total_scanned = (
        report.coverage.configs_scanned
        + report.coverage.schemas_scanned
        + report.coverage.skills_scanned
    )
    if total_scanned == 0 and not report.coverage.has_failures:
        typer.echo("Error: no MCP configs, schemas, or skills found to pin.", err=True)
        raise typer.Exit(code=2)

    if (
        not connect
        and report.coverage.schemas_scanned == 0
        and report.coverage.skills_scanned == 0
        and report.coverage.configs_scanned > 0
        and not report.coverage.has_failures
    ):
        typer.echo(
            "Error: MCP server configs require --connect to fetch live tools for pinning "
            "(or provide --schema-file / --skills-dir).",
            err=True,
        )
        raise typer.Exit(code=2)

    pins_path = pins if pins is not None else default_pins_path()
    pin_store = PinStore(pins_path)

    for store_warning in pin_store.warnings:
        typer.echo(f"Warning: {redact_text(store_warning)}", err=True)
    for scan_warning in report.warnings:
        typer.echo(f"Warning: {redact_text(scan_warning)}", err=True)
    for scan_error in report.errors:
        typer.echo(
            redact_text(
                f"Error [{scan_error.target_kind}] {scan_error.path}: {scan_error.message}"
            ),
            err=True,
        )

    blocking_findings = [f for f in report.findings if f.severity >= Severity.HIGH]
    blocked_items: list[tuple[str, tuple[str, ...]]] = []
    pinned_labels: list[str] = []
    pinned_count = 0

    for schema in schemas:
        label = redact_text(f"{schema.server} ({schema.source})")
        blocking_rules = _blocking_rule_ids_for_schema(schema, blocking_findings)
        if blocking_rules and not force:
            blocked_items.append((label, blocking_rules))
            continue
        pin_store.update_server(
            project_pin_key(schema.server, schema.source),
            schema.tools,
            source=schema.source,
        )
        pinned_count += 1
        pinned_labels.append(label)

    for pin_key, (cfg, tools) in fetched.items():
        label_base = (
            f"{cfg.key} [{cfg.scope}] ({cfg.source})"
            if cfg.scope is not None
            else f"{cfg.key} ({cfg.source})"
        )
        label = redact_text(label_base)
        blocking_rules = _blocking_rule_ids_for_server(cfg, blocking_findings)
        if blocking_rules and not force:
            blocked_items.append((label, blocking_rules))
            continue
        pin_store.update_server(pin_key, tools, source=cfg.source)
        pinned_count += 1
        pinned_labels.append(label)

    skill_errors = [err for err in report.errors if err.target_kind == "skill"]

    for skill in skills:
        label = redact_text(f"{skill.key} ({skill.path})")
        blocking_rules = _blocking_rule_ids_for_skill(skill, blocking_findings)
        if blocking_rules and not force:
            blocked_items.append((label, blocking_rules))
            continue
        if _skill_has_unreadable_error(skill, skill_errors):
            typer.echo(
                f"Skipping pin for {label}: unreadable skill or companion script.",
                err=True,
            )
            continue
        pin_store.update_skill(project_pin_key(skill.key, skill.path), skill)
        pinned_count += 1
        pinned_labels.append(label)

    if pinned_count > 0:
        pin_store.save()
        safe_pins_path = redact_text(str(pins_path))
        summary_lines = [
            f"Pinned {pinned_count} target(s) to {safe_pins_path}:",
            *(f"  - {label}" for label in pinned_labels),
        ]
        _write_stdout_utf8("\n".join(summary_lines))

    if blocked_items and not force:
        typer.echo(
            f"Refused to pin {len(blocked_items)} target(s) with unresolved "
            "HIGH/CRITICAL findings (use --force to override):",
            err=True,
        )
        for label, rule_ids in blocked_items:
            typer.echo(f"  - {label}: {', '.join(rule_ids)}", err=True)
        raise typer.Exit(code=1)

    if report.coverage.has_failures:
        raise typer.Exit(code=3)
