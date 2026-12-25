from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from vetlock import __version__
from vetlock.discovery import discover_mcp_configs, discover_schema_paths, load_config_file
from vetlock.models import SchemaSnapshot, ServerConfig, Severity, SkillArtifact, TargetError
from vetlock.redaction import redact_text
from vetlock.report import render_json, render_sarif, render_text
from vetlock.scanner import run_offline_scan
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
) -> None:
    """Run an offline static security scan across MCP configs, schemas, and skills."""
    if json_output and sarif_output:
        typer.echo("Error: --json and --sarif are mutually exclusive.", err=True)
        raise typer.Exit(code=2)

    fail_on_severity = _FAIL_ON_SEVERITIES.get(fail_on.lower())
    if fail_on_severity is None:
        typer.echo("Error: --fail-on must be one of: low, medium, high, critical.", err=True)
        raise typer.Exit(code=2)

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

    report = run_offline_scan(
        configs=configs,
        schemas=schemas,
        skills=skills,
        errors=errors,
        warnings=warnings,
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
