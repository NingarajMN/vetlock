from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import sqlite3
import stat
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from vetlock import __version__
from vetlock.atomic_io import atomic_write_text, os_is_symlink, os_lstat
from vetlock.checks.classifier import (
    InjectionClassifier,
    get_load_error,
    load_default_classifier,
)
from vetlock.consent import collect_connect_consent
from vetlock.discovery import discover_mcp_configs, discover_schema_paths, load_config_file
from vetlock.errors import is_failure_code
from vetlock.guard import (
    SUPPORTED_CLIENTS,
    ClientName,
    FailMode,
    GuardClientStatus,
    HookInstallResult,
    evaluate_hook_stream,
    guard_status,
    install_hooks,
    resolve_hook_path,
    uninstall_hooks,
)
from vetlock.inventory import (
    FleetInventoryReport,
    ManagedMdmSettings,
    MdmPermFinding,
    build_inventory_bundle,
    collect_fleet_inventory,
    load_managed_mdm_settings,
    render_intune_oma_uri,
    render_macos_mobileconfig,
    render_windows_gpo_reg,
    verify_mdm_permissions,
    write_inventory_bundle,
)
from vetlock.mcp_client import LiveDependencyError, is_live_available
from vetlock.models import (
    CoverageStats,
    Finding,
    SchemaSnapshot,
    ServerConfig,
    Severity,
    SkillArtifact,
    TargetError,
    ToolDef,
)
from vetlock.observatory import (
    HarvestSource,
    ObservatoryStore,
    TrustRegistryClient,
    export_registry_json,
    harvest_registry,
    import_catalog_file,
    load_opt_out_patterns,
    poll_targets,
)
from vetlock.pins import PinStore, default_pins_path, project_pin_key
from vetlock.policy import (
    ALL_TARGETS,
    CompiledPolicyValidationError,
    CompileResult,
    PolicyLoadError,
    TargetIDE,
    assert_valid_compiled_target,
    compile_policy,
    evaluate_policy,
    load_policy,
)
from vetlock.redaction import redact_finding, redact_json_value, redact_text
from vetlock.report import RULE_CATALOG, _console_safe, render_json, render_sarif, render_text
from vetlock.sandbox import (
    SandboxReport,
    build_honeytoken_env,
    report_to_dict,
    run_sandbox,
    run_sandbox_local,
)
from vetlock.scanner import ScanReport, run_live_scan, run_offline_scan
from vetlock.skill_discovery import discover_skills

app = typer.Typer(
    name="vetlock",
    help=(
        "Local-first, offline-by-default security and governance CLI for AI coding environments "
        "(MCP configs, tool schemas, agent skills, policies, hooks, and fleet inventory)."
    ),
    epilog=(
        "Quick start: 'vetlock scan' (offline scan) | 'vetlock explain VL102' (rule remediation) | "
        "'vetlock policy check examples/vetlock.yaml --ci' | Exit codes: 0=clean, 1=findings, "
        "2=usage/config error, 3=incomplete scan."
    ),
    no_args_is_help=True,
)
policy_app = typer.Typer(
    name="policy",
    help="Compile cross-IDE managed policies and check local targets against vetlock.yaml.",
    epilog=(
        "Examples: 'vetlock policy compile examples/vetlock.yaml --out-dir ./compiled-policies' | "
        "'vetlock policy check examples/vetlock.yaml --ci'"
    ),
    no_args_is_help=True,
)
app.add_typer(policy_app, name="policy")
observatory_app = typer.Typer(
    name="observatory",
    help="Longitudinal remote MCP drift observatory and trust registry export.",
    epilog=(
        "Examples: 'vetlock observatory diffs --min-severity medium' | "
        "'vetlock observatory export --out-dir ./registry-export'"
    ),
    no_args_is_help=True,
)
app.add_typer(observatory_app, name="observatory")
sandbox_app = typer.Typer(
    name="sandbox",
    help="Honeytoken environment extraction and isolated behavioral MCP sandbox.",
    epilog=(
        "Examples: 'vetlock sandbox extract-env .' | "
        "'vetlock sandbox run --cmd python --arg server.py --runtime local'"
    ),
    no_args_is_help=True,
)
app.add_typer(sandbox_app, name="sandbox")
guard_app = typer.Typer(
    name="guard",
    help="Install and run offline-first managed agent hooks.",
    epilog=(
        "Examples: 'vetlock guard status --client all' | "
        "'vetlock guard install --client cursor --policy ./vetlock.yaml'"
    ),
    no_args_is_help=True,
)
app.add_typer(guard_app, name="guard")
inventory_app = typer.Typer(
    name="inventory",
    help="Collect enterprise fleet inventory bundles and MDM templates.",
    epilog=(
        "Examples: 'vetlock inventory collect --json' | "
        "'vetlock inventory mdm-template --format macos --policy-path /etc/vetlock/vetlock.yaml'"
    ),
    no_args_is_help=True,
)
app.add_typer(inventory_app, name="inventory")

_FAIL_ON_SEVERITIES: dict[str, Severity] = {
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
_OBSERVATORY_SEVERITIES: dict[str, Severity] = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
_VALID_HARVEST_SOURCES: dict[str, HarvestSource] = {
    "official": "official",
    "smithery": "smithery",
    "glama": "glama",
}
_VALID_TARGETS: dict[str, TargetIDE] = {target: target for target in ALL_TARGETS}
_STATUS_STYLES: dict[str, str] = {
    "supported": "green",
    "partial": "yellow",
    "requires_admin_deployment": "cyan",
    "unsupported": "bold red",
}
_CONFIG_FAILURE_KINDS: frozenset[str] = frozenset(
    {"config", "pin_store", "registry", "live_server", "policy", "sandbox"}
)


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
            "-V",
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
        if parent == "antigravity":
            return "antigravity"
        return "windsurf"
    if name == "settings.json" and parent == ".gemini":
        return "gemini-cli"
    if name == "config.toml" and parent == ".codex":
        return "codex"
    if name in ("opencode.json", "opencode.jsonc"):
        return "opencode"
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
    home: Path | None = None,
    cwd: Path | None = None,
) -> tuple[
    list[ServerConfig],
    list[SchemaSnapshot],
    list[SkillArtifact],
    list[TargetError],
    list[str],
]:
    """Discover MCP configs, schema snapshots, and skills using explicit or host mode.

    ``home``/``cwd`` default to the current user's home and working directory; the local
    dashboard passes an explicit workspace directory as ``cwd``.
    """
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
        home = home if home is not None else Path.home()
        cwd = cwd if cwd is not None else Path.cwd()
        if not no_configs:
            from vetlock.agents import discover_all_agents

            appdata_env = os.environ.get("APPDATA")
            appdata = Path(appdata_env) if appdata_env else None
            discovered_configs, config_errors = discover_mcp_configs(
                home=home,
                cwd=cwd,
                appdata=appdata,
            )
            configs.extend(discovered_configs)
            errors.extend(config_errors)
            seen_cfg = {(c.client, c.name, c.source) for c in configs}
            seen_err = {(e.target_kind, e.path, e.message) for e in errors}
            extra_configs, _extra_skill_dirs, extra_errors = discover_all_agents(
                home=home,
                cwd=cwd,
            )
            for cfg in extra_configs:
                key = (cfg.client, cfg.name, cfg.source)
                if key not in seen_cfg:
                    seen_cfg.add(key)
                    configs.append(cfg)
            for err in extra_errors:
                err_key = (err.target_kind, err.path, err.message)
                if err_key not in seen_err:
                    seen_err.add(err_key)
                    errors.append(err)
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
    yes: bool = False,
    servers: Sequence[str] | None = None,
) -> tuple[ScanReport, dict[str, tuple[ServerConfig, tuple[ToolDef, ...]]]]:
    """Execute offline or live scan evaluation."""
    if connect:
        all_errors = list(errors)
        all_warnings = list(warnings)
        target_configs = list(configs)
        if servers is not None:
            allowed = {name.strip() for name in servers if name.strip()}
            if not allowed:
                target_configs = []
                all_errors.append(
                    TargetError(
                        target_kind="config",
                        path=Path("<--server>"),
                        message="Empty --server filter provided; no MCP server matched.",
                        failure_code="VL_E009",
                        is_failure=True,
                    )
                )
            else:
                target_configs = [
                    cfg for cfg in target_configs if cfg.name in allowed or cfg.key in allowed
                ]
                if not target_configs:
                    all_errors.append(
                        TargetError(
                            target_kind="config",
                            path=Path("<--server>"),
                            message=redact_text(
                                "No discovered MCP server matched --server filter: "
                                + ", ".join(sorted(allowed))
                            ),
                            failure_code="VL_E009",
                            is_failure=True,
                        )
                    )

        approved: list[ServerConfig] = []
        if target_configs:
            approved, declined = collect_connect_consent(
                target_configs,
                auto_approve=yes,
            )
            for cfg in declined:
                all_errors.append(
                    TargetError(
                        target_kind="config",
                        path=cfg.source,
                        message=redact_text(
                            f"User declined live connection to {redact_text(cfg.key)} "
                            "(pass --yes to approve non-interactively)"
                        ),
                        failure_code="VL_E009",
                        is_failure=True,
                    )
                )

        approved_ids = {id(cfg) for cfg in approved}
        non_approved = [cfg for cfg in configs if id(cfg) not in approved_ids]

        if approved:
            live_report, fetched = asyncio.run(
                run_live_scan(
                    configs=approved,
                    schemas=schemas,
                    skills=skills,
                    errors=all_errors,
                    warnings=all_warnings,
                    pins=pins,
                    classifier=classifier,
                    timeout_s=timeout,
                )
            )
            if non_approved:
                offline_report = run_offline_scan(configs=non_approved)
                if offline_report.findings:
                    merged_findings = tuple(
                        sorted(
                            (*live_report.findings, *offline_report.findings),
                            key=lambda f: (
                                -int(f.severity),
                                f.rule_id,
                                f.target_key,
                                f.tool or "",
                            ),
                        )
                    )
                    live_report = replace(live_report, findings=merged_findings)
            return live_report, fetched

        report = run_offline_scan(
            configs=non_approved,
            schemas=schemas,
            skills=skills,
            errors=all_errors,
            warnings=all_warnings,
            pins=pins,
            classifier=classifier,
        )
        return report, {}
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
    """Return True when any blocking skill TargetError affects artifact or companion dirs."""
    if not skill_errors:
        return False

    exact_paths = {artifact.path, *artifact.companion_scripts}
    exact_resolved = {_safe_resolve(p) for p in exact_paths}
    companion_dirs = (
        tuple(
            artifact.path.parent / dirname
            for dirname in ("scripts", "bin", "hooks", "lib", "tools")
        )
        if artifact.path.name == "SKILL.md"
        else ()
    )
    companion_resolved = tuple(_safe_resolve(d) for d in companion_dirs)

    for err in skill_errors:
        if err.target_kind != "skill" or not err.is_failure:
            continue
        err_path = err.path
        err_resolved = _safe_resolve(err_path)
        if err_path in exact_paths or err_resolved in exact_resolved:
            return True
        if any(err_path == d or err_path.is_relative_to(d) for d in companion_dirs):
            return True
        if any(err_resolved == d or err_resolved.is_relative_to(d) for d in companion_resolved):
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
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "--dangerously-run-mcp-servers",
            help=(
                "Approve connecting to all discovered MCP servers without interactive "
                "prompts (for CI/automation)."
            ),
        ),
    ] = False,
    server: Annotated[
        list[str] | None,
        typer.Option(
            "--server",
            help="Server name or key to connect to under --connect (repeatable).",
        ),
    ] = None,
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
    registry: Annotated[
        str | None,
        typer.Option(
            "--registry",
            help="Path to a local Observatory index.json/dir or HTTP(S) Trust Registry URL.",
        ),
    ] = None,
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
                target_kind="pin_store",
                path=pin_store.path,
                message=redact_text(msg),
                failure_code="VL_E007",
                is_failure=True,
            )
        )

    registry_client: TrustRegistryClient | None = None
    if registry is not None:
        registry_raw = registry.strip()
        try:
            if not registry_raw:
                raise ValueError("Registry path or URL must not be empty.")
            if registry_raw.lower().startswith(("http://", "https://")):
                url_key = hashlib.sha256(registry_raw.encode("utf-8")).hexdigest()[:16]
                cache_path = Path.home() / ".vetlock" / "registry-cache" / f"{url_key}.json"
                registry_client = TrustRegistryClient.from_url(
                    registry_raw,
                    cache_path=cache_path,
                )
            else:
                registry_client = TrustRegistryClient.from_path(Path(registry_raw))
        except (OSError, ValueError) as exc:
            errors.append(
                TargetError(
                    target_kind="registry",
                    path=Path(redact_text(registry)),
                    message=redact_text(str(exc)),
                    failure_code="VL_E007",
                    is_failure=True,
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
        yes=yes,
        servers=server,
    )

    if registry_client is not None and configs:
        registry_findings = registry_client.check_configs(configs)
        if registry_findings:
            merged_findings = tuple(
                sorted(
                    (
                        *report.findings,
                        *(redact_finding(finding) for finding in registry_findings),
                    ),
                    key=lambda f: (-int(f.severity), f.rule_id, f.target_key, f.tool or ""),
                )
            )
            report = replace(report, findings=merged_findings)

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
            if report.coverage.has_failures:
                typer.echo(
                    "Warning: scan also encountered target failures (incomplete scan); "
                    "see errors in report.",
                    err=True,
                )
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
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "--dangerously-run-mcp-servers",
            help=(
                "Approve connecting to all discovered MCP servers without interactive "
                "prompts (for CI/automation)."
            ),
        ),
    ] = False,
    server: Annotated[
        list[str] | None,
        typer.Option(
            "--server",
            help="Server name or key to connect to under --connect (repeatable).",
        ),
    ] = None,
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
        yes=yes,
        servers=server,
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


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write UTF-8 JSON to path via a compact same-directory temporary file."""
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    atomic_write_text(path, serialized)


def _resolve_targets(raw_targets: list[str] | None) -> tuple[TargetIDE, ...]:
    """Validate and deduplicate --target CLI options while preserving order."""
    if not raw_targets:
        return ALL_TARGETS
    resolved: list[TargetIDE] = []
    seen: set[TargetIDE] = set()
    for raw in raw_targets:
        key = raw.strip().lower()
        target_ide = _VALID_TARGETS.get(key)
        if target_ide is None:
            allowed = ", ".join(ALL_TARGETS)
            typer.echo(
                redact_text(
                    f"Error: unknown --target {raw!r}; expected one of: {allowed}."
                ),
                err=True,
            )
            raise typer.Exit(code=2)
        if target_ide not in seen:
            seen.add(target_ide)
            resolved.append(target_ide)
    return tuple(resolved)


def _compile_result_to_json(
    *,
    policy_yaml: Path,
    out_dir: Path,
    result: CompileResult,
    written_paths: Sequence[Path],
    strict: bool,
    strict_failed: bool,
) -> str:
    """Serialize policy compilation and compatibility report to redacted JSON."""
    written_set = set(written_paths)
    all_compat: list[dict[str, str]] = []
    targets_json: list[dict[str, Any]] = []
    for compiled in result.targets:
        output_path = out_dir / compiled.filename
        compat_entries = [
            {
                "ide": item.ide,
                "control": item.control,
                "status": item.status,
                "detail": redact_text(item.detail),
            }
            for item in compiled.compatibility
        ]
        all_compat.extend(compat_entries)
        targets_json.append(
            {
                "ide": compiled.ide,
                "filename": compiled.filename,
                "output_path": redact_text(str(output_path)),
                "written": output_path in written_set,
                "compatibility": compat_entries,
            }
        )

    payload: dict[str, Any] = {
        "version": 1,
        "policy_path": redact_text(str(policy_yaml)),
        "out_dir": redact_text(str(out_dir)),
        "strict": strict,
        "strict_failed": strict_failed,
        "has_unsupported": result.has_unsupported,
        "written_files": [redact_text(str(p)) for p in written_paths],
        "targets": targets_json,
        "compatibility": all_compat,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _render_compile_text(
    *,
    result: CompileResult,
    written_paths: Sequence[Path],
    strict_failed: bool,
    console: Console,
) -> None:
    """Render Policy Compatibility Report table and written paths to console."""
    table = Table(title="Policy Compatibility Report")
    table.add_column("IDE", style="bold")
    table.add_column("Control")
    table.add_column("Status")
    table.add_column("Detail")

    for compiled in result.targets:
        for item in compiled.compatibility:
            style = _STATUS_STYLES.get(item.status, "")
            status_cell = f"[{style}]{item.status}[/{style}]" if style else item.status
            table.add_row(item.ide, item.control, status_cell, redact_text(item.detail))

    console.print(table)
    if strict_failed:
        console.print(
            "[bold red]Strict mode failed:[/bold red] "
            f"{len(result.unsupported_items)} unsupported control(s) detected; "
            "wrote 0 files."
        )
    elif written_paths:
        console.print(f"Wrote {len(written_paths)} compiled policy file(s):")
        for path in written_paths:
            console.print(f"  - {redact_text(str(path))}")


@policy_app.command("compile")
def policy_compile(
    policy_yaml: Annotated[
        Path,
        typer.Argument(help="Path to a canonical vetlock.yaml policy file."),
    ],
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", help="Output directory for compiled IDE policy files."),
    ] = Path("./compiled-policies"),
    target: Annotated[
        list[str] | None,
        typer.Option(
            "--target",
            metavar="{claude-code,copilot,cursor}",
            help="Target IDE to compile for (repeatable; defaults to all targets).",
        ),
    ] = None,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Fail closed (exit 1) and write zero files if any control is unsupported.",
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON compilation report to stdout."),
    ] = False,
) -> None:
    """Compile vetlock.yaml into validated native managed configs for supported IDEs."""
    selected_targets = _resolve_targets(target)

    try:
        policy = load_policy(policy_yaml)
    except PolicyLoadError as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    result = compile_policy(policy, targets=selected_targets)

    for compiled in result.targets:
        try:
            assert_valid_compiled_target(compiled)
        except CompiledPolicyValidationError as exc:
            typer.echo(f"Error: {redact_text(str(exc))}", err=True)
            raise typer.Exit(code=2) from None

    strict_failed = strict and result.has_unsupported
    written_paths: list[Path] = []
    if not strict_failed:
        for compiled in result.targets:
            dest = out_dir / compiled.filename
            try:
                _write_json_atomic(dest, compiled.payload)
            except OSError as exc:
                typer.echo(
                    f"Error: failed to write compiled policy {redact_text(str(dest))}: "
                    f"{redact_text(str(exc))}",
                    err=True,
                )
                raise typer.Exit(code=2) from None
            written_paths.append(dest)

    if json_output:
        _write_stdout_utf8(
            _compile_result_to_json(
                policy_yaml=policy_yaml,
                out_dir=out_dir,
                result=result,
                written_paths=written_paths,
                strict=strict,
                strict_failed=strict_failed,
            )
        )
    else:
        _render_compile_text(
            result=result,
            written_paths=written_paths,
            strict_failed=strict_failed,
            console=Console(),
        )

    if strict_failed:
        raise typer.Exit(code=1)


def _render_mdm_perms_text(
    checked_paths: Sequence[Path],
    findings: Sequence[MdmPermFinding],
    console: Console,
) -> None:
    """Render sanitized Rich output for MDM managed-path permission checks."""
    if not findings:
        console.print(
            Text(
                _console_safe(
                    f"MDM permission check passed ({len(checked_paths)} path(s) verified)."
                )
            ),
            soft_wrap=True,
        )
        return

    table = Table(title="MDM Permission Findings")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Code", no_wrap=True)
    table.add_column("Path", overflow="fold")
    table.add_column("Mode", no_wrap=True)
    table.add_column("Message", overflow="fold")

    for finding in findings:
        table.add_row(
            Text(_console_safe(redact_text(finding.severity))),
            Text(_console_safe(redact_text(finding.code))),
            Text(_console_safe(redact_text(finding.path))),
            Text(_console_safe(redact_text(finding.mode or "-"))),
            Text(_console_safe(redact_text(finding.message))),
        )
    console.print(table, soft_wrap=True)


@policy_app.command("check")
def policy_check(
    policy_yaml: Annotated[
        Path,
        typer.Argument(help="Path to a canonical vetlock.yaml policy file."),
    ],
    config: Annotated[
        list[Path] | None,
        typer.Option("--config", help="Path to an MCP config file to check (repeatable)."),
    ] = None,
    skills_dir: Annotated[
        list[Path] | None,
        typer.Option("--skills-dir", help="Path to a skills or rules directory (repeatable)."),
    ] = None,
    no_configs: Annotated[
        bool,
        typer.Option("--no-configs", help="Skip MCP configuration checking."),
    ] = False,
    no_skills: Annotated[
        bool,
        typer.Option("--no-skills", help="Skip skill and rule checking."),
    ] = False,
    verify_mdm_perms: Annotated[
        bool,
        typer.Option(
            "--verify-mdm-perms",
            help="Verify managed MDM hook/policy files and ancestor directory permissions.",
        ),
    ] = False,
    mdm_path: Annotated[
        list[Path] | None,
        typer.Option(
            "--mdm-path",
            help=(
                "Managed file path to inspect when --verify-mdm-perms is set (repeatable; "
                "defaults to OS managed guard hook paths)."
            ),
        ),
    ] = None,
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
    """Evaluate local MCP configs and workspace skills offline against vetlock.yaml."""
    if json_output and sarif_output:
        typer.echo("Error: --json and --sarif are mutually exclusive.", err=True)
        raise typer.Exit(code=2)

    fail_on_severity = _FAIL_ON_SEVERITIES.get(fail_on.lower())
    if fail_on_severity is None:
        typer.echo("Error: --fail-on must be one of: low, medium, high, critical.", err=True)
        raise typer.Exit(code=2)

    try:
        policy = load_policy(policy_yaml)
    except PolicyLoadError as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    configs, _schemas, skills, errors, warnings = _discover_targets(
        config=config,
        schema_file=None,
        skills_dir=skills_dir,
        no_configs=no_configs,
        no_skills=no_skills,
    )

    raw_findings = evaluate_policy(policy, configs=configs, skills=skills)
    redacted_findings = tuple(
        sorted(
            (redact_finding(finding) for finding in raw_findings),
            key=lambda f: (-int(f.severity), f.rule_id, f.target_key, f.tool or ""),
        )
    )
    redacted_errors = tuple(
        replace(err, message=redact_text(err.message)) for err in errors
    )
    redacted_warnings = tuple(redact_text(w) for w in warnings)

    coverage = CoverageStats(
        configs_scanned=len(configs),
        configs_failed=sum(
            1
            for err in redacted_errors
            if err.target_kind in _CONFIG_FAILURE_KINDS
            and err.is_failure
            and is_failure_code(err.failure_code)
        ),
        schemas_scanned=0,
        schemas_failed=0,
        skills_scanned=len(skills),
        skills_failed=sum(
            1
            for err in redacted_errors
            if err.target_kind == "skill"
            and err.is_failure
            and is_failure_code(err.failure_code)
        ),
    )
    report = ScanReport(
        findings=redacted_findings,
        errors=redacted_errors,
        warnings=redacted_warnings,
        coverage=coverage,
    )

    mdm_paths: list[Path] = []
    mdm_findings: list[MdmPermFinding] = []
    if verify_mdm_perms:
        mdm_paths = (
            list(mdm_path)
            if mdm_path
            else [resolve_hook_path(client_name, managed=True) for client_name in SUPPORTED_CLIENTS]
        )
        mdm_findings = verify_mdm_permissions(mdm_paths)

    total_scanned = report.coverage.configs_scanned + report.coverage.skills_scanned
    if total_scanned == 0 and not report.coverage.has_failures and not verify_mdm_perms:
        typer.echo("Error: no MCP configs or skills found to check.", err=True)
        raise typer.Exit(code=2)

    if json_output:
        if verify_mdm_perms:
            payload = json.loads(render_json(report))
            payload["mdm_permissions"] = redact_json_value(
                {
                    "checked_paths": [redact_text(str(p)) for p in mdm_paths],
                    "findings": [finding.to_dict() for finding in mdm_findings],
                }
            )
            _write_stdout_utf8(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            _write_stdout_utf8(render_json(report))
    elif sarif_output:
        _write_stdout_utf8(render_sarif(report))
    else:
        console = Console()
        if total_scanned > 0 or report.coverage.has_failures or not verify_mdm_perms:
            render_text(report, console)
        if verify_mdm_perms:
            _render_mdm_perms_text(mdm_paths, mdm_findings, console)

    if ci:
        max_severity = report.max_severity()
        if max_severity is not None and max_severity >= fail_on_severity:
            if report.coverage.has_failures:
                typer.echo(
                    "Warning: scan also encountered target failures (incomplete scan); "
                    "see errors in report.",
                    err=True,
                )
            raise typer.Exit(code=1)
        if verify_mdm_perms and mdm_findings:
            raise typer.Exit(code=1)
        if report.coverage.has_failures:
            raise typer.Exit(code=3)
    elif verify_mdm_perms and mdm_findings:
        raise typer.Exit(code=1)


def _default_observatory_db_path() -> Path:
    """Return the default SQLite path for the local VetLock Observatory store."""
    return Path.home() / ".vetlock" / "observatory.db"


def _resolve_observatory_db(db: Path | None) -> Path:
    """Resolve explicit --db path or fall back to ~/.vetlock/observatory.db."""
    return db if db is not None else _default_observatory_db_path()


@observatory_app.command("import")
def observatory_import(
    catalog_json: Annotated[
        Path,
        typer.Argument(help="Path to a catalog JSON file to import."),
    ],
    source: Annotated[
        str,
        typer.Option("--source", help="Source registry identifier (e.g. official, smithery)."),
    ],
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Path to the observatory SQLite DB (defaults to ~/.vetlock/observatory.db).",
        ),
    ] = None,
) -> None:
    """Import and deduplicate MCP/skill catalog entries into the observatory SQLite DB."""
    db_path = _resolve_observatory_db(db)
    try:
        with ObservatoryStore(db_path) as store:
            imported, skipped = import_catalog_file(catalog_json, source, store)
    except (ValueError, OSError, sqlite3.Error) as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    Console().print(
        Text(
            _console_safe(
                redact_text(
                    f"Imported/updated {imported} target(s) from {source} "
                    f"(skipped {skipped} invalid) into {db_path}."
                )
            )
        ),
        soft_wrap=True,
    )


@observatory_app.command("harvest")
def observatory_harvest(
    source: Annotated[
        str,
        typer.Option(
            "--source",
            metavar="{official,smithery,glama}",
            help="Public MCP registry source to harvest.",
        ),
    ],
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Path to the observatory SQLite DB (defaults to ~/.vetlock/observatory.db).",
        ),
    ] = None,
    url: Annotated[
        str | None,
        typer.Option(
            "--url",
            help="Optional override HTTP(S) registry endpoint URL.",
        ),
    ] = None,
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", help="Maximum number of paginated pages to fetch."),
    ] = 10,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="HTTP request timeout in seconds."),
    ] = 15.0,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON harvest summary to stdout."),
    ] = False,
) -> None:
    """Harvest paginated MCP server entries from a public registry API into the observatory DB."""
    harvest_source = _VALID_HARVEST_SOURCES.get(source.strip().lower())
    if harvest_source is None:
        typer.echo(
            redact_text(
                f"Error: invalid --source {source!r}; expected one of: official, smithery, glama."
            ),
            err=True,
        )
        raise typer.Exit(code=2)
    if max_pages < 1:
        typer.echo("Error: --max-pages must be at least 1.", err=True)
        raise typer.Exit(code=2)
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 30.0:
        typer.echo(
            "Error: --timeout must be a positive finite number of seconds (at most 30).",
            err=True,
        )
        raise typer.Exit(code=2)

    db_path = _resolve_observatory_db(db)
    try:
        with ObservatoryStore(db_path) as store:
            imported, skipped = harvest_registry(
                harvest_source,
                store,
                base_url=url,
                max_pages=max_pages,
                timeout_s=timeout,
            )
    except (ValueError, OSError, sqlite3.Error) as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    if json_output:
        payload = {
            "source": harvest_source,
            "imported": imported,
            "skipped": skipped,
        }
        _write_stdout_utf8(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    Console().print(
        Text(
            _console_safe(
                redact_text(
                    f"Harvested {imported} target(s) from {harvest_source} "
                    f"(skipped {skipped} invalid) into {db_path}."
                )
            )
        ),
        soft_wrap=True,
    )


@observatory_app.command("poll")
def observatory_poll(
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Path to the observatory SQLite DB (defaults to ~/.vetlock/observatory.db).",
        ),
    ] = None,
    opt_out_file: Annotated[
        Path | None,
        typer.Option(
            "--opt-out-file",
            help="Path to newline-delimited URL/domain opt-out patterns.",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Per-server timeout in seconds."),
    ] = 15.0,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", help="Maximum concurrent remote MCP polls."),
    ] = 8,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON poll summary to stdout."),
    ] = False,
    ci: Annotated[
        bool,
        typer.Option("--ci", help="Exit with code 3 if any polled remote target fails."),
    ] = False,
) -> None:
    """Poll active remote MCP targets read-only (initialize + tools/list) and detect drift."""
    if not math.isfinite(timeout) or timeout <= 0:
        typer.echo(
            "Error: --timeout must be a positive finite number of seconds.",
            err=True,
        )
        raise typer.Exit(code=2)
    if concurrency < 1:
        typer.echo("Error: --concurrency must be at least 1.", err=True)
        raise typer.Exit(code=2)

    opt_out_patterns: tuple[str, ...] = ()
    if opt_out_file is not None:
        try:
            opt_out_patterns = load_opt_out_patterns(opt_out_file)
        except (OSError, UnicodeDecodeError) as exc:
            typer.echo(
                f"Error: failed to read opt-out file {redact_text(str(opt_out_file))}: "
                f"{redact_text(str(exc))}",
                err=True,
            )
            raise typer.Exit(code=2) from None

    db_path = _resolve_observatory_db(db)
    try:
        with ObservatoryStore(db_path) as store:
            summary = asyncio.run(
                poll_targets(
                    store,
                    opt_out_patterns=opt_out_patterns,
                    timeout_s=timeout,
                    concurrency=concurrency,
                )
            )
    except LiveDependencyError as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None
    except (OSError, sqlite3.Error) as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    if json_output:
        payload = {
            "polled": summary.polled,
            "succeeded": summary.succeeded,
            "failed": summary.failed,
            "skipped_opt_out": summary.skipped_opt_out,
            "drifts_detected": summary.drifts_detected,
        }
        _write_stdout_utf8(redact_text(json.dumps(payload, indent=2, ensure_ascii=False)))
        if ci and summary.failed > 0:
            raise typer.Exit(code=3)
        return

    Console().print(
        Text(
            _console_safe(
                redact_text(
                    f"Polled {summary.polled} target(s): "
                    f"{summary.succeeded} succeeded, {summary.failed} failed, "
                    f"{summary.skipped_opt_out} opted out, "
                    f"{summary.drifts_detected} drift event(s) detected."
                )
            )
        ),
        soft_wrap=True,
    )
    if ci and summary.failed > 0:
        raise typer.Exit(code=3)


@observatory_app.command("diffs")
def observatory_diffs(
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Path to the observatory SQLite DB (defaults to ~/.vetlock/observatory.db).",
        ),
    ] = None,
    min_severity: Annotated[
        str,
        typer.Option(
            "--min-severity",
            metavar="{info,low,medium,high,critical}",
            help="Minimum drift severity to display.",
        ),
    ] = "medium",
    limit: Annotated[
        int,
        typer.Option("--limit", help="Maximum number of drift events to return."),
    ] = 100,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON drift event list to stdout."),
    ] = False,
) -> None:
    """List recorded longitudinal tool drift events filtered by severity."""
    severity = _OBSERVATORY_SEVERITIES.get(min_severity.lower())
    if severity is None:
        typer.echo(
            "Error: --min-severity must be one of: info, low, medium, high, critical.",
            err=True,
        )
        raise typer.Exit(code=2)
    if limit < 1:
        typer.echo("Error: --limit must be at least 1.", err=True)
        raise typer.Exit(code=2)

    db_path = _resolve_observatory_db(db)
    try:
        with ObservatoryStore(db_path) as store:
            events = store.list_drifts(min_severity=severity, limit=limit)
    except (OSError, sqlite3.Error) as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    if json_output:
        payload = [
            {
                "id": event.id,
                "canonical_id": redact_text(event.canonical_id),
                "detected_at": redact_text(event.detected_at),
                "tool_name": redact_text(event.tool_name),
                "tier": event.tier,
                "severity": event.severity.name.lower(),
                "unversioned_mutation": event.unversioned_mutation,
                "added_text": redact_text(event.added_text),
                "rule_ids": [redact_text(rule_id) for rule_id in event.rule_ids],
                "summary": redact_text(event.summary),
            }
            for event in events
        ]
        _write_stdout_utf8(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    console = Console()
    if not events:
        console.print("No drift events found.", soft_wrap=True)
        return

    table = Table(title="Observatory Drift Events")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Tier", no_wrap=True)
    table.add_column("Target", overflow="fold")
    table.add_column("Tool", overflow="fold")
    table.add_column("Rules", overflow="fold")
    table.add_column("Summary", overflow="fold")

    for event in events:
        rules_text = redact_text(", ".join(event.rule_ids)) if event.rule_ids else "-"
        unversioned_tag = " [unversioned]" if event.unversioned_mutation else ""
        table.add_row(
            Text(_console_safe(event.severity.name.lower())),
            Text(_console_safe(event.tier)),
            Text(_console_safe(redact_text(event.canonical_id))),
            Text(_console_safe(redact_text(event.tool_name))),
            Text(_console_safe(rules_text)),
            Text(_console_safe(f"{redact_text(event.summary)}{unversioned_tag}")),
        )
    console.print(table)


@observatory_app.command("export")
def observatory_export(
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Path to the observatory SQLite DB (defaults to ~/.vetlock/observatory.db).",
        ),
    ] = None,
    out_dir: Annotated[
        Path,
        typer.Option(
            "--out-dir",
            help="Output directory for static trust registry JSON feeds.",
        ),
    ] = Path("./registry-export"),
) -> None:
    """Export deterministic A-F behavioral trust scores and drift feeds to static JSON."""
    db_path = _resolve_observatory_db(db)
    try:
        with ObservatoryStore(db_path) as store:
            index_path = export_registry_json(store, out_dir)
    except (OSError, sqlite3.Error) as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    Console().print(
        Text(_console_safe(redact_text(f"Exported registry index to {index_path}"))),
        soft_wrap=True,
    )


_VALID_SANDBOX_RUNTIMES: frozenset[str] = frozenset({"local", "gvisor"})


def _render_sandbox_report_text(report: SandboxReport, console: Console) -> None:
    """Render a sanitized Rich summary and behavioral event table for a SandboxReport."""
    console.print(
        Text(_console_safe(redact_text(f"Verdict: {report.verdict.upper()}"))),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(redact_text(f"Runtime: {report.runtime}"))),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(redact_text(f"Isolation: {report.isolation_level}"))),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(redact_text(f"Target: {report.target_cmd}"))),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(f"Duration: {report.duration_ms} ms")),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(f"Tools invoked: {report.tools_invoked}")),
        soft_wrap=True,
    )
    measured_csv = ", ".join(report.measured_rules) if report.measured_rules else "none"
    unmeasured_csv = ", ".join(report.unmeasured_rules) if report.unmeasured_rules else "none"
    console.print(
        Text(_console_safe(redact_text(f"Measured rules: {measured_csv}"))),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(redact_text(f"Unmeasured rules: {unmeasured_csv}"))),
        soft_wrap=True,
    )
    if report.injected_env_vars:
        env_csv = ", ".join(report.injected_env_vars)
        console.print(
            Text(_console_safe(redact_text(f"Injected honeytoken env vars: {env_csv}"))),
            soft_wrap=True,
        )
    if report.limitations:
        console.print(Text(_console_safe("Limitations:")), soft_wrap=True)
        for limitation in report.limitations:
            console.print(
                Text(_console_safe(redact_text(f"  - {limitation}"))),
                soft_wrap=True,
            )
    if report.error:
        console.print(
            Text(_console_safe(redact_text(f"Error: {report.error}"))),
            soft_wrap=True,
        )

    if not report.events:
        if not report.error:
            console.print(
                Text(_console_safe("No suspicious behavioral events detected.")),
                soft_wrap=True,
            )
        return

    table = Table(title="Sandbox Behavioral Events")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Kind", no_wrap=True)
    table.add_column("Target", overflow="fold")
    table.add_column("Message", overflow="fold")
    table.add_column("Evidence", overflow="fold")

    for event in report.events:
        table.add_row(
            Text(_console_safe(redact_text(event.severity.name.lower()))),
            Text(_console_safe(redact_text(event.rule_id))),
            Text(_console_safe(redact_text(event.kind))),
            Text(_console_safe(redact_text(event.target or "-"))),
            Text(_console_safe(redact_text(event.message))),
            Text(_console_safe(redact_text(event.evidence or "-"))),
        )
    console.print(table)


@sandbox_app.command("extract-env")
def sandbox_extract_env(
    path: Annotated[
        Path,
        typer.Argument(
            help="Path to a project directory to inspect for required environment variables.",
        ),
    ],
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit machine-readable JSON honeytoken metadata (never raw values) to stdout.",
        ),
    ] = False,
) -> None:
    """Extract required env vars from a project and show synthesized honeytoken metadata."""
    if not path.exists() or not path.is_dir():
        typer.echo(
            redact_text(f"Error: path does not exist or is not a directory: {path}"),
            err=True,
        )
        raise typer.Exit(code=2)

    specs = build_honeytoken_env(path)

    if json_output:
        payload = [
            {
                "env_var": redact_text(spec.env_var),
                "token_kind": redact_text(spec.token_kind),
                "canary_id": redact_text(spec.canary_id),
                "source": redact_text(spec.source),
            }
            for spec in specs
        ]
        _write_stdout_utf8(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    console = Console()
    if not specs:
        console.print(
            Text(_console_safe("No required environment variables discovered.")),
            soft_wrap=True,
        )
        return

    table = Table(title="Synthesized Honeytoken Environment")
    table.add_column("Env Var", no_wrap=True)
    table.add_column("Token Kind", no_wrap=True)
    table.add_column("Canary ID", no_wrap=True)
    table.add_column("Source", overflow="fold")

    for spec in specs:
        table.add_row(
            Text(_console_safe(redact_text(spec.env_var))),
            Text(_console_safe(redact_text(spec.token_kind))),
            Text(_console_safe(redact_text(spec.canary_id))),
            Text(_console_safe(redact_text(spec.source))),
        )
    console.print(table)


@sandbox_app.command("run")
def sandbox_run(
    cmd: Annotated[
        str,
        typer.Option("--cmd", help="MCP server executable to run inside the sandbox."),
    ],
    arg: Annotated[
        list[str] | None,
        typer.Option("--arg", help="Argument passed to --cmd (repeatable)."),
    ] = None,
    workdir: Annotated[
        Path | None,
        typer.Option(
            "--workdir",
            help="Optional project directory used to synthesize honeytoken environment variables.",
        ),
    ] = None,
    runtime: Annotated[
        str,
        typer.Option(
            "--runtime",
            metavar="{local,gvisor}",
            help=(
                "Sandbox runtime: 'local' (isolated honeypot probe) or 'gvisor' "
                "(rootless Docker + runsc container)."
            ),
        ),
    ] = "local",
    gvisor_image: Annotated[
        str,
        typer.Option(
            "--gvisor-image",
            "--image",
            help="Container image for --runtime gvisor.",
        ),
    ] = "python:3.12-slim",
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Sandbox execution timeout in seconds."),
    ] = 20.0,
    invoke_tools: Annotated[
        bool,
        typer.Option(
            "--invoke-tools",
            help=(
                "Explicitly invoke up to 3 tools via tools/call during local "
                "stateful probing."
            ),
        ),
    ] = False,
    no_invoke: Annotated[
        bool,
        typer.Option(
            "--no-invoke",
            help="Deprecated backward-compatible flag (tools/call is disabled by default).",
            hidden=True,
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output to stdout."),
    ] = False,
) -> None:
    """Run an MCP server in a local honeypot sandbox or a hardened gVisor container."""
    if not cmd.strip():
        typer.echo("Error: --cmd must be a non-empty command.", err=True)
        raise typer.Exit(code=2)

    runtime_norm = runtime.strip().lower()
    if runtime_norm not in _VALID_SANDBOX_RUNTIMES:
        typer.echo(
            redact_text(
                f"Error: invalid --runtime {runtime!r}; expected one of: local, gvisor."
            ),
            err=True,
        )
        raise typer.Exit(code=2)

    if not math.isfinite(timeout) or timeout <= 0:
        typer.echo(
            "Error: --timeout must be a positive finite number of seconds.",
            err=True,
        )
        raise typer.Exit(code=2)

    if workdir is not None and (not workdir.exists() or not workdir.is_dir()):
        typer.echo(
            redact_text(f"Error: --workdir does not exist or is not a directory: {workdir}"),
            err=True,
        )
        raise typer.Exit(code=2)

    args = tuple(arg or ())
    effective_invoke = invoke_tools and not no_invoke

    if runtime_norm == "gvisor":
        if (
            not gvisor_image
            or not gvisor_image.strip()
            or gvisor_image.startswith("-")
            or any(ch.isspace() for ch in gvisor_image)
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in gvisor_image)
        ):
            typer.echo(
                redact_text(
                    "Error: invalid --gvisor-image value: must be non-empty and must not "
                    "start with '-' or contain whitespace or control characters."
                ),
                err=True,
            )
            raise typer.Exit(code=2)

        try:
            report = asyncio.run(
                run_sandbox(
                    cmd,
                    args,
                    workdir=workdir,
                    timeout_s=timeout,
                    invoke_tools=effective_invoke,
                    runtime="gvisor",
                    gvisor_image=gvisor_image,
                )
            )
        except ValueError as exc:
            typer.echo(f"Error: {redact_text(str(exc))}", err=True)
            raise typer.Exit(code=2) from None
    else:
        try:
            report = asyncio.run(
                run_sandbox_local(
                    cmd,
                    args,
                    workdir=workdir,
                    timeout_s=timeout,
                    invoke_tools=effective_invoke,
                )
            )
        except LiveDependencyError as exc:
            typer.echo(f"Error: {redact_text(str(exc))}", err=True)
            raise typer.Exit(code=2) from None

    if json_output:
        _write_stdout_utf8(
            json.dumps(report_to_dict(report), indent=2, ensure_ascii=False)
        )
    else:
        _render_sandbox_report_text(report, Console())

    if report.verdict in ("suspicious", "malicious"):
        raise typer.Exit(code=1)
    if report.verdict == "error":
        raise typer.Exit(code=2)


_VALID_GUARD_CLIENTS: dict[str, ClientName] = {client: client for client in SUPPORTED_CLIENTS}
_VALID_GUARD_FAIL_MODES: dict[str, FailMode] = {
    "closed": "closed",
    "open": "open",
}


def _parse_guard_clients(clients: list[str] | None) -> tuple[ClientName, ...]:
    """Validate repeatable --client values (supporting 'all' and default all 4 clients)."""
    if not clients:
        return SUPPORTED_CLIENTS

    selected: list[ClientName] = []
    seen: set[ClientName] = set()
    for raw in clients:
        normalized = raw.strip().lower().replace("-", "_")
        if normalized == "all":
            for client in SUPPORTED_CLIENTS:
                if client not in seen:
                    seen.add(client)
                    selected.append(client)
            continue
        matched = _VALID_GUARD_CLIENTS.get(normalized)
        if matched is None:
            supported = ", ".join((*SUPPORTED_CLIENTS, "all"))
            typer.echo(
                redact_text(
                    f"Error: invalid --client {raw!r}; expected one of: {supported}."
                ),
                err=True,
            )
            raise typer.Exit(code=2)
        if matched not in seen:
            seen.add(matched)
            selected.append(matched)
    return tuple(selected)


def _parse_guard_fail_mode(fail_mode: str) -> FailMode:
    """Validate --fail-mode ('closed' or 'open')."""
    matched = _VALID_GUARD_FAIL_MODES.get(fail_mode.strip().lower())
    if matched is None:
        typer.echo(
            redact_text(
                f"Error: invalid --fail-mode {fail_mode!r}; expected one of: closed, open."
            ),
            err=True,
        )
        raise typer.Exit(code=2)
    return matched


def _render_guard_results_text(
    results: Sequence[HookInstallResult],
    *,
    title: str,
    console: Console,
) -> None:
    """Render sanitized Rich output for guard install/uninstall results."""
    table = Table(title=title)
    table.add_column("Client", no_wrap=True)
    table.add_column("Scope", no_wrap=True)
    table.add_column("Action", no_wrap=True)
    table.add_column("Events", overflow="fold")
    table.add_column("Target Path", overflow="fold")
    table.add_column("Details", overflow="fold")

    for res in results:
        events_str = ", ".join(res.events) if res.events else "-"
        details_parts: list[str] = []
        if res.backup_path is not None:
            details_parts.append(f"backup={res.backup_path}")
        if res.error is not None:
            details_parts.append(f"error={res.error}")
        details_str = "; ".join(details_parts) if details_parts else "-"

        table.add_row(
            Text(_console_safe(redact_text(res.client))),
            Text(_console_safe(redact_text(res.scope))),
            Text(_console_safe(redact_text(res.action))),
            Text(_console_safe(redact_text(events_str))),
            Text(_console_safe(redact_text(str(res.target_path)))),
            Text(_console_safe(redact_text(details_str))),
        )
    console.print(table, soft_wrap=True)


def _render_guard_status_text(
    statuses: Sequence[GuardClientStatus],
    *,
    console: Console,
) -> None:
    """Render sanitized Rich output for guard status results."""
    table = Table(title="VetLock Guard Hook Status")
    table.add_column("Client", no_wrap=True)
    table.add_column("Scope", no_wrap=True)
    table.add_column("Installed", no_wrap=True)
    table.add_column("Events", overflow="fold")
    table.add_column("Target Path", overflow="fold")
    table.add_column("Error", overflow="fold")

    for st in statuses:
        events_str = ", ".join(st.events) if st.events else "-"
        installed_label = "yes" if st.installed else "no"
        table.add_row(
            Text(_console_safe(redact_text(st.client))),
            Text(_console_safe(redact_text(st.scope))),
            Text(_console_safe(installed_label)),
            Text(_console_safe(redact_text(events_str))),
            Text(_console_safe(redact_text(str(st.target_path)))),
            Text(_console_safe(redact_text(st.error or "-"))),
        )
    console.print(table, soft_wrap=True)


@guard_app.command("install")
def guard_install(
    client: Annotated[
        list[str] | None,
        typer.Option(
            "--client",
            help="Target client (claude_code, cursor, codex, copilot, or 'all'; repeatable).",
        ),
    ] = None,
    managed: Annotated[
        bool,
        typer.Option(
            "--managed",
            help="Install into OS-level managed hook paths instead of user scope.",
        ),
    ] = False,
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            help="Optional vetlock.yaml policy path embedded into installed hook commands.",
        ),
    ] = None,
    pins: Annotated[
        Path | None,
        typer.Option(
            "--pins",
            help="Optional pins.json baseline path embedded into installed hook commands.",
        ),
    ] = None,
    fail_mode: Annotated[
        str,
        typer.Option(
            "--fail-mode",
            metavar="{closed,open}",
            help="Failure mode embedded into installed hook commands ('closed' or 'open').",
        ),
    ] = "closed",
    no_backup: Annotated[
        bool,
        typer.Option(
            "--no-backup",
            help="Skip writing redacted .vetlock.bak backups before modifying existing files.",
        ),
    ] = False,
    home: Annotated[
        Path | None,
        typer.Option(
            "--home",
            help="Override user home directory for hook path resolution.",
            hidden=True,
        ),
    ] = None,
    managed_root: Annotated[
        Path | None,
        typer.Option(
            "--managed-root",
            help="Override OS managed root directory for hook path resolution.",
            hidden=True,
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output to stdout."),
    ] = False,
) -> None:
    """Install offline-first VetLock guard hooks for one or more AI coding clients."""
    selected_clients = _parse_guard_clients(client)
    resolved_fail_mode = _parse_guard_fail_mode(fail_mode)

    results = install_hooks(
        selected_clients,
        managed=managed,
        home=home,
        managed_root=managed_root,
        policy_path=policy,
        pins_path=pins,
        fail_mode=resolved_fail_mode,
        create_backup=not no_backup,
    )

    if json_output:
        payload = redact_json_value({"results": [res.to_dict() for res in results]})
        _write_stdout_utf8(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        _render_guard_results_text(
            results,
            title="VetLock Guard Hook Install",
            console=Console(),
        )

    if any(res.action == "error" for res in results):
        raise typer.Exit(code=1)


@guard_app.command("uninstall")
def guard_uninstall(
    client: Annotated[
        list[str] | None,
        typer.Option(
            "--client",
            help="Target client (claude_code, cursor, codex, copilot, or 'all'; repeatable).",
        ),
    ] = None,
    managed: Annotated[
        bool,
        typer.Option(
            "--managed",
            help="Uninstall from OS-level managed hook paths instead of user scope.",
        ),
    ] = False,
    no_backup: Annotated[
        bool,
        typer.Option(
            "--no-backup",
            help="Skip writing redacted .vetlock.bak backups before modifying existing files.",
        ),
    ] = False,
    home: Annotated[
        Path | None,
        typer.Option(
            "--home",
            help="Override user home directory for hook path resolution.",
            hidden=True,
        ),
    ] = None,
    managed_root: Annotated[
        Path | None,
        typer.Option(
            "--managed-root",
            help="Override OS managed root directory for hook path resolution.",
            hidden=True,
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output to stdout."),
    ] = False,
) -> None:
    """Remove VetLock-managed guard hooks while preserving unrelated user/admin hooks."""
    selected_clients = _parse_guard_clients(client)

    results = uninstall_hooks(
        selected_clients,
        managed=managed,
        home=home,
        managed_root=managed_root,
        create_backup=not no_backup,
    )

    if json_output:
        payload = redact_json_value({"results": [res.to_dict() for res in results]})
        _write_stdout_utf8(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        _render_guard_results_text(
            results,
            title="VetLock Guard Hook Uninstall",
            console=Console(),
        )

    if any(res.action == "error" for res in results):
        raise typer.Exit(code=1)


@guard_app.command("status")
def guard_status_cmd(
    client: Annotated[
        list[str] | None,
        typer.Option(
            "--client",
            help="Target client (claude_code, cursor, codex, copilot, or 'all'; repeatable).",
        ),
    ] = None,
    managed: Annotated[
        bool,
        typer.Option(
            "--managed",
            help="Inspect OS-level managed hook paths instead of user scope.",
        ),
    ] = False,
    home: Annotated[
        Path | None,
        typer.Option(
            "--home",
            help="Override user home directory for hook path resolution.",
            hidden=True,
        ),
    ] = None,
    managed_root: Annotated[
        Path | None,
        typer.Option(
            "--managed-root",
            help="Override OS managed root directory for hook path resolution.",
            hidden=True,
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output to stdout."),
    ] = False,
) -> None:
    """Show VetLock guard hook installation status for AI coding clients."""
    selected_clients = _parse_guard_clients(client)

    statuses = guard_status(
        selected_clients,
        managed=managed,
        home=home,
        managed_root=managed_root,
    )
    mdm_settings: ManagedMdmSettings = load_managed_mdm_settings()

    if json_output:
        payload = redact_json_value(
            {
                "statuses": [st.to_dict() for st in statuses],
                "mdm_settings": mdm_settings.to_dict(),
            }
        )
        _write_stdout_utf8(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        console = Console()
        _render_guard_status_text(statuses, console=console)
        if mdm_settings.is_configured or mdm_settings.warnings:
            mdm_summary = (
                f"MDM settings ({mdm_settings.source or 'none'}): "
                f"policy_path={mdm_settings.policy_path or '-'}, "
                f"fail_mode={mdm_settings.fail_mode or '-'}"
            )
            console.print(Text(_console_safe(redact_text(mdm_summary))), soft_wrap=True)
            for warn in mdm_settings.warnings:
                console.print(
                    Text(_console_safe(redact_text(f"MDM warning: {warn}")), style="yellow"),
                    soft_wrap=True,
                )

    if any(st.error is not None for st in statuses):
        raise typer.Exit(code=1)


@guard_app.command("eval")
def guard_eval(
    client: Annotated[
        str,
        typer.Option(
            "--client",
            help="Hook protocol client (claude_code, cursor, codex, copilot, or generic).",
        ),
    ] = "generic",
    event: Annotated[
        str | None,
        typer.Option(
            "--event",
            help="Optional hook event name fallback when omitted from the stdin payload.",
        ),
    ] = None,
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            help=(
                "Path to vetlock.yaml policy file (overrides managed MDM PolicyPath and "
                "<cwd>/vetlock.yaml)."
            ),
        ),
    ] = None,
    pins: Annotated[
        Path | None,
        typer.Option("--pins", help="Path to pins.json baseline file."),
    ] = None,
    fail_mode: Annotated[
        str | None,
        typer.Option(
            "--fail-mode",
            metavar="{closed,open}",
            help=(
                "Behavior when input/policy/pins cannot be evaluated ('closed' or 'open'; "
                "overrides managed MDM FailMode, defaults to 'closed')."
            ),
        ),
    ] = None,
    require_pin: Annotated[
        bool,
        typer.Option(
            "--require-pin",
            help="Deny MCP servers that are not present in pins.json.",
        ),
    ] = False,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional JSONL audit log file path."),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Maximum seconds to wait for stdin hook JSON."),
    ] = 5.0,
    max_bytes: Annotated[
        int,
        typer.Option("--max-bytes", help="Maximum UTF-8 bytes to read from stdin."),
    ] = 1_048_576,
    exit_code_on_deny: Annotated[
        int,
        typer.Option(
            "--exit-code-on-deny",
            help=(
                "Process exit code when decision is 'deny'. Defaults to 0 so IDE hook "
                "runners parse the structured JSON decision on stdout cleanly; set 2 for "
                "hard blocking exit-code enforcement."
            ),
        ),
    ] = 0,
) -> None:
    """Evaluate a hook JSON event from stdin offline and emit a client-formatted JSON decision."""
    mdm_settings = load_managed_mdm_settings()
    if fail_mode is not None:
        resolved_fail_mode = _parse_guard_fail_mode(fail_mode)
    elif mdm_settings.fail_mode is not None:
        resolved_fail_mode = mdm_settings.fail_mode
    else:
        resolved_fail_mode = "closed"
    resolved_policy = policy if policy is not None else mdm_settings.policy_path
    if not math.isfinite(timeout) or timeout <= 0:
        typer.echo(
            "Error: --timeout must be a positive finite number of seconds.",
            err=True,
        )
        raise typer.Exit(code=2)
    if max_bytes <= 0:
        typer.echo("Error: --max-bytes must be a positive integer.", err=True)
        raise typer.Exit(code=2)
    if exit_code_on_deny < 0:
        typer.echo("Error: --exit-code-on-deny must be a non-negative integer.", err=True)
        raise typer.Exit(code=2)

    decision = evaluate_hook_stream(
        sys.stdin,
        client=client,
        default_event=event,
        policy_path=resolved_policy,
        pins_path=pins,
        fail_mode=resolved_fail_mode,
        audit_log_path=audit_log,
        require_pin=require_pin,
        timeout_seconds=timeout,
        max_bytes=max_bytes,
    )

    print(json.dumps(decision.to_hook_output(client)))

    if decision.decision == "deny" and exit_code_on_deny != 0:
        raise typer.Exit(code=exit_code_on_deny)


_VALID_MDM_FORMATS: frozenset[str] = frozenset({"macos", "intune", "gpo"})


def _assert_safe_text_output_path(out_path: Path) -> None:
    """Refuse symlink parents, symlink targets, and non-regular existing files."""
    parent = out_path.parent
    if os_is_symlink(parent):
        raise ValueError(f"Refusing to write output inside symlink directory: {parent}")
    try:
        parent_st = os_lstat(parent)
    except FileNotFoundError:
        parent_st = None
    if parent_st is not None:
        if stat.S_ISLNK(parent_st.st_mode):
            raise ValueError(f"Refusing to write output inside symlink directory: {parent}")
        if not stat.S_ISDIR(parent_st.st_mode):
            raise ValueError(f"Output parent path is not a directory: {parent}")

    if os_is_symlink(out_path):
        raise ValueError(f"Refusing to write output to symlink target: {out_path}")
    try:
        target_st = os_lstat(out_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(target_st.st_mode):
        raise ValueError(f"Refusing to write output to symlink target: {out_path}")
    if not stat.S_ISREG(target_st.st_mode):
        raise ValueError(f"Refusing to write output to non-regular file: {out_path}")


def _write_text_atomic_safe(out_path: Path, text: str) -> Path:
    """Atomically write UTF-8 text to out_path while refusing symlinks."""
    _assert_safe_text_output_path(out_path)
    return atomic_write_text(
        out_path,
        text,
        mode=0o644,
        pre_replace_check=_assert_safe_text_output_path,
    )


def _render_inventory_summary_text(
    report: FleetInventoryReport,
    *,
    signed: bool,
    out_path: Path | None,
    console: Console,
) -> None:
    """Render a sanitized Rich summary of a FleetInventoryReport."""
    total_servers = sum(len(user.servers) for user in report.users)
    total_skills = sum(len(user.skills) for user in report.users)
    total_errors = len(report.errors) + sum(len(user.errors) for user in report.users)

    console.print(
        Text(_console_safe(redact_text(f"Host: {report.hostname} ({report.platform})"))),
        soft_wrap=True,
    )
    console.print(
        Text(
            _console_safe(
                f"Users: {len(report.users)} | Servers: {total_servers} | "
                f"Skills: {total_skills} | Errors: {total_errors} | "
                f"Signed: {'yes' if signed else 'no'}"
            )
        ),
        soft_wrap=True,
    )
    if out_path is not None:
        console.print(
            Text(_console_safe(redact_text(f"Bundle written to: {out_path}"))),
            soft_wrap=True,
        )

    user_table = Table(title="Fleet Inventory Users")
    user_table.add_column("User", no_wrap=True)
    user_table.add_column("Home", overflow="fold")
    user_table.add_column("Servers", no_wrap=True)
    user_table.add_column("Skills", no_wrap=True)
    user_table.add_column("Errors", no_wrap=True)

    for user in report.users:
        user_table.add_row(
            Text(_console_safe(redact_text(user.username))),
            Text(_console_safe(redact_text(user.home_dir))),
            Text(_console_safe(str(len(user.servers)))),
            Text(_console_safe(str(len(user.skills)))),
            Text(_console_safe(str(len(user.errors)))),
        )
    console.print(user_table, soft_wrap=True)

    if total_servers > 0:
        server_table = Table(title="Discovered MCP Servers")
        server_table.add_column("User", no_wrap=True)
        server_table.add_column("Client", no_wrap=True)
        server_table.add_column("Name", overflow="fold")
        server_table.add_column("Transport", no_wrap=True)
        server_table.add_column("Binary Sig", no_wrap=True)
        server_table.add_column("Source", overflow="fold")

        for user in report.users:
            for srv in user.servers:
                sig_status = (
                    srv.binary_signature.status if srv.binary_signature is not None else "-"
                )
                server_table.add_row(
                    Text(_console_safe(redact_text(user.username))),
                    Text(_console_safe(redact_text(srv.client))),
                    Text(_console_safe(redact_text(srv.name))),
                    Text(_console_safe(redact_text(srv.transport))),
                    Text(_console_safe(redact_text(sig_status))),
                    Text(_console_safe(redact_text(srv.source_path))),
                )
        console.print(server_table, soft_wrap=True)


@inventory_app.command("collect")
def inventory_collect(
    all_users: Annotated[
        bool,
        typer.Option(
            "--all-users",
            help="Enumerate and inspect all local user profiles (env-isolated per user).",
        ),
    ] = False,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            help="Optional output path for atomic 0o600 JSON inventory bundle.",
        ),
    ] = None,
    verify_signatures: Annotated[
        bool,
        typer.Option(
            "--verify-signatures",
            help="Enable OS code-signature checks (codesign/Authenticode) on stdio binaries.",
        ),
    ] = False,
    sign_env: Annotated[
        str | None,
        typer.Option(
            "--sign-env",
            help=(
                "Environment variable name holding the HMAC-SHA256 signing key "
                "(never pass raw signing keys on the command line)."
            ),
        ),
    ] = None,
    key_id: Annotated[
        str | None,
        typer.Option(
            "--key-id",
            help="Optional key identifier recorded in the HMAC signature metadata.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON inventory bundle to stdout."),
    ] = False,
) -> None:
    """Collect an offline, redacted fleet inventory bundle across one or more local users."""
    hmac_key: bytes | None = None
    if sign_env is not None:
        env_name = sign_env.strip()
        if not env_name:
            typer.echo("Error: --sign-env must be a non-empty environment variable name.", err=True)
            raise typer.Exit(code=2)
        raw_key = os.environ.get(env_name)
        if raw_key is None or not raw_key:
            typer.echo(
                redact_text(
                    f"Error: signing key environment variable {env_name!r} is unset or empty."
                ),
                err=True,
            )
            raise typer.Exit(code=2)
        hmac_key = raw_key.encode("utf-8")

    report = collect_fleet_inventory(
        all_users=all_users,
        verify_signatures=verify_signatures,
    )
    bundle = build_inventory_bundle(report, hmac_key=hmac_key, key_id=key_id)

    if out is not None:
        try:
            write_inventory_bundle(bundle, out)
        except (OSError, ValueError) as exc:
            typer.echo(
                f"Error: failed to write inventory bundle: {redact_text(str(exc))}",
                err=True,
            )
            raise typer.Exit(code=2) from None

    if json_output:
        _write_stdout_utf8(json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False))
        return

    _render_inventory_summary_text(
        report,
        signed=hmac_key is not None,
        out_path=out,
        console=Console(),
    )


@inventory_app.command("mdm-template")
def inventory_mdm_template(
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            metavar="{macos,intune,gpo}",
            help=(
                "MDM template format: 'macos' (.mobileconfig), "
                "'intune' (OMA-URI JSON), or 'gpo' (.reg)."
            ),
        ),
    ],
    policy_path: Annotated[
        str,
        typer.Option(
            "--policy-path",
            help="Managed vetlock.yaml policy path embedded into the MDM template.",
        ),
    ] = "/etc/vetlock/vetlock.yaml",
    fail_mode: Annotated[
        str,
        typer.Option(
            "--fail-mode",
            metavar="{closed,open}",
            help="Managed guard fail mode ('closed' or 'open').",
        ),
    ] = "closed",
    org_id: Annotated[
        str,
        typer.Option(
            "--org-id",
            help="Reverse-DNS organization identifier (used for macOS .mobileconfig).",
        ),
    ] = "dev.vetlock.managed",
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            help="Optional output path for symlink-safe atomic write (defaults to stdout).",
        ),
    ] = None,
) -> None:
    """Render an enterprise MDM deployment template for macOS, Intune, or Windows GPO."""
    normalized_fmt = fmt.strip().lower()
    if normalized_fmt not in _VALID_MDM_FORMATS:
        typer.echo(
            redact_text(
                f"Error: invalid --format {fmt!r}; expected one of: macos, intune, gpo."
            ),
            err=True,
        )
        raise typer.Exit(code=2)

    resolved_fail_mode = _parse_guard_fail_mode(fail_mode)

    try:
        if normalized_fmt == "macos":
            rendered = render_macos_mobileconfig(
                policy_path=policy_path,
                fail_mode=resolved_fail_mode,
                org_identifier=org_id,
            )
        elif normalized_fmt == "intune":
            payload = render_intune_oma_uri(
                policy_path=policy_path,
                fail_mode=resolved_fail_mode,
            )
            rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        else:
            rendered = render_windows_gpo_reg(
                policy_path=policy_path,
                fail_mode=resolved_fail_mode,
            )
    except ValueError as exc:
        typer.echo(f"Error: {redact_text(str(exc))}", err=True)
        raise typer.Exit(code=2) from None

    if out is not None:
        try:
            _write_text_atomic_safe(out, rendered)
        except (OSError, ValueError) as exc:
            typer.echo(
                f"Error: failed to write MDM template: {redact_text(str(exc))}",
                err=True,
            )
            raise typer.Exit(code=2) from None
        Console().print(
            Text(_console_safe(redact_text(f"Wrote {normalized_fmt} MDM template to {out}"))),
            soft_wrap=True,
        )
        return

    _write_stdout_utf8(rendered.rstrip("\n"))


@app.command(
    epilog=(
        "Examples: 'vetlock explain' (list all rules) | 'vetlock explain VL102' | "
        "'vetlock explain VL001 --json'"
    )
)
def explain(
    rule_id: Annotated[
        str | None,
        typer.Argument(
            help="Optional VetLock rule ID to explain (e.g., VL001, VL102, VL401). "
            "Omit to list all rules.",
        ),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON rule metadata to stdout."),
    ] = False,
) -> None:
    """Explain VetLock security rules and recommended remediation steps offline."""
    if rule_id is None:
        rules_list = [
            {
                "rule_id": rid,
                "name": meta["name"],
                "description": meta["shortDescription"],
                "remediation": meta["remediation"],
            }
            for rid, meta in sorted(RULE_CATALOG.items())
        ]
        if as_json:
            _write_stdout_utf8(
                json.dumps(
                    {
                        "vetlock_version": __version__,
                        "rule_count": len(rules_list),
                        "rules": rules_list,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return

        console = Console()
        table = Table(title=f"VetLock Rule Catalog ({len(rules_list)} rules)")
        table.add_column("Rule ID", style="bold cyan", no_wrap=True)
        table.add_column("Name", style="bold", overflow="fold")
        table.add_column("Description", overflow="fold")
        for item in rules_list:
            table.add_row(
                _console_safe(item["rule_id"]),
                _console_safe(item["name"]),
                _console_safe(item["description"]),
            )
        console.print(table)
        console.print(
            Text(
                "Run 'vetlock explain <RULE_ID>' for detailed remediation steps.",
                style="dim",
            ),
            soft_wrap=True,
        )
        return

    normalized = rule_id.strip().upper()
    meta = RULE_CATALOG.get(normalized)
    if meta is None:
        typer.echo(
            redact_text(
                f"Error: unknown rule ID {rule_id!r}. "
                "Run 'vetlock explain' to list all valid VetLock rule IDs."
            ),
            err=True,
        )
        raise typer.Exit(code=2)

    if as_json:
        _write_stdout_utf8(
            json.dumps(
                {
                    "vetlock_version": __version__,
                    "rule_id": normalized,
                    "name": meta["name"],
                    "description": meta["shortDescription"],
                    "remediation": meta["remediation"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return

    console = Console()
    console.print(
        Text(_console_safe(f"{normalized} - {meta['name']}"), style="bold cyan"),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(f"Description: {meta['shortDescription']}")),
        soft_wrap=True,
    )
    console.print(
        Text(_console_safe(f"Remediation: {meta['remediation']}"), style="green"),
        soft_wrap=True,
    )


@app.command(
    "ui",
    help="Launch the offline-first local web dashboard (requires vetlock[ui]).",
    epilog="Example: vetlock ui --port 8765 --no-open",
)
def ui(
    host: Annotated[
        str,
        typer.Option(
            "--host",
            help="Bind address (must be loopback by default; 127.0.0.1).",
        ),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", min=1, max=65535, help="TCP port for the local dashboard."),
    ] = 8765,
    no_open: Annotated[
        bool,
        typer.Option("--no-open", help="Do not automatically open the browser."),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option(
            "--data-dir",
            help="Directory holding dashboard.db (defaults to ~/.vetlock).",
        ),
    ] = None,
    workspace: Annotated[
        Path | None,
        typer.Option(
            "--workspace",
            help="Default workspace directory for offline scans.",
        ),
    ] = None,
    allow_non_loopback: Annotated[
        bool,
        typer.Option(
            "--allow-non-loopback",
            help="Explicitly allow binding to a non-loopback address (not recommended).",
        ),
    ] = False,
) -> None:
    """Start the local, offline-only VetLock dashboard on 127.0.0.1."""
    try:
        import uvicorn

        from vetlock.dashboard.app import create_app, is_loopback_host
        from vetlock.dashboard.services import DashboardConfig
    except ImportError:
        typer.echo(
            "Error: 'vetlock ui' requires the optional [ui] extra: pip install 'vetlock[ui]'",
            err=True,
        )
        raise typer.Exit(code=2) from None

    if not is_loopback_host(host) and not allow_non_loopback:
        typer.echo(
            redact_text(
                f"Error: refusing to bind dashboard to non-loopback address {host!r}. "
                "Use 127.0.0.1 or pass --allow-non-loopback explicitly."
            ),
            err=True,
        )
        raise typer.Exit(code=2)

    cfg = DashboardConfig(
        data_dir=data_dir if data_dir is not None else Path.home() / ".vetlock",
        cwd=workspace.resolve() if workspace is not None else Path.cwd(),
    )
    dashboard_app = create_app(cfg, bind_host=host, bind_port=port)
    display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    url = f"http://{display_host}:{port}/"
    typer.echo(f"VetLock Local Dashboard listening at {url} (offline mode, zero telemetry)")
    if not no_open:
        import webbrowser

        webbrowser.open(url)
    uvicorn.run(
        dashboard_app,
        host=host,
        port=port,
        server_header=False,
        log_level="warning",
    )
