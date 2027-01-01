"""Thin orchestration layer connecting the dashboard API to existing VetLock modules.

This module intentionally contains **no security analysis logic** of its own: scanning,
redaction, policy evaluation/compilation, guard inspection, inventory collection, and trust
scoring all delegate to the same ``vetlock.*`` functions the CLI uses. The dashboard never
connects to MCP servers, never executes sandboxes, and never writes to ``pins.json`` or
``observatory.db``.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import stat
import threading
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vetlock import __version__
from vetlock.atomic_io import os_is_symlink, os_lstat
from vetlock.errors import is_failure_code
from vetlock.guard import guard_status
from vetlock.inventory import build_inventory_bundle, collect_fleet_inventory
from vetlock.inventory.mdm import ManagedMdmSettings, load_managed_mdm_settings
from vetlock.models import (
    CoverageStats,
    Finding,
    ServerConfig,
    Severity,
    SkillArtifact,
    TargetError,
)
from vetlock.pins import PinStore, default_pins_path, skill_hash
from vetlock.policy import (
    ALL_TARGETS,
    CompiledPolicyValidationError,
    PolicyLoadError,
    VetLockPolicy,
    assert_valid_compiled_target,
    compile_policy,
    evaluate_policy,
    load_policy,
)
from vetlock.redaction import (
    redact_finding,
    redact_json_value,
    redact_text,
    sanitize_url_for_display,
)
from vetlock.report import RULE_CATALOG, render_json, render_sarif
from vetlock.scanner import ScanReport, run_offline_scan

from .schemas import (
    CompilePreviewRequest,
    DashboardError,
    PolicyCheckRequest,
    ScanRequest,
    SettingsUpdate,
)
from .store import (
    DEFAULT_RETENTION_SCANS,
    ConfigSnapshotRow,
    DashboardStore,
    ScanErrorRow,
    ScanFindingRow,
)

__all__ = ["DashboardConfig", "DashboardService", "report_from_payload"]

_SEVERITY_KEYS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_CONFIG_FAILURE_KINDS: frozenset[str] = frozenset(
    {"config", "pin_store", "registry", "live_server", "policy", "sandbox"}
)
_AUDIT_LOG_MAX_BYTES = 1_048_576
_SETTINGS_PATH_KEYS: tuple[str, ...] = (
    "policy_path",
    "pins_path",
    "observatory_db_path",
    "guard_audit_log_path",
)
_PIN_RULE_PREFIX = "VL30"


@dataclass
class DashboardConfig:
    """Runtime configuration for the local dashboard server and service layer."""

    data_dir: Path = field(default_factory=lambda: Path.home() / ".vetlock")
    db_path: Path | None = None
    home: Path | None = None
    cwd: Path | None = None
    managed_root: Path | None = None
    mdm_loader: Callable[[], ManagedMdmSettings] = load_managed_mdm_settings

    @property
    def resolved_db_path(self) -> Path:
        return self.db_path if self.db_path is not None else self.data_dir / "dashboard.db"


def _now() -> str:
    return datetime.now(UTC).isoformat()


# ---------------------------------------------------------------------------- path validation
def validate_user_path(
    raw: str,
    *,
    field_name: str,
    must_exist: bool = True,
    kind: str = "any",
) -> Path:
    """Validate a user-supplied absolute path: no NUL/control chars, no symlink, existence."""
    if not raw or not raw.strip():
        raise DashboardError(400, "INVALID_PATH", f"{field_name} must not be empty.")
    if any(ch in raw for ch in ("\x00", "\r", "\n")):
        raise DashboardError(
            400,
            "INVALID_PATH",
            f"{field_name} contains forbidden control characters.",
            "Remove NUL or newline characters from the path.",
        )
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise DashboardError(
            400,
            "INVALID_PATH",
            redact_text(f"{field_name} must be an absolute path: {raw}"),
            "Provide a full absolute path (for example C:\\\\repo or /home/me/repo).",
        )
    if os_is_symlink(path):
        raise DashboardError(
            400,
            "SYMLINK_REFUSED",
            redact_text(f"{field_name} refers to a symlink, which is refused: {raw}"),
            "Point the setting at the real file or directory instead of a symlink.",
        )
    if must_exist:
        try:
            st = os_lstat(path)
        except OSError:
            raise DashboardError(
                400,
                "PATH_NOT_FOUND",
                redact_text(f"{field_name} does not exist: {raw}"),
                "Create the file or choose an existing path.",
            ) from None
        if kind == "file" and not stat.S_ISREG(st.st_mode):
            raise DashboardError(
                400, "INVALID_PATH", redact_text(f"{field_name} is not a regular file: {raw}")
            )
        if kind == "dir" and not stat.S_ISDIR(st.st_mode):
            raise DashboardError(
                400, "INVALID_PATH", redact_text(f"{field_name} is not a directory: {raw}")
            )
    return path


def _validate_paths(raws: Sequence[str], *, field_name: str, kind: str) -> list[Path]:
    return [validate_user_path(raw, field_name=field_name, kind=kind) for raw in raws]


def _paginate(items: list[dict[str, Any]], limit: int, offset: int) -> dict[str, Any]:
    return {
        "items": items[offset : offset + limit],
        "total": len(items),
        "limit": limit,
        "offset": offset,
    }


def _sha256_file(path: Path, cache: dict[Path, str | None]) -> str | None:
    key = Path(path)
    if key in cache:
        return cache[key]
    try:
        digest: str | None = hashlib.sha256(key.read_bytes()).hexdigest()
    except OSError:
        digest = None
    cache[key] = digest
    return digest


def _server_entry_digest(cfg: ServerConfig) -> str:
    """Hash a normalized MCP server entry; secret values are hashed, never stored."""
    normalized = {
        "command": cfg.command,
        "args": list(cfg.args),
        "url": cfg.url,
        "env": {k: hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in cfg.env.items()},
        "headers": {
            k: hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in cfg.headers.items()
        },
        "scope": cfg.scope,
    }
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def report_from_payload(payload: dict[str, Any]) -> ScanReport:
    """Rebuild a ScanReport from a stored VetLock JSON v1 payload (for SARIF downloads)."""
    findings: list[Finding] = []
    for item in payload.get("findings", []):
        confidence = item.get("confidence")
        findings.append(
            Finding(
                rule_id=str(item["rule_id"]),
                severity=Severity[str(item["severity"]).upper()],
                target_key=str(item["target_key"]),
                message=str(item["message"]),
                evidence=str(item.get("evidence") or ""),
                tool=item.get("tool"),
                source=Path(item["source"]) if item.get("source") else None,
                fingerprint=item.get("fingerprint"),
                confidence=confidence if confidence in ("high", "medium", "low") else None,
            )
        )
    errors = tuple(
        TargetError(
            target_kind=item["target_kind"],
            path=Path(str(item["path"])),
            message=str(item["message"]),
            failure_code=item.get("failure_code"),
            is_failure=bool(item.get("is_failure", True)),
        )
        for item in payload.get("errors", [])
    )
    coverage_raw = payload.get("coverage", {})
    coverage = CoverageStats(
        **{k: int(v) for k, v in coverage_raw.items() if k in CoverageStats.__dataclass_fields__}
    )
    return ScanReport(
        findings=tuple(findings),
        errors=errors,
        warnings=tuple(str(w) for w in payload.get("warnings", [])),
        coverage=coverage,
    )


class DashboardService:
    """Business-logic-free façade used by the FastAPI routers."""

    def __init__(self, config: DashboardConfig, store: DashboardStore) -> None:
        self.config = config
        self.store = store
        self._scan_lock = threading.Lock()
        self._inventory_lock = threading.Lock()
        self._inventory: dict[str, Any] | None = None

    # ------------------------------------------------------------------ helpers
    @property
    def home(self) -> Path:
        return self.config.home if self.config.home is not None else Path.home()

    def _default_cwd(self) -> Path:
        return self.config.cwd if self.config.cwd is not None else Path.cwd()

    def _settings_path(self, key: str) -> Path | None:
        raw = self.store.get_setting(key)
        if isinstance(raw, str) and raw:
            return Path(raw)
        return None

    def _resolve_workspace(self, raw: str | None) -> Path:
        if raw:
            return validate_user_path(raw, field_name="workspace_path", kind="dir")
        workspaces = self.store.get_setting("workspace_paths")
        if isinstance(workspaces, list) and workspaces and isinstance(workspaces[0], str):
            return validate_user_path(workspaces[0], field_name="workspace_paths[0]", kind="dir")
        return self._default_cwd()

    def _discover(
        self,
        *,
        workspace: Path,
        config_paths: Sequence[Path],
        schema_paths: Sequence[Path],
        skills_dirs: Sequence[Path],
        include_configs: bool,
        include_skills: bool,
    ) -> tuple[list[Any], list[Any], list[Any], list[TargetError], list[str]]:
        # Reuse the CLI's exact discovery routine so dashboard and CLI scans never diverge.
        from vetlock.cli import _discover_targets

        return _discover_targets(
            config=list(config_paths) or None,
            schema_file=list(schema_paths) or None,
            skills_dir=list(skills_dirs) or None,
            no_configs=not include_configs,
            no_skills=not include_skills,
            home=self.home,
            cwd=workspace,
        )

    # ------------------------------------------------------------------ health / rules
    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "vetlock_version": __version__,
            "offline_mode": True,
            "telemetry_enabled": False,
            "live_connect_enabled": False,
        }

    def rules(self) -> list[dict[str, Any]]:
        return [{"rule_id": rule_id, **meta} for rule_id, meta in sorted(RULE_CATALOG.items())]

    def rule(self, rule_id: str) -> dict[str, Any]:
        key = rule_id.strip().upper()
        meta = RULE_CATALOG.get(key)
        if meta is None:
            raise DashboardError(
                404,
                "RULE_NOT_FOUND",
                redact_text(f"Unknown rule ID: {rule_id}"),
                "List all rules with GET /api/v1/rules or run 'vetlock explain'.",
            )
        return {"rule_id": key, **meta}

    # ------------------------------------------------------------------ scans
    def begin_scan(self, request: ScanRequest) -> tuple[int, Callable[[], None]]:
        """Validate a scan request, reserve the single-flight slot, and return a runner."""
        workspace = self._resolve_workspace(request.workspace_path)
        config_paths = _validate_paths(request.config_paths, field_name="config_paths", kind="file")
        schema_paths = _validate_paths(request.schema_paths, field_name="schema_paths", kind="any")
        skills_dirs = _validate_paths(request.skills_dirs, field_name="skills_dirs", kind="dir")
        pins_path: Path | None = None
        if request.include_pins:
            if request.pins_path:
                pins_path = validate_user_path(
                    request.pins_path, field_name="pins_path", kind="file"
                )
            else:
                configured = self._settings_path("pins_path")
                pins_path = configured if configured is not None else default_pins_path()

        if not self._scan_lock.acquire(blocking=False):
            raise DashboardError(
                409,
                "SCAN_IN_PROGRESS",
                "Another scan is already running.",
                "Wait for the active scan to finish, then retry.",
            )
        try:
            scan_id = self.store.create_scan_run(
                vetlock_version=__version__,
                workspace_path=str(workspace),
            )
        except Exception:
            self._scan_lock.release()
            raise

        def _runner() -> None:
            try:
                self._execute_scan(
                    scan_id,
                    workspace=workspace,
                    config_paths=config_paths,
                    schema_paths=schema_paths,
                    skills_dirs=skills_dirs,
                    include_configs=request.include_configs,
                    include_skills=request.include_skills,
                    pins_path=pins_path,
                )
            except Exception as exc:  # pragma: no cover - defensive; reported to UI
                self.store.fail_scan_run(scan_id, redact_text(f"Scan failed: {exc}"))
            finally:
                self._scan_lock.release()

        return scan_id, _runner

    @property
    def scan_running(self) -> bool:
        return self._scan_lock.locked()

    def _execute_scan(
        self,
        scan_id: int,
        *,
        workspace: Path,
        config_paths: Sequence[Path],
        schema_paths: Sequence[Path],
        skills_dirs: Sequence[Path],
        include_configs: bool,
        include_skills: bool,
        pins_path: Path | None,
    ) -> None:
        configs, schemas, skills, errors, warnings = self._discover(
            workspace=workspace,
            config_paths=config_paths,
            schema_paths=schema_paths,
            skills_dirs=skills_dirs,
            include_configs=include_configs,
            include_skills=include_skills,
        )
        pin_store: PinStore | None = None
        if pins_path is not None and pins_path.exists():
            pin_store = PinStore(pins_path, read_only=True)
            if pin_store.load_failed:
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

        report = run_offline_scan(
            configs=configs,
            schemas=schemas,
            skills=skills,
            errors=errors,
            warnings=warnings,
            pins=pin_store,
        )
        total = (
            report.coverage.configs_scanned
            + report.coverage.schemas_scanned
            + report.coverage.skills_scanned
        )
        if total == 0 and not report.coverage.has_failures:
            report = replace(
                report,
                warnings=(*report.warnings, "No MCP configs, schemas, or skills found to scan."),
            )

        payload: dict[str, Any] = json.loads(render_json(report))
        finding_rows = [
            ScanFindingRow(
                rule_id=item["rule_id"],
                severity=int(Severity[str(item["severity"]).upper()]),
                severity_name=str(item["severity"]),
                target_key=item["target_key"],
                tool_name=item.get("tool"),
                source_path=item.get("source"),
                message=item["message"],
                evidence=item.get("evidence") or "",
                fingerprint=item["fingerprint"],
            )
            for item in payload["findings"]
        ]
        error_rows = [
            ScanErrorRow(
                target_kind=item["target_kind"],
                path=item["path"],
                message=item["message"],
                failure_code=item.get("failure_code"),
                is_failure=bool(item.get("is_failure", True)),
            )
            for item in payload["errors"]
        ]
        snapshots = self._build_snapshots(configs, skills, pin_store)
        retention = self.store.get_setting("retention_scans")
        self.store.complete_scan_run(
            scan_id,
            report_payload=payload,
            findings=finding_rows,
            errors=error_rows,
            snapshots=snapshots,
            retention=int(retention) if isinstance(retention, int) else DEFAULT_RETENTION_SCANS,
        )

    def _build_snapshots(
        self,
        configs: Sequence[ServerConfig],
        skills: Sequence[SkillArtifact],
        pin_store: PinStore | None,
    ) -> list[ConfigSnapshotRow]:
        cache: dict[Path, str | None] = {}
        rows: list[ConfigSnapshotRow] = []
        for cfg in configs:
            rows.append(
                ConfigSnapshotRow(
                    client=cfg.client,
                    target_kind="mcp_config",
                    target_key=cfg.key,
                    source_path=str(cfg.source),
                    sha256=_server_entry_digest(cfg),
                    metadata={
                        "name": cfg.name,
                        "transport": cfg.transport,
                        "scope": cfg.scope,
                        "env_keys": sorted(cfg.env.keys()),
                        "header_keys": sorted(cfg.headers.keys()),
                        "url": sanitize_url_for_display(cfg.url) if cfg.url else None,
                        "file_sha256": _sha256_file(cfg.source, cache),
                    },
                )
            )
        for skill in skills:
            rows.append(
                ConfigSnapshotRow(
                    client="workspace",
                    target_kind="skill",
                    target_key=skill.key,
                    source_path=str(skill.path),
                    sha256=skill_hash(skill),
                    metadata={
                        "kind": skill.kind,
                        "name": skill.name,
                        "companion_count": len(skill.companion_scripts),
                    },
                )
            )
        if pin_store is not None and not pin_store.load_failed:
            digest = _sha256_file(pin_store.path, cache)
            if digest is not None:
                rows.append(
                    ConfigSnapshotRow(
                        client="vetlock",
                        target_kind="pin_baseline",
                        target_key="pins.json",
                        source_path=str(pin_store.path),
                        sha256=digest,
                        metadata={},
                    )
                )
        return rows

    def list_scans(self, limit: int, offset: int) -> dict[str, Any]:
        items, total = self.store.list_scan_runs(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def _require_scan(self, scan_id: int) -> dict[str, Any]:
        scan = self.store.get_scan_run(scan_id)
        if scan is None:
            raise DashboardError(404, "SCAN_NOT_FOUND", f"Scan {scan_id} does not exist.")
        return scan

    def get_scan(self, scan_id: int) -> dict[str, Any]:
        scan = self._require_scan(scan_id)
        scan["errors"] = self.store.list_errors(scan_id)
        scan["finding_count"] = len(self.store.list_findings(scan_id))
        return scan

    def diff_scans(self, scan_id: int, other_scan_id: int) -> dict[str, Any]:
        self._require_scan(scan_id)
        self._require_scan(other_scan_id)
        base = {f["fingerprint"]: f for f in self.store.list_findings(scan_id)}
        other = {f["fingerprint"]: f for f in self.store.list_findings(other_scan_id)}
        return {
            "scan_id": scan_id,
            "other_scan_id": other_scan_id,
            "added": [other[k] for k in sorted(other.keys() - base.keys())],
            "resolved": [base[k] for k in sorted(base.keys() - other.keys())],
            "unchanged": [other[k] for k in sorted(other.keys() & base.keys())],
        }

    # ------------------------------------------------------------------ findings
    def list_findings(
        self,
        *,
        scan_id: int | None,
        severity: str | None,
        rule_id: str | None,
        client: str | None,
        q: str | None,
        sort: str,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        target_scan = scan_id if scan_id is not None else self.store.latest_completed_scan_id()
        if target_scan is None:
            return {**_paginate([], limit, offset), "scan_id": None}
        self._require_scan(target_scan)
        items = self.store.list_findings(target_scan)
        if severity:
            wanted = {s.strip().lower() for s in severity.split(",") if s.strip()}
            items = [f for f in items if f["severity"] in wanted]
        if rule_id:
            items = [f for f in items if f["rule_id"].upper() == rule_id.strip().upper()]
        if client:
            prefix = f"{client.strip().lower()}:"
            items = [f for f in items if f["target_key"].lower().startswith(prefix)]
        if q:
            needle = q.strip().lower()
            items = [
                f
                for f in items
                if needle in f["message"].lower()
                or needle in f["target_key"].lower()
                or needle in f["rule_id"].lower()
                or needle in (f["tool"] or "").lower()
            ]
        if sort == "rule_id":
            items.sort(key=lambda f: (f["rule_id"], -f["severity_rank"], f["target_key"]))
        elif sort == "target_key":
            items.sort(key=lambda f: (f["target_key"], -f["severity_rank"], f["rule_id"]))
        return {**_paginate(items, limit, offset), "scan_id": target_scan}

    def get_finding(self, finding_id: int) -> dict[str, Any]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise DashboardError(404, "FINDING_NOT_FOUND", f"Finding {finding_id} does not exist.")
        meta = RULE_CATALOG.get(finding["rule_id"])
        finding["rule"] = {"rule_id": finding["rule_id"], **meta} if meta is not None else None
        return finding

    # ------------------------------------------------------------------ reports
    def report_json(self, scan_id: int) -> str:
        self._require_scan(scan_id)
        raw = self.store.get_report_json(scan_id)
        if raw is None:
            raise DashboardError(
                409, "SCAN_NOT_COMPLETED", f"Scan {scan_id} has not completed successfully."
            )
        return raw

    def report_sarif(self, scan_id: int) -> str:
        payload = json.loads(self.report_json(scan_id))
        return render_sarif(report_from_payload(payload))

    # ------------------------------------------------------------------ inventory
    def inventory(self, *, refresh: bool) -> dict[str, Any]:
        with self._inventory_lock:
            if refresh or self._inventory is None:
                if not refresh:
                    return {"collected": False, "bundle": None}
                user_homes = (
                    {getpass.getuser(): self.config.home} if self.config.home is not None else None
                )
                report = collect_fleet_inventory(
                    all_users=False,
                    user_homes=user_homes,
                    verify_signatures=False,
                    include_skills=True,
                )
                self._inventory = build_inventory_bundle(report, hmac_key=None)
            return {"collected": True, "bundle": self._inventory}

    def inventory_clients(self) -> dict[str, Any]:
        data = self.inventory(refresh=False)
        bundle = data["bundle"]
        if bundle is None:
            return {"collected": False, "clients": []}
        clients: dict[str, dict[str, Any]] = {}
        for user in bundle.get("users", []):
            for server in user.get("servers", []):
                entry = clients.setdefault(
                    server["client"], {"client": server["client"], "servers": 0, "skills": 0,
                                       "stdio": 0, "http": 0}
                )
                entry["servers"] += 1
                transport = server.get("transport")
                if transport in ("stdio", "http"):
                    entry[transport] += 1
            for skill in user.get("skills", []):
                entry = clients.setdefault(
                    skill["client"], {"client": skill["client"], "servers": 0, "skills": 0,
                                      "stdio": 0, "http": 0}
                )
                entry["skills"] += 1
        return {"collected": True, "clients": sorted(clients.values(), key=lambda c: c["client"])}

    # ------------------------------------------------------------------ guard
    def guard(self) -> dict[str, Any]:
        statuses = [
            *guard_status(None, managed=False, home=self.config.home),
            *guard_status(None, managed=True, managed_root=self.config.managed_root),
        ]
        mdm = self.config.mdm_loader()
        return {
            "statuses": [st.to_dict() for st in statuses],
            "mdm_settings": {**mdm.to_dict(), "is_configured": mdm.is_configured},
        }

    def guard_audit_log(self, limit: int, offset: int) -> dict[str, Any]:
        path = self._settings_path("guard_audit_log_path")
        if path is None:
            return {"configured": False, **_paginate([], limit, offset)}
        if os_is_symlink(path):
            raise DashboardError(400, "SYMLINK_REFUSED", "Guard audit log path is a symlink.")
        try:
            st = os_lstat(path)
        except OSError:
            return {"configured": True, "exists": False, **_paginate([], limit, offset)}
        if not stat.S_ISREG(st.st_mode):
            raise DashboardError(400, "INVALID_PATH", "Guard audit log path is not a regular file.")
        with path.open("rb") as handle:
            truncated = st.st_size > _AUDIT_LOG_MAX_BYTES
            if truncated:
                handle.seek(st.st_size - _AUDIT_LOG_MAX_BYTES)
            data = handle.read(_AUDIT_LOG_MAX_BYTES)
        lines = data.decode("utf-8", errors="replace").splitlines()
        if truncated and lines:
            lines = lines[1:]
        entries: list[dict[str, Any]] = []
        for line in reversed(lines):
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                parsed = {"unparsed": line[:2000]}
            entries.append(parsed if isinstance(parsed, dict) else {"value": parsed})
        return {
            "configured": True,
            "exists": True,
            "truncated": truncated,
            **_paginate(entries, limit, offset),
        }

    # ------------------------------------------------------------------ policies
    def _resolve_policy_path(self, raw: str | None) -> tuple[Path | None, str]:
        if raw:
            return validate_user_path(raw, field_name="policy_path", kind="file"), "request"
        configured = self._settings_path("policy_path")
        if configured is not None:
            return configured, "settings"
        mdm = self.config.mdm_loader()
        if mdm.policy_path is not None:
            return mdm.policy_path, "mdm"
        candidate = self._resolve_workspace(None) / "vetlock.yaml"
        if candidate.is_file():
            return candidate, "workspace"
        return None, "none"

    def _load_policy(self, path: Path) -> VetLockPolicy:
        if os_is_symlink(path):
            raise DashboardError(400, "SYMLINK_REFUSED", "Policy path is a symlink.")
        try:
            return load_policy(path)
        except PolicyLoadError as exc:
            raise DashboardError(
                422,
                "POLICY_LOAD_ERROR",
                redact_text(str(exc)),
                "Fix the vetlock.yaml syntax and re-run 'vetlock policy check'.",
            ) from None

    def current_policy(self) -> dict[str, Any]:
        path, source = self._resolve_policy_path(None)
        if path is None:
            return {
                "configured": False,
                "source": source,
                "policy_path": None,
                "valid": None,
                "policy": None,
                "error": None,
                "last_check": self.store.get_setting("last_policy_check"),
            }
        try:
            policy = self._load_policy(path)
        except DashboardError as exc:
            return {
                "configured": True,
                "source": source,
                "policy_path": str(path),
                "valid": False,
                "policy": None,
                "error": {"code": exc.code, "message": exc.message},
                "last_check": self.store.get_setting("last_policy_check"),
            }
        return {
            "configured": True,
            "source": source,
            "policy_path": str(path),
            "valid": True,
            "policy": policy.model_dump(mode="json"),
            "error": None,
            "last_check": self.store.get_setting("last_policy_check"),
        }

    def check_policy(self, request: PolicyCheckRequest) -> dict[str, Any]:
        path, source = self._resolve_policy_path(request.policy_path)
        if path is None:
            raise DashboardError(
                404,
                "POLICY_NOT_CONFIGURED",
                "No vetlock.yaml policy is configured.",
                "Set a policy path in Settings or add vetlock.yaml to your workspace.",
            )
        policy = self._load_policy(path)
        workspace = self._resolve_workspace(request.workspace_path)
        configs, _schemas, skills, errors, warnings = self._discover(
            workspace=workspace,
            config_paths=_validate_paths(
                request.config_paths, field_name="config_paths", kind="file"
            ),
            schema_paths=(),
            skills_dirs=_validate_paths(request.skills_dirs, field_name="skills_dirs", kind="dir"),
            include_configs=request.include_configs,
            include_skills=request.include_skills,
        )
        raw_findings = evaluate_policy(policy, configs=configs, skills=skills)
        redacted_findings = tuple(
            sorted(
                (redact_finding(f) for f in raw_findings),
                key=lambda f: (-int(f.severity), f.rule_id, f.target_key, f.tool or ""),
            )
        )
        redacted_errors = tuple(replace(e, message=redact_text(e.message)) for e in errors)

        def _failed(kinds: frozenset[str]) -> int:
            return sum(
                1
                for e in redacted_errors
                if e.target_kind in kinds and e.is_failure and is_failure_code(e.failure_code)
            )

        report = ScanReport(
            findings=redacted_findings,
            errors=redacted_errors,
            warnings=tuple(redact_text(w) for w in warnings),
            coverage=CoverageStats(
                configs_scanned=len(configs),
                configs_failed=_failed(_CONFIG_FAILURE_KINDS),
                skills_scanned=len(skills),
                skills_failed=_failed(frozenset({"skill"})),
            ),
        )
        payload: dict[str, Any] = json.loads(render_json(report))
        summary = {
            "checked_at": _now(),
            "policy_path": str(path),
            "source": source,
            "status": "pass" if not payload["findings"] else "fail",
            "violation_count": len(payload["findings"]),
            "incomplete_scan": payload["incomplete_scan"],
        }
        self.store.set_settings({"last_policy_check": summary})
        return {"summary": summary, "report": payload}

    def compile_preview(self, request: CompilePreviewRequest) -> dict[str, Any]:
        path, source = self._resolve_policy_path(request.policy_path)
        if path is None:
            raise DashboardError(
                404,
                "POLICY_NOT_CONFIGURED",
                "No vetlock.yaml policy is configured.",
                "Set a policy path in Settings or add vetlock.yaml to your workspace.",
            )
        policy = self._load_policy(path)
        targets = tuple(dict.fromkeys(request.targets)) or ALL_TARGETS
        result = compile_policy(policy, targets=targets)
        compiled_targets: list[dict[str, Any]] = []
        for compiled in result.targets:
            try:
                assert_valid_compiled_target(compiled)
                validation_error = None
            except CompiledPolicyValidationError as exc:
                validation_error = redact_text(str(exc))
            compiled_targets.append(
                {
                    "ide": compiled.ide,
                    "filename": compiled.filename,
                    "payload": compiled.payload,
                    "validation_error": validation_error,
                    "compatibility": [
                        {
                            "ide": item.ide,
                            "control": item.control,
                            "status": item.status,
                            "detail": item.detail,
                        }
                        for item in compiled.compatibility
                    ],
                }
            )
        return {
            "policy_path": str(path),
            "source": source,
            "has_unsupported": result.has_unsupported,
            "written_files": [],
            "targets": compiled_targets,
        }

    # ------------------------------------------------------------------ registry
    def _observatory_path(self) -> Path:
        configured = self._settings_path("observatory_db_path")
        return configured if configured is not None else self.config.data_dir / "observatory.db"

    def _open_observatory(self) -> Any:
        from vetlock.observatory import ObservatoryStore

        path = self._observatory_path()
        if not path.is_file() and not os_is_symlink(path):
            return None
        try:
            return ObservatoryStore(path, read_only=True)
        except (OSError, ValueError) as exc:
            raise DashboardError(
                409,
                "OBSERVATORY_UNAVAILABLE",
                redact_text(str(exc)),
                "Run 'vetlock observatory import' or fix the observatory_db_path setting.",
            ) from None

    @staticmethod
    def _target_hash(canonical_id: str) -> str:
        return hashlib.sha256(canonical_id.encode("utf-8")).hexdigest()[:16]

    def registry_targets(
        self,
        *,
        grade: str | None,
        kind: str | None,
        freshness_status: str | None,
        q: str | None,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        from vetlock.observatory.scoring import compute_trust_score

        store = self._open_observatory()
        if store is None:
            return {
                "available": False,
                "db_path": str(self._observatory_path()),
                **_paginate([], limit, offset),
            }
        with store:
            items: list[dict[str, Any]] = []
            for target in store.list_targets(active_only=True):
                score = compute_trust_score(target, store)
                items.append(
                    {
                        "canonical_id_hash": self._target_hash(target.canonical_id),
                        "canonical_id": target.canonical_id,
                        "kind": target.kind,
                        "display_name": target.display_name,
                        "endpoint_or_pkg": target.endpoint_or_pkg,
                        "grade": score.grade,
                        "score": score.score,
                        "freshness_status": score.freshness_status,
                        "confidence": score.confidence,
                        "drift_count": score.drift_count,
                        "latest_snapshot_at": score.latest_snapshot_at,
                    }
                )
        if grade:
            wanted = {g.strip().upper() for g in grade.split(",") if g.strip()}
            items = [i for i in items if i["grade"] in wanted]
        if kind:
            items = [i for i in items if i["kind"] == kind]
        if freshness_status:
            items = [i for i in items if i["freshness_status"] == freshness_status]
        if q:
            needle = q.strip().lower()
            items = [
                i
                for i in items
                if needle in i["canonical_id"].lower() or needle in i["display_name"].lower()
            ]
        return {"available": True, "db_path": str(self._observatory_path()),
                **_paginate(items, limit, offset)}

    def registry_target(self, canonical_id_hash: str) -> dict[str, Any]:
        from vetlock.observatory.scoring import compute_trust_score

        store = self._open_observatory()
        if store is None:
            raise DashboardError(404, "OBSERVATORY_UNAVAILABLE", "No observatory database found.")
        with store:
            for target in store.list_targets(active_only=False):
                if self._target_hash(target.canonical_id) != canonical_id_hash:
                    continue
                score = compute_trust_score(target, store)
                drifts = store.list_drifts(canonical_id=target.canonical_id, limit=100)
                return {
                    "target": asdict(target),
                    "canonical_id_hash": canonical_id_hash,
                    "trust": asdict(score),
                    "drift_events": [
                        {**asdict(d), "severity": d.severity.name.lower()} for d in drifts
                    ],
                }
        raise DashboardError(404, "TARGET_NOT_FOUND", "Registry target not found.")

    # ------------------------------------------------------------------ history
    def history(self, *, target: str | None, limit: int, offset: int) -> dict[str, Any]:
        events: list[dict[str, Any]] = []
        previous: dict[tuple[str, str, str], dict[str, Any]] = {}
        for scan_id in self.store.completed_scan_ids():
            scan = self.store.get_scan_run(scan_id)
            assert scan is not None
            current = {
                (s["target_kind"], s["target_key"], s["source_path"]): s
                for s in self.store.list_snapshots(scan_id)
            }
            if previous:
                for key in sorted(current.keys() - previous.keys()):
                    events.append(self._history_event("added", scan, current[key], None))
                for key in sorted(previous.keys() - current.keys()):
                    events.append(self._history_event("removed", scan, None, previous[key]))
                for key in sorted(current.keys() & previous.keys()):
                    if current[key]["sha256"] != previous[key]["sha256"]:
                        events.append(
                            self._history_event("changed", scan, current[key], previous[key])
                        )
            for finding in self.store.list_findings(scan_id):
                if finding["rule_id"].startswith(_PIN_RULE_PREFIX):
                    events.append(
                        {
                            "event": "pin_drift",
                            "scan_id": scan_id,
                            "observed_at": scan["finished_at"] or scan["started_at"],
                            "target_kind": "pin_baseline",
                            "target_key": finding["target_key"],
                            "source_path": finding["source"],
                            "rule_id": finding["rule_id"],
                            "severity": finding["severity"],
                            "message": finding["message"],
                        }
                    )
            previous = current
        events.reverse()
        if target:
            needle = target.strip().lower()
            events = [e for e in events if needle in str(e["target_key"]).lower()]
        return _paginate(events, limit, offset)

    @staticmethod
    def _history_event(
        kind: str,
        scan: dict[str, Any],
        current: dict[str, Any] | None,
        previous: dict[str, Any] | None,
    ) -> dict[str, Any]:
        ref = current if current is not None else previous
        assert ref is not None
        return {
            "event": kind,
            "scan_id": scan["id"],
            "observed_at": scan["finished_at"] or scan["started_at"],
            "target_kind": ref["target_kind"],
            "target_key": ref["target_key"],
            "client": ref["client"],
            "source_path": ref["source_path"],
            "old_sha256": previous["sha256"] if previous is not None else None,
            "new_sha256": current["sha256"] if current is not None else None,
        }

    # ------------------------------------------------------------------ overview
    def overview(self) -> dict[str, Any]:
        latest_id = self.store.latest_completed_scan_id()
        latest = self.store.get_scan_run(latest_id) if latest_id is not None else None
        snapshots = self.store.list_snapshots(latest_id) if latest_id is not None else []
        servers = [s for s in snapshots if s["target_kind"] == "mcp_config"]
        findings_by_severity = dict.fromkeys(_SEVERITY_KEYS, 0)
        if latest is not None:
            for key in _SEVERITY_KEYS:
                findings_by_severity[key] = int(latest["summary"].get(key, 0))
        errors = self.store.list_errors(latest_id) if latest_id is not None else []
        guard = self.guard()
        statuses = guard["statuses"]
        last_check = self.store.get_setting("last_policy_check")
        policy_path, policy_source = self._resolve_policy_path(None)
        return {
            "has_scans": latest is not None,
            "discovered_clients_count": len({s["client"] for s in servers}),
            "mcp_server_count": {
                "total": len(servers),
                "stdio": sum(1 for s in servers if s["metadata"].get("transport") == "stdio"),
                "http": sum(1 for s in servers if s["metadata"].get("transport") == "http"),
            },
            "installed_skills_count": sum(1 for s in snapshots if s["target_kind"] == "skill"),
            "findings_by_severity": findings_by_severity,
            "policy_compliance": {
                "configured": policy_path is not None,
                "policy_path": str(policy_path) if policy_path is not None else None,
                "source": policy_source,
                "status": last_check.get("status") if isinstance(last_check, dict) else "unknown",
                "violation_count": (
                    last_check.get("violation_count") if isinstance(last_check, dict) else None
                ),
                "checked_at": (
                    last_check.get("checked_at") if isinstance(last_check, dict) else None
                ),
            },
            "recent_changes": self.history(target=None, limit=10, offset=0)["items"],
            "last_successful_scan_at": latest["finished_at"] if latest is not None else None,
            "last_scan_id": latest_id,
            "scan_completeness": {
                "complete": (not latest["incomplete_scan"]) if latest is not None else None,
                "coverage": latest["coverage"] if latest is not None else None,
                "error_count": len(errors),
                "failure_codes": sorted(
                    {e["failure_code"] for e in errors if e["failure_code"] is not None}
                ),
            },
            "guard_summary": {
                "installed_clients": sorted(
                    {s["client"] for s in statuses if s["installed"] and s["scope"] == "user"}
                ),
                "managed_clients": sorted(
                    {s["client"] for s in statuses if s["installed"] and s["scope"] == "managed"}
                ),
                "mdm_active": bool(guard["mdm_settings"]["is_configured"]),
                "errors": sum(1 for s in statuses if s["error"] is not None),
            },
            "scan_running": self.scan_running,
        }

    # ------------------------------------------------------------------ settings
    def settings(self) -> dict[str, Any]:
        def _get(key: str, default: Any) -> Any:
            value = self.store.get_setting(key)
            return default if value is None else value

        return {
            "workspace_paths": _get("workspace_paths", []),
            "policy_path": _get("policy_path", None),
            "pins_path": _get("pins_path", None),
            "observatory_db_path": _get("observatory_db_path", None),
            "guard_audit_log_path": _get("guard_audit_log_path", None),
            "theme": _get("theme", "system"),
            "retention_scans": _get("retention_scans", DEFAULT_RETENTION_SCANS),
            "defaults": {
                "pins_path": str(default_pins_path()),
                "observatory_db_path": str(self.config.data_dir / "observatory.db"),
                "dashboard_db_path": str(self.store.path),
            },
            "privacy": {
                "offline_mode": True,
                "telemetry_enabled": False,
                "live_connect_enabled": False,
                "bind": "loopback-only",
            },
        }

    def update_settings(self, update: SettingsUpdate) -> dict[str, Any]:
        values: dict[str, Any] = {}
        if update.workspace_paths is not None:
            values["workspace_paths"] = [
                str(validate_user_path(p, field_name="workspace_paths", kind="dir"))
                for p in update.workspace_paths
            ]
        kinds = {
            "policy_path": "file",
            "pins_path": "file",
            "observatory_db_path": "file",
            "guard_audit_log_path": "file",
        }
        for key in _SETTINGS_PATH_KEYS:
            raw = getattr(update, key)
            if raw is None:
                continue
            if raw == "":
                values[key] = None  # empty string clears the setting
                continue
            values[key] = str(
                validate_user_path(raw, field_name=key, must_exist=False, kind=kinds[key])
            )
        if update.theme is not None:
            values["theme"] = update.theme
        if update.retention_scans is not None:
            values["retention_scans"] = update.retention_scans
        if values:
            self.store.set_settings(values)
        return self.settings()

    # ------------------------------------------------------------------ misc
    @staticmethod
    def redact(payload: Any) -> Any:
        return redact_json_value(payload)
