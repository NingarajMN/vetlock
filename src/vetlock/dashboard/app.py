"""FastAPI application factory and security middleware for the local VetLock dashboard.

The server is designed strictly for loopback use (``127.0.0.1:<port>``):
- Validates ``Host`` against an explicit loopback allowlist (DNS rebinding defense).
- Validates ``Origin`` (when present) against the exact loopback origin.
- Requires a per-session 256-bit token (``X-VetLock-Token`` header or ``SameSite=Strict``
  cookie) on every ``/api/v1/*`` call (except ``/api/v1/health``) to block cross-site
  local-port requests.
- Sets strict offline ``Content-Security-Policy`` headers (zero external scripts/fonts/CDNs).
- Runs every JSON response body through :func:`vetlock.redaction.redact_json_value`.
"""

from __future__ import annotations

import hmac
import html
import ipaddress
import json
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware

from vetlock.redaction import redact_json_value, redact_text

from .schemas import (
    CompilePreviewRequest,
    DashboardError,
    PolicyCheckRequest,
    ScanRequest,
    SettingsUpdate,
)
from .services import DashboardConfig, DashboardService
from .store import DashboardStore

__all__ = [
    "TOKEN_COOKIE",
    "TOKEN_HEADER",
    "create_app",
    "is_loopback_host",
]

TOKEN_HEADER = "X-VetLock-Token"
TOKEN_COOKIE = "vetlock_ui_token"
_STATIC_DIR = Path(__file__).parent / "static"
_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def is_loopback_host(host: str) -> bool:
    """Return True when ``host`` is ``localhost`` or a loopback IP address."""
    cleaned = host.strip().lower().strip("[]")
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _allowed_hosts(host: str, port: int) -> frozenset[str]:
    names = {"127.0.0.1", "localhost", "::1", "[::1]", "testserver"}
    cleaned = host.strip().lower()
    if cleaned:
        names.add(cleaned)
        if ":" in cleaned and not cleaned.startswith("["):
            names.add(f"[{cleaned}]")
    hosts: set[str] = set()
    for name in names:
        hosts.add(name)
        hosts.add(f"{name}:{port}")
    return frozenset(hosts)


def _extract_host_without_port(raw_host: str) -> str:
    value = raw_host.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        return value[: end + 1] if end != -1 else value
    if value.count(":") == 1:
        return value.split(":", 1)[0]
    return value


def _is_valid_host_header(raw_host: str, allowed_hosts: frozenset[str]) -> bool:
    cleaned = raw_host.strip().lower()
    if not cleaned:
        return False
    if cleaned in allowed_hosts:
        return True
    bare = _extract_host_without_port(cleaned)
    return is_loopback_host(bare) and bare in allowed_hosts


def _is_valid_origin(origin: str, allowed_hosts: frozenset[str]) -> bool:
    cleaned = origin.strip().lower()
    if cleaned in ("", "null"):
        return False
    for scheme in ("http://", "https://"):
        if cleaned.startswith(scheme):
            hostport = cleaned[len(scheme) :].split("/", 1)[0]
            return hostport in allowed_hosts
    return False


def _error_response(
    status_code: int,
    code: str,
    message: str,
    remediation: str = "",
) -> JSONResponse:
    body = {
        "error": {
            "code": code,
            "message": redact_text(message),
            "remediation": redact_text(remediation),
        }
    }
    return JSONResponse(status_code=status_code, content=body)


def _redacted_json(payload: Any, *, status_code: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=redact_json_value(payload))


class _SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app: Any,
        *,
        session_token: str,
        allowed_hosts: frozenset[str],
    ) -> None:
        super().__init__(app)
        self._token = session_token
        self._allowed_hosts = allowed_hosts

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        host = request.headers.get("host", "")
        if host and not _is_valid_host_header(host, self._allowed_hosts):
            return _error_response(
                400,
                "INVALID_HOST",
                f"Rejected unexpected Host header: {host}",
                "Access the VetLock dashboard only via http://127.0.0.1:<port>.",
            )

        origin = request.headers.get("origin")
        if origin is not None and not _is_valid_origin(origin, self._allowed_hosts):
            return _error_response(
                403,
                "INVALID_ORIGIN",
                "Rejected cross-origin request to the local VetLock dashboard.",
                "Reload the dashboard directly from http://127.0.0.1:<port>.",
            )

        path = request.url.path
        if path.startswith("/api/v1/") and path != "/api/v1/health":
            header_token = request.headers.get(TOKEN_HEADER)
            cookie_token = request.cookies.get(TOKEN_COOKIE)
            provided = header_token if header_token is not None else (
                cookie_token if request.method in ("GET", "HEAD") else None
            )
            if not provided or not hmac.compare_digest(provided, self._token):
                return _error_response(
                    401,
                    "UNAUTHORIZED",
                    "Missing or invalid X-VetLock-Token session header.",
                    "Open the URL printed by 'vetlock ui' or pass X-VetLock-Token.",
                )

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store" if path.startswith("/api/") else "no-cache"
        return response


def _inject_token_html(index_html: str, token: str) -> str:
    safe_token = html.escape(token, quote=True)
    meta = f'<meta name="vetlock-token" content="{safe_token}" />'
    if "</head>" in index_html:
        return index_html.replace("</head>", f"  {meta}\n</head>", 1)
    return meta + index_html


def create_app(
    config: DashboardConfig | None = None,
    *,
    session_token: str | None = None,
    bind_host: str = "127.0.0.1",
    bind_port: int = 8765,
    static_dir: Path | None = None,
) -> FastAPI:
    """Create and configure the local VetLock FastAPI dashboard application."""
    cfg = config if config is not None else DashboardConfig()
    token = session_token if session_token is not None else secrets.token_urlsafe(32)
    allowed = _allowed_hosts(bind_host, bind_port)
    assets_dir = static_dir if static_dir is not None else _STATIC_DIR

    store = DashboardStore(cfg.resolved_db_path)
    service = DashboardService(cfg, store)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            store.close()

    app = FastAPI(
        title="VetLock Local Dashboard",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.service = service
    app.state.store = store
    app.state.session_token = token

    app.add_middleware(
        _SecurityMiddleware,
        session_token=token,
        allowed_hosts=allowed,
    )

    @app.exception_handler(DashboardError)
    async def _handle_dashboard_error(_req: Request, exc: DashboardError) -> JSONResponse:
        return _error_response(exc.status_code, exc.code, exc.message, exc.remediation)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(_req: Request, exc: RequestValidationError) -> JSONResponse:
        detail = redact_text("; ".join(err.get("msg", "Invalid input") for err in exc.errors()))
        return _error_response(422, "VALIDATION_ERROR", detail or "Invalid request payload.")

    # ------------------------------------------------------------------ health & overview
    @app.get("/api/v1/health")
    async def api_health() -> JSONResponse:
        return _redacted_json(service.health())

    @app.get("/api/v1/overview")
    async def api_overview() -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.overview))

    # ------------------------------------------------------------------ inventory
    @app.get("/api/v1/inventory")
    async def api_inventory(refresh: bool = False) -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.inventory, refresh=refresh))

    @app.get("/api/v1/inventory/clients")
    async def api_inventory_clients() -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.inventory_clients))

    # ------------------------------------------------------------------ scans
    @app.get("/api/v1/scans")
    async def api_list_scans(
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> JSONResponse:
        return _redacted_json(service.list_scans(limit=limit, offset=offset))

    @app.post("/api/v1/scans", status_code=202)
    async def api_start_scan(request: ScanRequest, background: BackgroundTasks) -> JSONResponse:
        scan_id, runner = service.begin_scan(request)
        background.add_task(runner)
        return _redacted_json({"scan_id": scan_id, "status": "running"}, status_code=202)

    @app.get("/api/v1/scans/{scan_id}")
    async def api_get_scan(scan_id: int) -> JSONResponse:
        return _redacted_json(service.get_scan(scan_id))

    @app.get("/api/v1/scans/{scan_id}/diff/{other_scan_id}")
    async def api_diff_scans(scan_id: int, other_scan_id: int) -> JSONResponse:
        return _redacted_json(service.diff_scans(scan_id, other_scan_id))

    # ------------------------------------------------------------------ findings & rules
    @app.get("/api/v1/findings")
    async def api_list_findings(
        scan_id: int | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        client: str | None = None,
        q: str | None = None,
        sort: str = "severity",
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> JSONResponse:
        return _redacted_json(
            service.list_findings(
                scan_id=scan_id,
                severity=severity,
                rule_id=rule_id,
                client=client,
                q=q,
                sort=sort,
                limit=limit,
                offset=offset,
            )
        )

    @app.get("/api/v1/findings/{finding_id}")
    async def api_get_finding(finding_id: int) -> JSONResponse:
        return _redacted_json(service.get_finding(finding_id))

    @app.get("/api/v1/rules")
    async def api_list_rules() -> JSONResponse:
        return _redacted_json({"items": service.rules(), "total": len(service.rules())})

    @app.get("/api/v1/rules/{rule_id}")
    async def api_get_rule(rule_id: str) -> JSONResponse:
        return _redacted_json(service.rule(rule_id))

    # ------------------------------------------------------------------ policies
    @app.get("/api/v1/policies/current")
    async def api_current_policy() -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.current_policy))

    @app.post("/api/v1/policies/check")
    async def api_check_policy(request: PolicyCheckRequest) -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.check_policy, request))

    @app.post("/api/v1/policies/compile-preview")
    async def api_compile_preview(request: CompilePreviewRequest) -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.compile_preview, request))

    # ------------------------------------------------------------------ registry
    @app.get("/api/v1/registry/targets")
    async def api_registry_targets(
        grade: str | None = None,
        kind: str | None = None,
        freshness_status: str | None = None,
        q: str | None = None,
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> JSONResponse:
        return _redacted_json(
            await run_in_threadpool(
                service.registry_targets,
                grade=grade,
                kind=kind,
                freshness_status=freshness_status,
                q=q,
                limit=limit,
                offset=offset,
            )
        )

    @app.get("/api/v1/registry/targets/{canonical_id_hash}")
    async def api_registry_target(canonical_id_hash: str) -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.registry_target, canonical_id_hash))

    # ------------------------------------------------------------------ history
    @app.get("/api/v1/history")
    async def api_history(
        target: str | None = None,
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> JSONResponse:
        return _redacted_json(service.history(target=target, limit=limit, offset=offset))

    # ------------------------------------------------------------------ guard
    @app.get("/api/v1/guard/status")
    async def api_guard_status() -> JSONResponse:
        return _redacted_json(await run_in_threadpool(service.guard))

    @app.get("/api/v1/guard/audit-log")
    async def api_guard_audit_log(
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> JSONResponse:
        return _redacted_json(
            await run_in_threadpool(service.guard_audit_log, limit=limit, offset=offset)
        )

    # ------------------------------------------------------------------ reports
    @app.get("/api/v1/reports/{scan_id}/json")
    async def api_report_json(scan_id: int) -> Response:
        raw = service.report_json(scan_id)
        safe = json.dumps(redact_json_value(json.loads(raw)), indent=2, ensure_ascii=False)
        return Response(
            content=safe,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="vetlock-scan-{scan_id}.json"',
            },
        )

    @app.get("/api/v1/reports/{scan_id}/sarif")
    async def api_report_sarif(scan_id: int) -> Response:
        sarif = service.report_sarif(scan_id)
        return Response(
            content=sarif,
            media_type="application/sarif+json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="vetlock-scan-{scan_id}.sarif"',
            },
        )

    # ------------------------------------------------------------------ settings
    @app.get("/api/v1/settings")
    async def api_get_settings() -> JSONResponse:
        return _redacted_json(service.settings())

    @app.put("/api/v1/settings")
    async def api_update_settings(update: SettingsUpdate) -> JSONResponse:
        return _redacted_json(service.update_settings(update))

    # ------------------------------------------------------------------ static SPA
    index_file = assets_dir / "index.html"

    def _serve_index() -> Response:
        if not index_file.is_file():
            return HTMLResponse(
                content=(
                    "<!doctype html><html><head><title>VetLock Local Dashboard</title></head>"
                    "<body><h1>VetLock Local Dashboard</h1>"
                    "<p>Static frontend assets are not bundled in this build.</p></body></html>"
                ),
                status_code=200,
            )
        injected = _inject_token_html(index_file.read_text(encoding="utf-8"), token)
        response = HTMLResponse(content=injected, status_code=200)
        response.set_cookie(
            TOKEN_COOKIE,
            token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return response

    @app.get("/")
    async def spa_root() -> Response:
        return _serve_index()

    @app.get("/{full_path:path}")
    async def spa_fallback(full_path: str) -> Response:
        if full_path.startswith("api/"):
            return _error_response(404, "NOT_FOUND", f"Unknown API endpoint: /{full_path}")
        if assets_dir.is_dir():
            resolved_root = assets_dir.resolve()
            candidate = (resolved_root / full_path).resolve()
            try:
                candidate.relative_to(resolved_root)
            except ValueError:
                return _error_response(400, "INVALID_PATH", "Invalid asset path.")
            if candidate.is_file():
                media_type = _guess_media_type(candidate.suffix)
                return Response(content=candidate.read_bytes(), media_type=media_type)
        return _serve_index()

    return app


def _guess_media_type(suffix: str) -> str:
    return {
        ".js": "application/javascript; charset=utf-8",
        ".mjs": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".ico": "image/x-icon",
        ".json": "application/json; charset=utf-8",
        ".woff2": "font/woff2",
        ".map": "application/json; charset=utf-8",
    }.get(suffix.lower(), "application/octet-stream")
