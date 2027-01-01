# VetLock Local Dashboard — System Architecture

**Target Release:** `v1.3.0` (Design Specification — **NOT IMPLEMENTED**)

---

## 1. Architectural Principles

1. **Strict Layer Separation:** `Presentation (React/TS)` → `Transport/API (FastAPI + Pydantic)` → `Service Layer (vetlock.dashboard.services)` → `Core Domain (existing src/vetlock/* modules)` → `Persistence (Local SQLite)`.
2. **Zero Business-Logic Duplication:** The frontend never re-implements rule matching, secret redaction, policy evaluation, or trust scoring. All analysis executes inside Python using existing `src/vetlock/` modules.
3. **Optional Dependency Group (`[ui]`):** FastAPI and Uvicorn live under `[project.optional-dependencies] ui = ["fastapi>=0.115", "uvicorn>=0.32"]` so core offline CLI installations stay minimal (`4` runtime dependencies).
4. **Offline Bundled Assets:** The Vite production build outputs static HTML/JS/CSS bundled directly inside `src/vetlock/dashboard/static/` (zero external CDNs, zero Google Fonts fetches).
5. **Localhost Security Hardening:**
   - Binds strictly to `127.0.0.1` on an ephemeral or configured port (`127.0.0.1:8765`).
   - Generates a 256-bit cryptographically random session token (`secrets.token_urlsafe(32)`) on startup, required on all mutating `POST`/`PUT`/`DELETE` requests and all `/api/v1/*` calls (prevents cross-site local-port CSRF / DNS rebinding attacks against `localhost`).
   - Validates strict `Host` header (`127.0.0.1:<port>` or `localhost:<port>`) and strict `Origin` header matching, plus `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`.

---

## 2. Component Diagram

```mermaid
flowchart LR
    Browser["Local Browser\n(React + TS + Vite + Tailwind)\nLight/Dark WCAG AA"]
    API["FastAPI Local Server\n127.0.0.1:<port>\nHost/Origin/Token Guard"]
    Svc["Dashboard Service Layer\nvetlock.dashboard.services"]
    Core["Existing VetLock Modules\nscanner · agents · policy · guard\ninventory · pins · observatory · report · redaction"]
    DB[("Local SQLite WAL\n~/.vetlock/dashboard.db\n0o600 · busy_timeout=5000\nuser_version=1")]
    ObsDB[("Observatory SQLite WAL\n~/.vetlock/observatory.db\nRead-Only View")]

    Browser <-->|"JSON / REST over 127.0.0.1\nX-VetLock-Token"| API
    API --> Svc
    Svc --> Core
    Svc <--> DB
    Svc -->|"Read-only"| ObsDB
```

---

## 3. Technology Stack

### Frontend (`apps/dashboard-web/`, built into `src/vetlock/dashboard/static/`)
- **Framework:** React 19 + TypeScript (`strict: true`)
- **Build Tool:** Vite (single-command production static bundle, hashed filenames, tree-shaken)
- **Styling:** Tailwind CSS v4 with CSS custom property design tokens for Light & Dark themes
- **Accessible Primitives:** Radix UI / shadcn-style headless accessible components (focus traps, keyboard roving tabindex, ARIA live regions, accessible dialogs/drawers/tables)
- **Data Fetching & State:** TanStack Query (request deduplication, caching, polling during active scans, clean loading/error states)
- **Icons:** Bundled Lucide SVG icons (zero runtime network fetch)

### Backend (`src/vetlock/dashboard/`)
- **Framework:** FastAPI + Pydantic v2 (already a core VetLock dependency!)
- **Server:** Uvicorn bound strictly to `127.0.0.1` (`server_header=False`)
- **Concurrency:** Synchronous CPU/filesystem scans run via `anyio.to_thread.run_sync` with a single-flight scan queue so concurrent clicks cannot starve the local machine or corrupt state.
- **Storage:** SQLite WAL (`~/.vetlock/dashboard.db`, `0o600` permissions, `PRAGMA busy_timeout = 5000`, `PRAGMA foreign_keys = ON`, `PRAGMA user_version = 1`).

---

## 4. Module Layout (Proposed)

```text
src/vetlock/dashboard/
├── __init__.py
├── app.py              # FastAPI factory, CSP/Host/Origin/token middleware, static mount
├── schemas.py          # Pydantic v2 request/response DTOs (strictly redacted)
├── store.py            # SQLite WAL persistence for scan runs, history snapshots, UI settings
├── services.py         # Thin orchestration calling vetlock.scanner, policy, guard, inventory, observatory
└── routers/
    ├── overview.py
    ├── inventory.py
    ├── scans.py
    ├── findings.py
    ├── policies.py
    ├── registry.py
    ├── history.py
    ├── guard.py
    ├── reports.py
    └── settings.py

apps/dashboard-web/
├── package.json
├── tsconfig.json
├── vite.config.ts
└── src/
    ├── api/            # Typed fetch client attaching X-VetLock-Token
    ├── components/     # Accessible layout, SeverityBadge, DataTable, RemediationDrawer
    ├── pages/          # 10 views matching PRD sections 4.1–4.10
    └── theme/          # Light/Dark design tokens & system preference sync
```

---

## 5. Security & Privacy Controls Specific to the Local Server

| Threat | Mitigation |
|---|---|
| Malicious website issuing cross-origin `fetch("http://127.0.0.1:8765/api/...")` | Strict `Origin` allowlist + mandatory `X-VetLock-Token` header injected at bootstrap + `SameSite=Strict` cookie/session token |
| DNS rebinding attack against `localhost` | Strict `Host` header validation accepting only `127.0.0.1:<port>` and `localhost:<port>` |
| Secret leakage through API responses or SQLite persistence | Mandatory `vetlock.redaction.redact_json_value()` pass before persisting to `dashboard.db` and inside FastAPI response serialization |
| Path traversal via workspace/policy path inputs | Reject NUL bytes, symlink targets (`atomic_io.os_is_symlink`), and require explicit existing paths validated by existing VetLock loaders |
| Accidental live MCP execution from UI | Offline-only by default; `--connect` disabled in `v1.3.0` MVP unless explicitly toggled with per-target confirmation modal |
