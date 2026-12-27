# VetLock v0.6.0 Public Trust Registry, Harvesters & `scan --registry` Plan (Phase 2C)

> **For agentic workers:** Implement via `/swarm` or `subagent-driven-development` on feature branch `feat/v0.6-trust-registry`.

**Goal:** Ship `vetlock` v0.6.0 (Phase 2C) — closing the Phase 2 loop end-to-end:
1. **Live Registry Harvesters (`src/vetlock/observatory/harvesters.py`):** Bounded, SSRF-safe, paginated HTTP harvesters for Official MCP Registry, Smithery, Glama, npm, and PyPI, wired to `vetlock observatory harvest`.
2. **Trust Registry Lookup Client (`src/vetlock/observatory/client.py`):** Loads local `index.json` exports or cached remote Trust Registry feeds and enriches discovered `ServerConfig`s (remote URLs + `npx`/`uvx` package commands) with Behavioral Trust Score findings (`VL601`–`VL603`).
3. **CLI & SARIF Integration (`src/vetlock/cli.py`, `scanner.py`, `report.py`):** Adds `vetlock scan --registry <PATH_OR_URL>`, `vetlock observatory harvest`, and registers `VL501`–`VL505` + `VL601`–`VL603` in `RULE_CATALOG` for complete SARIF 2.1.0 coverage.
4. **Public Trust Registry Static Web App (`apps/registry-web/`):** Zero-dependency, XSS-safe (`textContent` only) searchable Trust Registry UI for `registry.vetlock.dev` consuming `vetlock observatory export`'s `index.json` + `targets/<hash>.json`.
5. **Version `0.6.0` & Docs Sync:** Bump to `0.6.0`, update `README.md`, and sync `docs/threat-model.md` to v0.6.0 (`VL001`–`VL603`).

**Tech Stack:** Python ≥3.12 (stdlib `urllib.request`, `ipaddress`, `json`, `pathlib`, `time`), `typer`, `rich`, vanilla HTML/CSS/JS (`apps/registry-web/`). Dev: `pytest`, `ruff`, `mypy`.

**Spec:** `docs/PROJECT_PLAN.md` (Phase 2 Modules 2.1 & 2.4)

## Global Constraints

- License Apache-2.0. Package `vetlock`, version `0.6.0`, `requires-python = ">=3.12"` (strictly Python 3.12-compatible stdlib APIs; `mypy --strict` with `python_version = "3.12"`).
- **Offline-by-default & offline tests:** `vetlock scan` remains 100% offline unless `--registry <URL>` is explicitly passed; all `pytest` tests run 100% offline via injectable `HttpFetcher` / local `tmp_path` fixtures.
- **SSRF & Size Caps:** Every outbound HTTP helper (`harvesters.py`, `client.py`) MUST validate `http`/`https` scheme, reject non-global IP literals (`not ip.is_global`, including `ipv4_mapped`), send `RESEARCH_USER_AGENT`, enforce timeout (`<= 30s`), and cap response body size (`<= 10 MB`).
- **Centralized redaction & console safety:** All findings, errors, and terminal outputs MUST use `redact_text` and `Text(_console_safe(redact_text(...)))` with `soft_wrap=True`.
- **XSS-safe Web UI:** `apps/registry-web/app.js` MUST build all DOM nodes with `document.createElement` + `.textContent` (NEVER `innerHTML` with untrusted registry strings).

## File Structure Map

```text
src/vetlock/
├── observatory/
│   ├── __init__.py          # Re-export harvesters & client symbols
│   ├── harvesters.py        # Paginated SSRF-safe HTTP harvesters (Official, Smithery, Glama, npm, PyPI)
│   └── client.py            # TrustRegistryClient + ServerConfig -> VL601-VL603 enrichment
├── report.py                # Register VL501-VL505 & VL601-VL603 in RULE_CATALOG
├── scanner.py               # Optional registry_findings integration in scan pipeline
└── cli.py                   # Adds `vetlock scan --registry` & `vetlock observatory harvest`

apps/registry-web/
├── index.html               # Searchable Public Trust Registry UI (registry.vetlock.dev)
├── styles.css               # Clean dark/light responsive styling with A-F grade badges
└── app.js                   # XSS-safe (textContent-only) client reading index.json & targets/*.json

tests/
├── test_observatory_harvesters.py
├── test_observatory_client.py
└── test_cli.py              # Adds --registry, harvest, and v0.6.0 version tests
```

---

### Task 1: Live Registry Harvesters (`src/vetlock/observatory/harvesters.py`)

**Files:**
- Create: `src/vetlock/observatory/harvesters.py`, `tests/test_observatory_harvesters.py`

**Interfaces:**
- `HttpFetcher = Callable[[str, Mapping[str, str], float], bytes]` (default uses stdlib `urllib.request` with `RESEARCH_USER_AGENT`, SSRF scheme + non-global IP literal validation, `max_bytes = 10 * 1024 * 1024`)
- `HarvestSource = Literal["official", "smithery", "glama"]`
- `DEFAULT_REGISTRY_ENDPOINTS: dict[HarvestSource, str]`
- `def fetch_registry_pages(source: HarvestSource, *, base_url: str | None = None, max_pages: int = 10, timeout_s: float = 15.0, fetcher: HttpFetcher | None = None) -> list[dict[str, Any]]` (handles cursor/page pagination safely with hard `max_pages` cap)
- `def fetch_npm_latest_version(package_name: str, *, timeout_s: float = 10.0, fetcher: HttpFetcher | None = None) -> str | None`
- `def fetch_pypi_latest_version(package_name: str, *, timeout_s: float = 10.0, fetcher: HttpFetcher | None = None) -> str | None`
- `def harvest_registry(source: HarvestSource, store: ObservatoryStore, *, base_url: str | None = None, max_pages: int = 10, timeout_s: float = 15.0, fetcher: HttpFetcher | None = None) -> tuple[int, int]` (fetches pages, runs `parse_catalog_entries`, upserts into `store`, returns `(imported_or_updated, skipped_invalid)`)

---

### Task 2: Trust Registry Lookup Client (`src/vetlock/observatory/client.py`)

**Files:**
- Create: `src/vetlock/observatory/client.py`, `tests/test_observatory_client.py`

**Interfaces:**
- `@dataclass(frozen=True) class RegistryEntry(canonical_id: str, kind: str, display_name: str, grade: Grade, score: int, drift_count: int, latest_snapshot_at: str | None)`
- `def infer_candidate_ids(cfg: ServerConfig) -> tuple[str, ...]` (for HTTP `cfg.url` -> `canonical_target_id("remote_mcp", cfg.url)`; for stdio `npx`/`npm`/`pnpx` -> `canonical_target_id("npm_mcp", pkg)`; for stdio `uvx`/`pipx`/`python -m` -> `canonical_target_id("pypi_mcp", pkg)` — cleanly ignoring flags like `-y`, `--yes`, `--from`, version specifiers `@1.2.3`/`==1.2.3`)
- `class TrustRegistryClient`:
  - `from_path(cls, index_path: Path) -> TrustRegistryClient` (accepts either `index.json` file or directory containing `index.json`)
  - `from_url(cls, url: str, *, cache_path: Path | None = None, cache_ttl_s: float = 3600.0, timeout_s: float = 15.0, fetcher: HttpFetcher | None = None) -> TrustRegistryClient` (SSRF-safe fetch + atomic local cache)
  - `lookup(self, cfg: ServerConfig) -> RegistryEntry | None`
  - `check_configs(self, configs: Sequence[ServerConfig]) -> list[Finding]` (`F` -> `VL601` CRITICAL, `D` -> `VL602` HIGH, `C` -> `VL603` MEDIUM; `A`/`B`/unindexed -> no finding; all fields redacted via `redact_text`)

---

### Task 3: CLI Integration (`scan --registry`, `observatory harvest`) & SARIF Catalog (`report.py`, `cli.py`)

**Files:**
- Modify: `src/vetlock/report.py` (add `VL501`–`VL505` and `VL601`–`VL603` to `RULE_CATALOG`)
- Modify: `src/vetlock/observatory/__init__.py` (re-export `harvesters` & `client` public symbols)
- Modify: `src/vetlock/cli.py`:
  - Add `--registry PATH_OR_URL` option to `vetlock scan` (loads `TrustRegistryClient.from_path` or `from_url`, merges `check_configs(configs)` findings into `ScanReport`, records clean `TargetError` on load failure so `--ci` exits `3` fail-closed!)
  - Add `vetlock observatory harvest --source {official,smithery,glama} [--db PATH] [--url URL] [--max-pages N=10] [--timeout S=15]`

---

### Task 4: Public Trust Registry Static Web App (`apps/registry-web/`)

**Files:**
- Create: `apps/registry-web/index.html`, `apps/registry-web/styles.css`, `apps/registry-web/app.js`, `apps/registry-web/README.md`
- Requirements:
  - Loads `./index.json` (or `?data=<url>` same-origin relative path) and per-target `./targets/<hash>.json` on row click.
  - Live search input, kind filter dropdown, grade filter pills (`A`–`F`), summary stats bar, and detail drawer showing score reasons + drift timeline.
  - Strict XSS safety: builds every dynamic node via `document.createElement` and `.textContent` — zero `innerHTML` with registry data.
  - Unit test in `tests/test_registry_web.py` verifying required files exist, `app.js` contains zero `innerHTML` / `eval` / `document.write`, and `index.html` references `styles.css` & `app.js`.

---

### Task 5: Version Bump (`0.6.0`), Docs Sync & Full Verification

**Files:**
- Modify: `pyproject.toml` (`version = "0.6.0"`), `src/vetlock/__init__.py` (`__version__ = "0.6.0"`), `README.md`, `docs/threat-model.md` (update to v0.6.0 with `VL001`–`VL603`), `tests/test_cli.py` (`test_version` -> `"0.6.0"`, plus `--registry` and `observatory harvest` tests).
- Verification: `pytest tests -m "not ml" -q`, `ruff check .`, `mypy src`.
