# VetLock — Architecture Review (Phase 0 Baseline)

**Baseline Commit:** `19132ee` (`main`, v1.0.0)  
**Reviewer Role:** Principal Software Engineer / Enterprise Software Architect

---

## 1. Architectural Strengths

1. **Clear Layered Domain Boundaries:** Feature domains (`agents/`, `checks/`, `policy/`, `observatory/`, `sandbox/`, `guard/`, `inventory/`) are cleanly separated into subpackages with explicit `__all__` exports and zero circular imports.
2. **Offline-by-Default Invariant Preserved End-to-End:** Network calls are isolated to explicit opt-in paths (`--connect`, `--registry <URL>`, `observatory harvest`, `observatory poll`), funneled through centralized `src/vetlock/net_security.py` SSRF validation.
3. **Centralized Secret Redaction:** `src/vetlock/redaction.py` provides consistent secret scrubbing across terminal output, JSON, SARIF, SQLite, registry caches, pins, backups, and audit logs.
4. **Defensive File & Subprocess Primitives:** `lstat()` symlink checks, `O_NOFOLLOW`, `fstat()` regular-file/size caps, stdio loader env stripping, and `0o600` `--env-file` delivery are applied systematically across newer modules (`v0.7.0`–`v1.0.0`).
5. **Strict Typing Discipline:** `pyproject.toml` mandates `mypy` `strict = true` (`python_version = "3.12"`) with only 1 `# type: ignore` across 22,214 LOC.

---

## 2. Structural Weaknesses & Architectural Findings

### Finding F-001: Duplicated Atomic File Writes & Windows `MAX_PATH` (`260`-char) Incompatibility
- **Priority:** `P0`
- **Affected Files:**
  - `src/vetlock/guard/installer.py:430-467` (`_atomic_write_text`, `_write_redacted_*_backup`)
  - `src/vetlock/observatory/scoring.py:342-366` (`_write_json_atomic`)
  - `src/vetlock/observatory/client.py:362-388` (`_write_bytes_atomic`)
  - `src/vetlock/cli.py:1045-1065` (`_write_json_atomic`) and `src/vetlock/cli.py:2612-2662` (`_write_text_atomic_safe`)
  - `src/vetlock/inventory/bundle.py:153-214` (`write_inventory_bundle`)
  - `src/vetlock/pins.py:270-277` (`_backup_corrupt_file`) and `src/vetlock/pins.py:456-487` (`PinStore.save`)
  - `src/vetlock/sandbox/gvisor_exec.py:225-263` (`write_honeytoken_env_file`)
- **Supporting Evidence:** 7 independent atomic-write helpers prepend `f".{path.name}."` + random suffix + `.tmp` (adding 14–44+ chars to the target path). On Windows with default `LongPathsEnabled=0`, destinations at `247–257` chars succeed for direct `open()`, but sibling temp creation exceeds `MAX_PATH=260` and fails with `FileNotFoundError: [Errno 2]`. Paths `>= 260` chars fail on `mkdir`, `open`, `lstat`, and `os.replace`. Reproduced deterministically at 247, 252, 257, 265, and 300 chars and in pytest (`10 failed` with 164-char `--basetemp`).
- **User Impact:** Hook installation (`vetlock guard install`), Observatory export (`vetlock observatory export`), policy compilation (`vetlock policy compile`), inventory export, and pin saves crash on Windows developer machines with deeply nested directories or long user profiles.
- **Recommended Action:** Introduce a single shared `src/vetlock/atomic_io.py` utility providing:
  1. Compact temporary filenames (`.vl_<8hex>.tmp`, 15 chars, never repeating long destination filenames),
  2. Transparent Windows extended-length path normalization (`\\?\C:\...` / `\\?\UNC\...` via `os.path.abspath` without resolving symlinks) for `mkdir`, `lstat`, `open`, `os.replace`, `os.unlink`, and `chmod`,
  3. Preserved symlink refusal (`lstat`/`O_NOFOLLOW`), UTF-8 BOM support, `fsync`, POSIX mode handling, and guaranteed temp cleanup on failure,
  4. Actionable `OSError` messages on genuine OS/filesystem limits (e.g., invalid component >255 chars).
- **Estimated Effort:** 0.5–1 day.
- **Acceptance Criteria:** All 7 call sites share the hardened primitive; Windows paths of 85, 234, 247, 252, 257, 265, and 300+ chars, Unicode paths, spaces, deeply nested dirs, existing files, and failed-write cleanup all pass unit and regression tests without altering OS registry settings.
- **Current Status:** `FAIL` (reproduced at baseline; targeted for Phase 1 `VL-001`).

### Finding F-002: Monolithic `src/vetlock/cli.py` (2,923 LOC) with Eager Imports Causing ~2.2s Cold Startup
- **Priority:** `P2`
- **Affected Files:** `src/vetlock/cli.py` (2,923 LOC; longest function `scan`: 225 lines)
- **Supporting Evidence:** Measured cold startup of `vetlock --version` via `python -c`: **2,201.7 ms** on Windows 11 / Python 3.15. Top-level `cli.py` eagerly imports `observatory`, `sandbox`, `policy`, `guard`, `inventory`, `pydantic`, `yaml`, `rich`, `typer`, and `sqlite3` even for `--version` or `vetlock guard eval` (which targets `<20 ms` evaluation latency).
- **User Impact:** High CLI latency slows down every IDE hook invocation (`vetlock guard eval` spawns Python on every `PreToolUse` / `beforeMCPExecution` call) and complicates long-term CLI maintenance.
- **Recommended Action:** Defer heavy subcommand imports inside subcommand handlers (especially `guard eval` fast path) and, in a post-v1.0.1 refactor (v1.1/v1.2), split `cli.py` into per-command modules under `src/vetlock/cli/`.
- **Estimated Effort:** 1–2 days (modular split); 0.5 day (lazy import fast path).
- **Acceptance Criteria:** `vetlock --version` and `vetlock guard eval` cold startup measured and reduced significantly without breaking any public CLI flags or imports.
- **Current Status:** `NOT IMPLEMENTED` (tracked for Phase 2/3 benchmarking & optimization).

### Finding F-003: Missing `src/vetlock/__main__.py` Breaks `python -m vetlock`
- **Priority:** `P1`
- **Affected Files:** `src/vetlock/__main__.py` (missing)
- **Supporting Evidence:** Running `.venv\Scripts\python.exe -m vetlock --version` exited with code `1`: `No module named vetlock.__main__; 'vetlock' is a package and cannot be directly executed`.
- **User Impact:** On enterprise Windows endpoints with Application Control / WDAC policies (such as this development host), pip-generated `vetlock.exe` console-script wrappers can be blocked while signed `python.exe` is allowed. Without `__main__.py`, users and IDE hooks cannot invoke `python -m vetlock`.
- **Recommended Action:** Add a minimal `src/vetlock/__main__.py` invoking `vetlock.cli.app()` and test `python -m vetlock --version`.
- **Estimated Effort:** 15 minutes.
- **Acceptance Criteria:** `python -m vetlock --version` exits `0` and prints `vetlock <version>`.
- **Current Status:** `FAIL` (targeted for Phase 1 `VL-004`).

### Finding F-004: MDM Templates (`PolicyPath`, `FailMode`) Are Generated Only — Not Consumed by CLI or Guard Runtime
- **Priority:** `P1`
- **Affected Files:** `src/vetlock/inventory/mdm.py`, `src/vetlock/guard/evaluator.py`, `src/vetlock/cli.py`, `docs/enterprise-deployment.md`
- **Supporting Evidence:** Static search across all 52 `src/vetlock/**/*.py` files confirmed `PolicyPath`, `FailMode`, and `ManagedBy` appear **only** inside `src/vetlock/inventory/mdm.py` template renderers. Neither `vetlock guard eval`, `vetlock guard install`, nor `vetlock policy check` reads macOS `/Library/Managed Preferences/<org>.plist` or Windows `HKLM\SOFTWARE\Policies\VetLock`.
- **User Impact:** Enterprise admins deploying the generated `.mobileconfig`, Intune OMA-URI JSON, or Windows GPO `.reg` templates would expect `PolicyPath` and `FailMode` to configure VetLock automatically, when in v1.0.0 those keys are never read by the application.
- **Recommended Action:** In Phase 1 (`VL-008`), implement a clean, read-only `load_managed_mdm_settings()` helper in `src/vetlock/inventory/mdm.py` (reading macOS Managed Preferences plist or Windows `HKLM\SOFTWARE\Policies\VetLock`, with explicit override paths for hermetic testing), wire it as a clean fallback in `vetlock guard eval` / `vetlock guard status` (explicit CLI flags always override MDM defaults, or document precedence clearly), AND explicitly separate Template Generation vs. Configuration Ingestion vs. Application-Level Enforcement vs. Real Enterprise Deployment Validation in `docs/enterprise-deployment.md`.
- **Estimated Effort:** 0.5 day.
- **Acceptance Criteria:** Unit tests verify plist & mocked Windows Registry ingestion of `PolicyPath` and `FailMode` into `guard eval` (and clean fallback when absent/malformed); `docs/enterprise-deployment.md` accurately documents all 4 deployment layers and marks live MDM fleet validation as `NOT TESTED`.
- **Current Status:** `NOT IMPLEMENTED` (targeted for Phase 1 `VL-008`).

### Finding F-005: Zero Structured `logging` Usage & SQLite Lifecycle Gaps
- **Priority:** `P2`
- **Affected Files:** `src/vetlock/observatory/store.py`, all 52 `src/vetlock/**/*.py` modules
- **Supporting Evidence:** Automated scan found `0` modules importing Python stdlib `logging`. `ObservatoryStore` enables `PRAGMA journal_mode = WAL` and `PRAGMA foreign_keys = ON`, but lacks `PRAGMA busy_timeout`, `PRAGMA user_version` schema versioning/migration support, and retention/vacuum management.
- **User Impact:** Concurrent CLI/observatory invocations may encounter immediate `sqlite3.OperationalError: database is locked` without retry timeout; troubleshooting field issues lacks structured debug logging (`--verbose` / `VETLOCK_LOG_LEVEL`); future SQLite schema changes lack a migration gate.
- **Recommended Action:** Add `PRAGMA busy_timeout = 5000` and `PRAGMA user_version` tracking in `ObservatoryStore`, and adopt structured redacted stdlib `logging` (`vetlock.*` hierarchy) in Phase 2/3.
- **Estimated Effort:** 0.5 day (SQLite hardening) + 1 day (logging convention).
- **Acceptance Criteria:** Concurrent WAL readers/writers succeed cleanly under contention; schema version is stored and checked on open.
- **Current Status:** `NOT IMPLEMENTED` (SQLite `busy_timeout` + `user_version` planned for v1.1.0; noted in technical debt).

### Finding F-006: Residual DNS Rebinding TOCTOU Window in `net_security.py`
- **Priority:** `P2`
- **Affected Files:** `src/vetlock/net_security.py`, `src/vetlock/observatory/harvesters.py`, `src/vetlock/observatory/client.py`, `src/vetlock/mcp_client.py`
- **Supporting Evidence:** Already documented honestly in `docs/threat-model.md` Section 2 item 5: pre-connect DNS validation resolves IPs prior to HTTP connect, but stdlib `urllib` and `httpx` re-resolve hostnames during socket connect.
- **User Impact:** Sophisticated attacker controlling authoritative DNS with 0s TTL could race DNS validation during explicit remote fetches (`--registry <URL>`, `observatory harvest`, `observatory poll`).
- **Recommended Action:** Implement a pinned-IP socket transport adapter (preserving SNI/Host header) for `urllib`/`httpx` in v1.1.0+.
- **Estimated Effort:** 1–2 days.
- **Acceptance Criteria:** Remote HTTP fetchers connect directly to the validated IP address while validating TLS certificate against the original hostname.
- **Current Status:** `PARTIALLY VERIFIED` (pre-connect + redirect validation active; pinned socket transport deferred to v1.1.0+).
