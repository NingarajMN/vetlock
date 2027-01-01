# Changelog

All notable changes to VetLock are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.3.0] — 2027-01-01 (Release Candidate — Local Dashboard)

### Added
- Optional `[ui]` extra (`fastapi>=0.115`, `uvicorn>=0.32`) and `vetlock ui` CLI subcommand binding strictly to loopback (`127.0.0.1:8765`) by default.
- Local-first, offline-capable FastAPI backend (`src/vetlock/dashboard/`) with strict `Host` DNS-rebinding defense, `Origin` CSRF validation, 256-bit per-session `X-VetLock-Token` header / `SameSite=Strict` cookie auth, strict offline CSP headers, centralized `vetlock.redaction` on all responses and SQLite persistence, and thread-safe WAL `DashboardStore` (`0o600`, `busy_timeout=5000`, `user_version=1` fail-closed).
- Read-only `ObservatoryStore(..., read_only=True)` mode for safe Trust Registry browsing without creating or migrating databases.
- Offline-bundled React 19 + TypeScript (`strict: true`) + Vite + Tailwind CSS v4 frontend (`apps/dashboard-web/`, bundled into `src/vetlock/dashboard/static/`) implementing all 10 PRD sections (Overview, AI Inventory, Scan Results, Findings + Remediation Drawer, Policies + Cross-IDE Compatibility Matrix, Trust Registry, Config History, Guard Status, Reports, Settings) with Light/Dark/System themes, WCAG 2.1 AA semantics, keyboard navigation, and zero external network requests.
- Automated backend (`tests/test_dashboard.py`) and frontend (`apps/dashboard-web/src/App.test.tsx`) test suites plus GitHub Actions `dashboard-web` CI job and wheel static-asset verification.

## [1.2.0] — 2027-01-01 (Released — Developer Experience)

### Added
- Built-in offline rule & remediation browser (`vetlock explain [RULE_ID] [--json]`) covering all 33 VetLock rules (`VL001`–`VL603` and `VL_DRIFT_*`), plus `-V` short alias for `--version`.
- Actionable remediation guidance added to every entry in `RULE_CATALOG` (`src/vetlock/report.py`), emitted in SARIF 2.1.0 `tool.driver.rules[].help.text` and hinted via a Rich footer tip in `render_text()`.
- Usage examples and exit-code quick reference added to CLI `--help` epilogs across root and subcommand groups (`policy`, `guard`, `inventory`, `observatory`, `sandbox`, `explain`).
- Starter examples (`examples/vetlock-starter.yaml`, `examples/mcp-sample.json`, `examples/github-actions-vetlock.yml`) and end-to-end DX verification tests (`tests/test_dx_examples.py`).
- Complete developer & governance documentation suite: `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`, `docs/quickstart.md`, `docs/installation.md`, `docs/architecture.md`, `docs/configuration.md`, `docs/cli-reference.md`, `docs/troubleshooting.md`, `docs/privacy.md`, `docs/known-limitations.md`, and `docs/migration-guide.md`.

### Changed
- Added a Documentation Map and `v1.2.0` quickstart links to `README.md` while keeping the full inline CLI reference aligned.
- Aligned version references across `docs/supported-platforms.md`, `docs/release-process.md`, `docs/enterprise-deployment.md`, `docs/threat-model.md`, `docs/ide-compatibility-matrix.md`, `docs/evaluation-governance.md`, `docs/benchmark-methodology.md`, and `examples/vetlock.yaml`.

## [1.1.0] — 2027-01-01 (Released — Testing & Quality Engineering)

### Added
- Versioned detection evaluation governance framework (`benchmarks/eval/manifest_schema.json`, `benchmarks/eval/harness.py`, `benchmarks/eval/synthetic_benign.py`, `benchmarks/eval/corpus_v1_manifest.json`, `benchmarks/eval/run_eval.py`, `docs/evaluation-governance.md`, `tests/test_eval_harness.py`) supporting SHA-256 deduplication, `dev`/`eval` split leakage enforcement, provenance/license validation, 95% Wilson score confidence intervals, deterministic 200-sample synthetic benign FPR stress testing (`0/200` FP), and a 1,050-sample corpus v2 acquisition & dual-review governance plan.
- Reproducible offline synthetic performance benchmark suite (`benchmarks/perf/run_benchmarks.py`, `tests/test_benchmarks.py`, `docs/benchmark-methodology.md`, `docs/assessment/BENCHMARK_RESULTS.md`) measuring CLI startup, 10 to 10,000 configuration scans, findings-heavy JSON/SARIF exports, policy compilation, fleet inventory collection, large directory loading, and SQLite Observatory scaling.
- Comprehensive branch and edge-case regression suites (`tests/test_policy_branches.py`, `tests/test_vscode_and_clients_branches.py`, `tests/test_guard_and_inventory_branches.py`, `tests/test_observatory_and_sinkhole_branches.py`, `tests/test_discovery_net_and_client_branches.py`) and per-module coverage report (`docs/assessment/COVERAGE_REPORT.md`).
- SQLite `PRAGMA busy_timeout = 5000` (with 5.0s connection timeout) and `PRAGMA user_version = 1` schema version tracking (`SCHEMA_VERSION`, `ObservatoryStore.schema_version`) with fail-closed rejection of databases written by newer incompatible versions (`src/vetlock/observatory/store.py`).

### Changed
- Enabled `--cov-branch` in `.github/workflows/ci.yml` so every PR measures both statement and branch coverage.
- Raised overall test coverage from `88.42%` statements / `78.88%` branches to `92.10%` statements / `85.16%` branches (`96.79%` statements across the 17 critical business-logic modules).
- Added per-run SHA-256 source and stdio binary signature memoization in `src/vetlock/inventory/collector.py`, reducing 25-server inventory latency by `91.4%` (`1,783.19 ms` -> `152.76 ms`, `11.7×` speedup).
- Eliminated redundant per-target `list_drifts()` and `latest_successful_snapshot()` SQLite queries in `src/vetlock/observatory/scoring.py`, halving SQLite queries per target during `export_registry_json()`.

### Fixed
- Fixed wildcard host-matching bug in `src/vetlock/policy/evaluator.py` (`_host_matches`) where an empty subdomain wildcard `"*."` was stripped to `"*"` prior to prefix checking and matched arbitrary hostnames.

## [1.0.1] — 2027-01-01 (Released — Production Stabilization)

### Added
- Shared cross-platform `src/vetlock/atomic_io.py` providing compact temporary filenames (`.vl_<12hex>.tmp`), transparent Windows extended-length path handling (`\\?\...` without altering Windows Registry settings), symlink-safe `lstat`/`O_NOFOLLOW` primitives, and actionable `OSError` reporting for filesystem path limits.
- `src/vetlock/__main__.py` enabling `python -m vetlock ...` invocation (including Windows endpoints with Application Control policies blocking `.exe` script shims).
- Read-only MDM configuration ingestion (`load_managed_mdm_settings` in `src/vetlock/inventory/mdm.py`) consuming `PolicyPath` and `FailMode` from macOS Managed Preferences (`/Library/Managed Preferences/<org>.plist`) and Windows Registry (`HKLM\SOFTWARE\Policies\VetLock`) as managed fallbacks in `vetlock guard eval` and `vetlock guard status`.
- Phase 0 baseline engineering assessment (`docs/assessment/*.md`), central progress tracker (`docs/PROJECT_STATUS.md`), platform support matrix (`docs/supported-platforms.md`), live gVisor validation runbook (`docs/gvisor-validation-runbook.md`), IDE hook compatibility matrix (`docs/ide-compatibility-matrix.md`), and release/provenance guide (`docs/release-process.md`).
- Manual PyPI Trusted Publishing OIDC workflow template (`.github/workflows/release.yml`, gated on explicit `workflow_dispatch` and `release` environment approval).

### Changed
- Consolidated 7 duplicated atomic file-write implementations (`guard/installer.py`, `observatory/scoring.py`, `observatory/client.py`, `pins.py`, `inventory/bundle.py`, `cli.py`, `sandbox/gvisor_exec.py`) onto `vetlock.atomic_io`.
- Derived `RESEARCH_USER_AGENT` dynamically from `vetlock.__version__` instead of hardcoded `0.4.0`.
- Hardened `.github/workflows/ci.yml` with read-only default permissions (`contents: read`), job timeouts, JUnit XML and coverage artifacts, wheel/sdist build verification, and fresh-venv CLI smoke tests while preserving the cost-optimized PR/release matrix.
- Completed `pyproject.toml` packaging metadata (`authors`, `keywords`, `classifiers`, `project.urls`, `build`, `pytest-cov`).
- Updated `docs/enterprise-deployment.md` (from `v0.3.0` to `v1.0.1`) with explicit separation of template generation, configuration ingestion, application-level enforcement, and live enterprise MDM validation.
- Removed the sole `# type: ignore` comment in `src/vetlock/guard/installer.py`.

### Fixed
- Resolved Windows `MAX_PATH` (`260`-char) atomic temporary file and backup failures observed at 247–300+ character destination paths across Cursor/Copilot hook installation, Observatory JSON export, Trust Registry cache, PinStore corrupt backups, inventory bundles, and CLI outputs.
- Fixed contradictory `v0.5`/`v1.0` gVisor wording and premature PyPI `pipx install vetlock` guidance in `README.md`.

## [1.0.0] — 2026-12-29
- Phase F: Offline multi-user fleet inventory (`vetlock inventory collect`) with cross-user env isolation (`is_own_home`), canonical HMAC-SHA256 signed bundles (`--sign-env`), clean-room MDM starting templates (`macos`, `intune`, `gpo`), `vetlock policy check --verify-mdm-perms`, and real rootless Docker + gVisor (`runsc`) sandbox execution (`vetlock sandbox run --runtime gvisor`).

## [0.9.0] — 2026-12-29
- Phase E: Offline-first managed agent hooks (`vetlock guard install/uninstall/status/eval`) for Claude Code, Cursor, OpenAI Codex (JSON + byte-preserving `tomllib`-validated `requirements.toml`), and GitHub Copilot.

## [0.8.1] — 2026-12-29
- Phase D: Pluggable `AgentDiscoverer` registry across 9 IDE clients, static zero-execution VS Code extension scanner, expanded `SKILL.md` companion bundles with UTF-16LE BOM decoding and 10 MiB caps, and tightened policy evaluation.

## [0.8.0] — 2026-12-28
- Phase C: Full MCP protocol inspection (`instructions`, `prompts/list`, `resources/list`, `resources/templates/list`, `outputSchema`, `annotations`), `VL_DRIFT_REMOVED`, typed failure catalog (`VL_E001`–`VL_E009`), versioned JSON/SARIF fingerprints, and `observatory poll --ci`.

## [0.7.1] — 2026-12-28
- Phase B: Honest `UNRATED` Grade `U` trust scores (`score: null`), `SCORING_VERSION = 2` freshness decay and confidence levels, and `apps/registry-web/` Grade `U` support.

## [0.7.0] — 2026-12-28
- Phase A: Centralized `net_security.py` SSRF/DNS/IMDS validation, fail-closed per-target `--connect` consent, stdio loader env stripping and isolated temp `cwd`, opt-in sandbox `--invoke-tools`, expanded secret redaction across persistence layers, and `docs/security-migration-v07.md`.

## [0.6.0] — 2026-12-27
- Live MCP registry harvesters (`official`, `smithery`, `glama`), `TrustRegistryClient` (`vetlock scan --registry`, `VL601`–`VL603`), and static Trust Registry Web UI (`apps/registry-web/`).

## [0.5.0] — 2026-12-27
- Air-gapped Honeytoken Behavioral Sandbox (`vetlock sandbox extract-env`, `vetlock sandbox run`, `VL501`–`VL505`).

## [0.4.0] — 2026-12-26
- Longitudinal MCP Drift Observatory (`vetlock observatory import/poll/diffs/export`) backed by SQLite WAL.

## [0.3.0] — 2026-12-26
- Cross-IDE Managed Policy Compiler (`vetlock policy compile`) and offline compliance checker (`vetlock policy check`, `VL401`–`VL404`).

## [0.2.0] — 2026-12-25
- Explicit live MCP `--connect`, project-scoped cryptographic hash pinning (`vetlock pin`, `VL300`–`VL305`), and optional local ML prompt-injection classifier (`--ml`, `VL201`).

## [0.1.0] — 2026-12-25
- Initial offline static MCP configuration, tool-schema snapshot, and `SKILL.md`/rule scanner (`VL001`–`VL108`) with Rich, JSON, and SARIF 2.1.0 reporting.
