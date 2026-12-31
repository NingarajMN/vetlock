# Changelog

All notable changes to VetLock are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.1] — 2026-12-31 (Release Candidate — Production Stabilization)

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
