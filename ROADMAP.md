# VetLock Product & Engineering Roadmap

This roadmap clearly distinguishes **implemented & verified** capabilities from **planned** design and engineering milestones.

---

## Completed Milestones

### v0.1.0 – v1.0.0 — Core Security, Integrity, Policy, Sandbox, Hooks & Fleet Inventory (`IMPLEMENTED`)
- **v0.1.0:** Offline static MCP config, tool-schema snapshot, and `SKILL.md`/rule scanner (`VL001`–`VL108`) with Rich, JSON v1, and SARIF 2.1.0 reports.
- **v0.2.0:** Explicit opt-in live MCP inspection (`--connect`), project-scoped cryptographic baselines (`vetlock pin`, `VL300`–`VL305`), and optional local ML prompt-injection classifier (`--ml`, `VL201`).
- **v0.3.0:** Cross-IDE Managed Policy Compiler (`vetlock policy compile` for Claude Code, GitHub Copilot, Cursor) and offline CI policy enforcement (`vetlock policy check`, `VL401`–`VL404`).
- **v0.4.0:** Longitudinal MCP Drift Observatory (`vetlock observatory import/poll/diffs/export`) backed by SQLite WAL.
- **v0.5.0:** Air-gapped Honeytoken Behavioral Sandbox (`vetlock sandbox extract-env`, `vetlock sandbox run`, `VL501`–`VL505`).
- **v0.6.0:** Live MCP registry harvesters (`official`, `smithery`, `glama`), `TrustRegistryClient` (`vetlock scan --registry`, `VL601`–`VL603`), and static Trust Registry Web UI (`apps/registry-web/`).
- **v0.7.0 – v0.7.1:** Security hardening (`net_security.py` SSRF/DNS/IMDS validation, per-target `--connect` consent, stdio env stripping & temp `cwd`, safe sandbox defaults, persistent redaction) and honest `UNRATED` Grade `U` trust scores with freshness decay & confidence reporting.
- **v0.8.0 – v0.8.1:** Full MCP protocol inspection (`instructions`, `prompts/list`, `resources/list`, `outputSchema`, `annotations`), typed failure codes (`VL_E001`–`VL_E009`), pluggable 9-client `AgentDiscoverer` registry, static VS Code extension scanner, and UTF-16 skill bundle support.
- **v0.9.0:** Offline-first managed agent hooks (`vetlock guard install/uninstall/status/eval`) across Claude Code, Cursor, Codex (`hooks.json` + byte-preserving `requirements.toml`), and GitHub Copilot.
- **v1.0.0:** Offline multi-user fleet inventory (`vetlock inventory collect`), HMAC-SHA256 signed bundles, clean-room MDM templates (`macos`, `intune`, `gpo`), `--verify-mdm-perms`, and rootless Docker + gVisor (`runsc`) sandbox execution.

### Phase 1 (`v1.0.1`) — Production Stabilization (`IMPLEMENTED & VERIFIED`)
- Shared `vetlock.atomic_io` resolving Windows `MAX_PATH` (`260`-char) atomic write failures across all 7 file writers.
- `python -m vetlock` (`__main__.py`) for WDAC-restricted Windows environments.
- Read-only MDM `PolicyPath`/`FailMode` ingestion into `vetlock guard eval` & `guard status`.
- Hardened CI/release workflows verified 7/7 green across Ubuntu, Windows, and macOS (`Python 3.12` & `3.13`, `mypy --strict`).

### Phase 2 (`v1.1.0`) — Testing, Evaluation Governance & Performance Engineering (`IMPLEMENTED & VERIFIED`)
- Statement coverage raised to **92.1%** (`96.8%` across 17 critical core modules) and branch coverage to **85.2%** (`--cov-branch` enabled in CI); fixed `"*."` policy wildcard defect.
- SQLite `PRAGMA busy_timeout = 5000` and fail-closed `PRAGMA user_version = 1` schema tracking.
- Versioned detection evaluation governance harness (`benchmarks/eval/`) with 95% Wilson CIs, canonical LF deduplication, `dev`/`eval` split isolation, and 200-sample synthetic benign FPR stress suite.
- Reproducible 10–10,000 synthetic performance benchmarks (`benchmarks/perf/`) with an **11.7×** speedup in 25-server fleet inventory and 50% fewer SQLite queries in registry export.

### Phase 3 (`v1.2.0`) — Developer Experience (`CURRENT RELEASE CANDIDATE`)
- Built-in `vetlock explain [RULE_ID]` offline rule & remediation browser, SARIF `help.text` remediations, `-V` alias, and actionable CLI help epilogs.
- Starter example configs (`examples/vetlock-starter.yaml`, `examples/mcp-sample.json`, `examples/github-actions-vetlock.yml`).
- Complete developer onboarding, CLI reference, configuration reference, troubleshooting, privacy, migration, architecture, and known-limitations documentation suite.

---

## Upcoming Planned Phases

### Phase 4 (`v1.3.0`) — Local-First Dashboard (`PLANNED — DESIGN SPEC NEXT`)
- Local-only (`127.0.0.1`), offline-capable React + TypeScript + FastAPI dashboard over existing VetLock Python modules and local SQLite storage (no mandatory cloud account, zero default telemetry).
- Views: Overview, AI Inventory, Scan Results, Findings & Remediation, Policies, Trust Registry, Configuration History, Guard Status, Reports, Settings.
- Architecture & UX specifications will be authored and reviewed before any implementation starts.

### Phase 5 — Enterprise Control Plane Architecture (`PLANNED — ARCHITECTURE DESIGN ONLY`)
- Modular-monolith self-hosted enterprise specification covering centralized fleet inventory aggregation, workspace RBAC, SSO, centralized policy distribution, endpoint enrollment, audit logging, and SIEM export while preserving 100% offline CLI independence.

### Phase 6 — Market Validation & Competitive Research (`PLANNED`)
- Evidence-based competitive analysis, ideal customer profile, interview guide, design partner plan, and unvalidated open-core commercialization hypotheses.

### Phase 7 — Open-Source Public Launch Preparation (`PLANNED`)
- GitHub community templates, public documentation polish, launch collateral drafts, and PyPI Trusted Publishing release readiness (subject to maintainer approval).

### Ongoing Operational Verification & Research Goals
- Live Linux rootless Docker + gVisor (`runsc`) validation on an authorized `runsc` host (`docs/gvisor-validation-runbook.md`).
- Lawful acquisition and dual human review of the planned 1,050-sample `corpus_v2` independent held-out `eval` dataset (`docs/evaluation-governance.md`).
- Lazy CLI subcommand import refactoring to reduce cold CLI startup latency (`~670–895 ms` measured in Phase 2).
- Real IDE binary and enterprise MDM staging-ring validation across macOS/Intune/GPO.
