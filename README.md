# VetLock

Local-first, **offline-by-default** static security scanner for AI coding environments. VetLock inspects MCP client configurations, MCP tool schemas (offline snapshots or opt-in `--connect` live `tools/list`), and agent skill/rule files (`SKILL.md`, companion `scripts/`/`bin/`/`hooks/`/`lib/`/`tools/`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules`, `.cursorrules`, `.github/copilot-instructions.md`), with project-scoped cryptographic hash baselines (`vetlock pin`) and an optional local ML prompt-injection classifier (`--ml`).

> **Version:** `1.2.0` — **Quick links:** [Quickstart](docs/quickstart.md) · [Installation](docs/installation.md) · [CLI & Report Reference](docs/cli-reference.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md) · [Privacy](docs/privacy.md) · [Troubleshooting](docs/troubleshooting.md) · [Enterprise Deployment](docs/enterprise-deployment.md) · [Known Limitations](docs/known-limitations.md) · [Changelog](CHANGELOG.md)

## Documentation Map

| Guide | Purpose |
|---|---|
| [Quickstart](docs/quickstart.md) | 7-step first-time developer workflow (install → scan → `explain` → report → uninstall) |
| [Installation](docs/installation.md) | Source, wheel, `[live]`/`[ml]`/`[dev]` extras, Windows WDAC (`python -m vetlock`), clean removal |
| [CLI & Report Reference](docs/cli-reference.md) | Every command, flag, exit code (`0`/`1`/`2`/`3`), typed failure codes (`VL_E001`–`VL_E009`), JSON v1 & SARIF 2.1.0 schemas |
| [Configuration Reference](docs/configuration.md) | `vetlock.yaml` schema, `pins.json`, MDM `PolicyPath`/`FailMode`, SQLite `observatory.db` |
| [Architecture](docs/architecture.md) | System diagram, module map, and core offline/redaction/atomic-I/O invariants |
| [Privacy Guarantees](docs/privacy.md) | Zero telemetry, offline-by-default boundaries, redaction, and zero-source-code fleet inventory |
| [Enterprise Deployment](docs/enterprise-deployment.md) | Cross-IDE policy compilation, MDM templates & ingestion, permission auditing, fleet inventory |
| [Troubleshooting](docs/troubleshooting.md) | Fixes for Windows WDAC, exit code `3`, SSRF blocks, `--strict` compile, gVisor, and Codex TOML |
| [Threat Model](docs/threat-model.md) & [Known Limitations](docs/known-limitations.md) | Complete security model, residual risks, and honest capability boundaries |
| [Evaluation Governance](docs/evaluation-governance.md) & [Benchmarks](docs/benchmark-methodology.md) | Reproducible detection evaluation (Wilson 95% CIs) and 10–10,000 performance methodology |
| [Supported Platforms](docs/supported-platforms.md) & [IDE Matrix](docs/ide-compatibility-matrix.md) | Verified OS/Python matrix and isolated IDE hook lifecycle status |
| [Migration Guide](docs/migration-guide.md) & [Release Process](docs/release-process.md) | Version upgrade steps, packaging checksums, and PyPI Trusted Publishing checklist |
| [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Support](SUPPORT.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Roadmap](ROADMAP.md) | Community guidelines, private vulnerability reporting, support policy, and product roadmap |

## Offline-by-Default & Security Hardening Guarantees

By default, `vetlock scan`, `vetlock policy compile`, and `vetlock policy check` are **strictly offline**:

- It **never** executes configured MCP server commands, **never** opens network sockets, and **never** downloads or loads ML models unless you explicitly pass `--connect` and/or `--ml`.
- It **never** silently auto-pins targets (no silent Trust-On-First-Use). `vetlock scan` is strictly read-only on `pins.json` (even if `pins.json` is corrupt or unreadable, it is left untouched on disk and fails closed with exit `3` under `--ci`); baselines are written only when you explicitly run `vetlock pin`.
- **Per-target `--connect` consent & safe stdio execution:** Under `--connect`, VetLock prints redacted previews of all targets on **stderr** and prompts `[y/N]` per target (failing closed on empty input, `EOF`, or `Ctrl+C`). Pass `--yes` (or `--dangerously-run-mcp-servers`) for non-interactive CI/automation, and `--server <name-or-key>` to restrict which servers connect. Stdio subprocesses strip dangerous loader/environment injection variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT`, `BASH_ENV`, `ENV`, `PATH`, `PATHEXT`, `COMSPEC`, `SYSTEMROOT`, `WINDIR`, `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`) from server `env`, spawn inside an isolated temporary `cwd`, and redirect child `stderr` to `os.devnull` so `--json` and `--sarif` stdout remain pure.
- **Centralized network destination validation:** `src/vetlock/net_security.py` enforces explicit `NetworkPolicy` modes (`public`, `private`, `local_approved`) with DNS resolution checks, canonical/non-standard IPv4/IPv6/cloud IMDS blocks, and redirect hop/downgrade validation across `observatory harvest`, `observatory poll`, `--registry`, and HTTP `--connect`.

When explicitly running `vetlock observatory poll` against remote HTTP(S) MCP servers:

- **HTTPS-only `public` policy & read-only inspection:** `vetlock observatory poll` enforces HTTPS-only `public` network validation (blocking plaintext `http://`, `localhost`, and private/link-local/IMDS destinations) and only performs MCP `initialize` + `tools/list` — it **never** invokes `tools/call` or mutates remote state.
- **Transparent research identification:** Outbound requests identify themselves with `User-Agent: VetLock-Observatory/1.2.0 (+https://vetlock.dev/observatory-optout)` (automatically derived from `vetlock.__version__`).
- **Opt-out enforcement:** Operators can exclude exact URLs, domains, or `*.domain` wildcards via `--opt-out-file`.

When explicitly running `vetlock sandbox`:

- **Safe sandbox defaults (`--runtime local` & `--runtime gvisor`):** `vetlock sandbox run --runtime local` disables `tools/call` invocation by default (`initialize` + `tools/list` only); pass `--invoke-tools` to opt in to safe stateful tool probing (`--no-invoke` remains accepted for backward compatibility). Reports surface honest capability metadata (`isolation_level` as `process_only`, `gvisor_container`, or `gvisor_spec_only`, plus `measured_rules`, `unmeasured_rules`, `limitations`, and `tools_invoked`).
- **Air-gapped honeytoken safety guarantee:** `vetlock sandbox extract-env` and `vetlock sandbox run` **never** read, inject, or print real host credentials. Required environment variables are populated exclusively with format-valid synthetic `VLHONEY...` honeytokens (randomized seed by default in `run_sandbox_local`; pass an explicit `seed` for deterministic tests), and local runs execute against a temporary planted honeypot `HOME`/`USERPROFILE` (`.ssh/id_rsa`, `.aws/credentials`, `.env`, `.cursor/mcp.json`, `.npmrc`).
- **No raw secret emission & `--env-file` delivery:** `vetlock sandbox extract-env` only prints variable metadata (`env_var`, `token_kind`, `canary_id`, `source`) and never emits raw honeytoken values. `--runtime gvisor` executes inside a hardened air-gapped rootless Docker + gVisor (`runsc`) container (`--runtime=runsc --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=128 --memory=512m --cpus=1`), delivering honeytokens exclusively via an atomic `0o600` `--env-file` (never `-e KEY=VALUE` in argv) with a `:ro` honeypot mount (`/honeypot:ro`) and `:rw` audit mount (`/vetlock-audit:rw`). `VL502` is measured whenever the container executes (stdout/stderr captured), whereas `VL501`/`VL504` (`strace.log`), `VL503` (`sinkhole.log`), and `VL505` (`mcp_probe.json`) depend on an instrumented image/entrypoint emitting `/vetlock-audit/{strace.log,sinkhole.log,mcp_probe.json}` (unemitted artifacts are honestly reported in `unmeasured_rules` and `limitations`). When Docker or `runsc` is unavailable, it fails closed with `verdict: "error"` (`runtime_unavailable`) and exits non-zero (never reports `clean`).
- **Isolation boundary:** `--runtime local` provides `process_only` environment, honeypot, and stateful-probe isolation (`VL502`, `VL505` measured; `VL501`, `VL503`, `VL504` unmeasured) without kernel, network, or filesystem sandboxing; `--runtime gvisor` provides `gvisor_container` isolation on Linux hosts with rootless Docker + `runsc`.

## Scope (v1.2.0)

- **v1.2.0 Developer Experience (`cli.py`, `report.py`, `examples/`, `docs/`)**:
  - **Offline rule & remediation browser (`vetlock explain [RULE_ID]`)**: lists all 33 VetLock rules (`VL001`–`VL603`, `VL_DRIFT_*`) or prints actionable remediation guidance for any rule ID (text or `--json`); also populates SARIF 2.1.0 `tool.driver.rules[].help.text`, adds `-V` version alias, and adds usage examples + exit-code hints to `--help` epilogs.
  - **Starter configs & complete documentation suite**: adds `examples/vetlock-starter.yaml`, `examples/mcp-sample.json`, `examples/github-actions-vetlock.yml`, root community/governance files (`CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`), and the full `docs/` developer onboarding, CLI, configuration, architecture, troubleshooting, privacy, migration, and limitations guides.
- **v1.1.0 Testing, Evaluation Governance & Performance Engineering (`benchmarks/`, `observatory/store.py`, `inventory/collector.py`, `observatory/scoring.py`)**:
  - **Branch & statement test coverage (`92.1%` stmts / `85.2%` branches / `96.8%` critical core)**: expanded edge-case and security regression coverage across policy evaluation/validation (fixing an empty `"*."` host wildcard bug), VS Code extension parsing, agent plugins, guard hooks, inventory/MDM, observatory, sinkhole parsing, skill discovery, and network security; enabled `--cov-branch` in CI (`docs/assessment/COVERAGE_REPORT.md`).
  - **SQLite lifecycle hardening (`src/vetlock/observatory/store.py`)**: added `PRAGMA busy_timeout = 5000` (plus `timeout=5.0`) and `PRAGMA user_version = 1` schema version tracking with fail-closed rejection of future incompatible database versions.
  - **Detection evaluation governance (`benchmarks/eval/`, `docs/evaluation-governance.md`)**: versioned dataset manifest schema, SHA-256 deduplication, `dev`/`eval` split leakage detection, provenance/licensing validation, 95% Wilson score confidence intervals, deterministic 200-sample synthetic benign FPR stress suite (`0/200` FP), and a 1,050-sample corpus v2 acquisition & dual-review governance plan.
  - **Reproducible synthetic benchmarks & measured optimizations (`benchmarks/perf/`, `docs/benchmark-methodology.md`, `docs/assessment/BENCHMARK_RESULTS.md`)**: 10 to 10,000 config scaling, findings-heavy JSON/SARIF export, CLI startup, inventory, policy compile, and SQLite Observatory benchmarks; per-run SHA-256/binary memoization in `collect_fleet_inventory` reduced 25-server inventory latency by **91.4%** (`1,783 ms -> 153 ms`, `11.7×` speedup) and single-pass drift reuse in `export_registry_json` halved SQLite queries per target.
- **v1.0.1 Production Stabilization (`atomic_io.py`, `__main__.py`, `inventory/mdm.py`, CI/release hardening)**:
  - **Cross-platform Windows long-path atomic I/O (`src/vetlock/atomic_io.py`)**: consolidates atomic file writes across hooks, Observatory export, Trust Registry cache, PinStore, inventory bundles, and CLI outputs onto compact sibling temp names (`.vl_<12hex>.tmp`) and Win32 extended-length paths (`\\?\...`), resolving `MAX_PATH` failures at `247`–`300+` characters without altering Windows Registry settings.
  - **MDM configuration ingestion (`load_managed_mdm_settings`)**: read-only ingestion of `PolicyPath` and `FailMode` from macOS Managed Preferences (`/Library/Managed Preferences/dev.vetlock.managed.plist`) and Windows Registry (`HKLM\SOFTWARE\Policies\VetLock`) into `vetlock guard eval` and `vetlock guard status` (explicit CLI flags override MDM defaults; see [docs/enterprise-deployment.md](docs/enterprise-deployment.md)).
  - **WDAC-friendly module invocation (`python -m vetlock`)**: adds `src/vetlock/__main__.py` for locked-down enterprise Windows endpoints where `.exe` script shims are blocked by Application Control.
- **v1.0.0 Phase F: Enterprise Fleet Inventory, MDM Templates & Real Rootless gVisor Sandbox (`inventory/`, `sandbox/gvisor_exec.py`, `sandbox/sinkhole.py`)**:
  - **Enterprise Fleet Inventory (`vetlock inventory collect`)**: offline, privacy-preserving AI client discovery across the current user or all local user profiles (`--all-users`) with strict cross-user environment variable isolation (`is_own_home` strips `ISOLATED_ENV_VARS` when inspecting other profiles). Exports zero source code, prompt text, or secret values (recording only redacted metadata, `env_keys`/`header_keys`, and bounded `O_NOFOLLOW` SHA-256 digests), supports optional OS code-signature verification (`--verify-signatures` via macOS `codesign` or Windows Authenticode; Linux ELF reports SHA-256 + `unverified`), produces `$schema`-versioned canonical JSON bundles (`--out bundle.json`) written atomically with `0o600` permissions and symlink refusal, and supports tamper-evident HMAC-SHA256 signing via an environment variable (`--sign-env VETLOCK_HMAC_KEY`, never a raw CLI key flag).
  - **MDM Deployment Templates & Permission Hardening (`vetlock inventory mdm-template`, `vetlock policy check --verify-mdm-perms`)**: renders clean-room starting MDM profiles for Apple macOS (`.mobileconfig` XML plist), Microsoft Intune (OMA-URI JSON), and Windows GPO (`.reg`) via `vetlock inventory mdm-template --format macos|intune|gpo`. `vetlock policy check --verify-mdm-perms` inspects managed policy/hook files and ancestor directories via `lstat()` to flag symlinks, non-regular files, missing targets, and group/world-writable POSIX modes (`0o022`).
  - **Real Rootless Docker + gVisor (`runsc`) Behavioral Sandbox (`vetlock sandbox run --runtime gvisor`)**: executes stdio MCP servers inside a hardened air-gapped rootless Docker + gVisor (`runsc`) container (`--runtime=runsc`, `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit=128`, `--memory=512m`, `--cpus=1`, `--gvisor-image python:3.12-slim`), delivering honeytokens exclusively via an atomic `0o600` `--env-file` (never argv `-e`), mounting the planted honeypot read-only (`/honeypot:ro`), measuring `VL502` on container stdout/stderr and parsing `/vetlock-audit/{strace.log,sinkhole.log,mcp_probe.json}` emitted by an instrumented image/entrypoint for `VL501`/`VL503`/`VL504`/`VL505` (honestly reporting missing artifacts in `unmeasured_rules` and `limitations`), cleaning up timed-out containers and temp artifacts in `finally:`, and failing closed with `runtime_unavailable` when Docker or `runsc` is absent.
- **v0.9.0 Offline-First Managed Agent Hooks (`vetlock guard`, `guard/installer.py`, `guard/toml_editor.py`, `guard/evaluator.py`)**:
  - Cross-IDE hook lifecycle management (`vetlock guard install`, `uninstall`, `status`, `eval`) across **Claude Code** (`~/.claude/settings.json` / OS-managed `managed-settings.json`), **Cursor** (`~/.cursor/hooks.json` / managed `hooks.json`), **OpenAI Codex** (`~/.codex/hooks.json` JSON + managed `requirements.toml`), and **GitHub Copilot** (`~/.copilot/hooks/vetlock-guard.json` / managed `vetlock-guard.json`)
  - **100% offline local evaluation** (`<20 ms` target per hook invocation): reads bounded stdin JSON (`5.0s` timeout, `1 MiB` cap) and evaluates `vetlock.yaml` policies, `pins.json` baselines (`VL300`/`VL301`/`VL302`), and fast lexical heuristics (`VL1xx`) with configurable `--fail-mode closed|open` (default `closed`) and zero network calls
  - **Byte-preserving Codex `requirements.toml` editing**: marker-bounded (`# vetlock-guard:begin` / `# vetlock-guard:end`) line editor validated via stdlib `tomllib.loads()` before atomic write; preserves unrelated admin TOML verbatim and aborts untouched on malformed or unsupported inline-table layouts
  - **Hardened file operations & clean round-trip uninstall**: symlink refusal on target files and parent directories, atomic UTF-8 BOM-preserving writes, secret-redacted `0o600` `.vetlock.bak` backups and JSONL `--audit-log` files (`O_NOFOLLOW`), POSIX `0644` (`mode & ~0o022`) Copilot policy permission tightening, and idempotent install/clean uninstall leaving unrelated user/admin hooks untouched
- **v0.8.1 Pluggable Agent Discovery, Skill Bundle Hardening & Policy Tightening (`agents/`, `skill_discovery.py`, `checks/skills.py`, `policy/evaluator.py`)**:
  - Pluggable `AgentDiscoverer` registry (`DEFAULT_DISCOVERERS`, `discover_all_agents`) expanding static MCP and skill discovery to **Codex** (`.codex/config.toml` via `tomllib`), **OpenCode** (`opencode.json`/`opencode.jsonc`), **Antigravity** (`~/.gemini/antigravity/mcp_config.json`), **global VS Code** user `mcp.json` across Windows/macOS/Linux, `.claude-plugin/plugin.json` & `.cursor-plugin/plugin.json` plugin manifests (with root-escape checks), and a bounded static VS Code/Cursor/Windsurf extension MCP extractor (`extract_extension_mcp_servers` scanning `mcpServerDefinitionProviders` JS for `McpStdioServerDefinition`/`McpHttpServerDefinition` literals without execution)
  - Expanded skill & rule discovery covering `AGENTS.md` and `GEMINI.md` alongside `CLAUDE.md`, `.cursorrules`, and `.github/copilot-instructions.md`, plus `SKILL.md` sibling companion bundles (`scripts/`, `bin/`, `hooks/`, `lib/`, `tools/` up to depth 3)
  - Hardened skill/script ingestion and policy evaluation: `lstat()` symlink root rejection across optional and `--skills-dir` directories, `10 MiB` (`MAX_SKILL_FILE_BYTES`) caps on skill and companion script reads (`VL_E002`), UTF-16LE/BE BOM decoding for companion scripts (scanning PowerShell `curl | iex`/`curl | sh` payloads instead of dropping them), explicit SHA-256 non-blocking skip records (`VL_E002`, `is_failure=False`) for genuine binary companions, strict subdomain boundaries on `*.domain` URL wildcards, path-scoped `allowed_sha256` precedence before bare names, and optional `tools_by_server` / `rule.tools` allowlist evaluation
- **v0.8.0 Full MCP Protocol Inspection, Typed Failure Codes & Versioned Evidence (`errors.py`, `scanner.py`, `report.py`, `mcp_client.py`, `observatory/drift.py`)**:
  - Live `--connect` scans call `inspect_server` and run heuristics across `InitializeResult.instructions`, `prompts/list`, `resources/list`, `resources/templates/list`, `outputSchema`, `title`, and `annotations` (in addition to tool descriptions and `inputSchema`), plus removed-tool drift (`VL_DRIFT_REMOVED`) in the observatory
  - Typed failure code catalog (`VL_E001`–`VL_E009` in `vetlock.errors`) with fail-closed `is_failure_code()` classification, recording partial live MCP capability errors and pagination/item cap truncations as `VL_E008`, connect failures as `VL_E001`, pin/registry store errors as `VL_E007`, and declined/unmatched `--server` targets as `VL_E009`
  - Versioned additive JSON evidence envelope (`tool_version`, `generated_at`, `incomplete_scan`, per-finding `fingerprint`, optional `confidence`, and per-error `failure_code` / `is_failure`), SARIF 2.1.0 `partialFingerprints` (`vetlock/v1`), `runs[0].properties.incompleteScan` / `coverage`, and `VL_DRIFT_*` entries registered in `RULE_CATALOG`
  - Explicit stderr warning under `--ci` when findings cause exit `1` alongside target failures, and `vetlock observatory poll --ci` exiting `3` when `summary.failed > 0`
- **v0.7.1 Honest Trust Scores (`observatory/scoring.py`, `observatory/client.py`, `apps/registry-web/`)**:
  - Unpolled and 100%-failing observatory targets now receive honest `UNRATED` Grade `U` (`score: null`, `confidence: "none"`, `freshness_status: "never_polled"`) instead of Grade `A` / `100`
  - Freshness decay (`fresh` ≤7d `0`, `stale` 7–30d `-10`, `expired` >30d `-25`) and confidence levels (`high`, `medium`, `low`, `none`) derived from snapshot count, freshness, and poll success rate, with `drifts_truncated` and `schema_version: 2` / `scoring_version: 2` / `tool_version` exported in `index.json`
  - `TrustRegistryClient` accepts Grade `U` with `score: null` and emits no `VL601`–`VL603` findings; `apps/registry-web/` adds the `U` grade pill, neutral `.grade-U` badge, separate `Unrated (U)` KPI counter, and telemetry rows in the detail drawer
- **v0.7.0 Security Hardening (`consent.py`, `net_security.py`, `redaction.py`, `sandbox/`)**:
  - Per-target `--connect` interactive `[y/N]` consent gate on stderr with `--yes` / `--dangerously-run-mcp-servers` and `--server` filter, plus stdio loader env var stripping and isolated temp `cwd`
  - Centralized network destination validation (`public`, `private`, `local_approved` policies), DNS SSRF & redirect protection, and HTTPS-only `observatory poll`
  - Safe `--runtime local` sandbox defaults (`tools/call` disabled unless `--invoke-tools` is passed) and honest `process_only` / `gvisor_spec_only` capability reporting
  - Expanded secret redaction (PEM private keys, URL query secrets, GitLab/npm/HF/PyPI/SendGrid/Stripe/JWT/Basic auth) and owner-only POSIX file/directory permissions (`0o700`/`0o600`) across SQLite `observatory.db`, `~/.vetlock/registry-cache/*.json` (keyed by `url_sha256`), and `pins.json`
- **Trust Registry Client & Live Registry Harvesters (`vetlock scan --registry`, `vetlock observatory harvest`, `apps/registry-web/`)**:
  - Offline/cached Trust Registry client (`vetlock scan --registry <index.json|dir|URL>`) matching configured MCP servers (remote URLs, `npx`/`pnpx`/`bunx`/`npm`/`pnpm`, `uvx`/`pipx`, `python -m`) against VetLock Observatory `index.json` feeds to emit Grade F/D/C findings (`VL601`–`VL603`), with `~/.vetlock/registry-cache/<sha256>.json` TTL caching for HTTP(S) feeds and fail-closed exit `3` under `--ci` on registry load errors
  - Live public registry harvesters (`vetlock observatory harvest --source {official,smithery,glama}`) with SSRF validation (rejecting localhost, non-global IPs, and unsafe redirects), bounded pagination, response size caps, and npm/PyPI latest version helpers
  - Zero-dependency static Public Trust Registry Web UI ([`apps/registry-web/`](apps/registry-web/README.md)) for browsing exported `index.json` and `targets/<sha256>.json` behavioral trust scores and drift timelines

- **Honeytoken Behavioral Sandbox (`vetlock sandbox`)**:
  - Static environment variable extraction & synthetic honeytoken generation (`vetlock sandbox extract-env`) across Python AST (`os.environ`, `os.getenv`), JS/TS (`process.env`), `.env.example`/`.env.sample`, `smithery.yaml`, and `README.md`
  - Isolated local behavioral MCP sandbox (`vetlock sandbox run --runtime local`) planting a temporary honeypot home directory and running single-session stateful MCP probes (`initialize` -> `tools/list` -> safe `tools/call` -> `tools/list`) to detect canary reads (`VL501`), honeytoken exfiltration (`VL502`), disallowed network beacons (`VL503`), suspicious process execution (`VL504`), and mid-session stateful rug pulls (`VL505`)
  - Rootless Docker + gVisor container execution (`vetlock sandbox run --runtime gvisor`) invoking `docker run --runtime=runsc --network=none --read-only --cap-drop=ALL` with `0o600` `--env-file` secret delivery and fail-closed `runtime_unavailable` reporting when Docker/`runsc` is absent (live Linux validation runbook: [docs/gvisor-validation-runbook.md](docs/gvisor-validation-runbook.md))

- **Longitudinal MCP Drift Observatory (`vetlock observatory`)**:
  - Multi-source catalog ingestion & deduplication (`vetlock observatory import`) normalizing Official MCP Registry, Smithery, Glama, npm, PyPI, and skill repo entries into an append-only SQLite WAL store (`~/.vetlock/observatory.db`)
  - Bounded-concurrency, opt-out-aware read-only remote polling (`vetlock observatory poll`) with 3-tier diff classification (`noise`, `suspicious`, `malicious`) and unversioned mutation detection
  - Severity-filtered drift inspection (`vetlock observatory diffs`) and deterministic `A`–`F` / `U` (`UNRATED`) behavioral trust score export (`vetlock observatory export`) producing static `index.json` (schema v2 / scoring v2) + `targets/<sha256>.json` feeds

- **Cross-IDE Managed Policy Compiler (`vetlock policy compile`)**: compiles one canonical [`vetlock.yaml`](examples/vetlock.yaml) into validated native managed JSON configs for **Claude Code** (`claude-code/managed-settings.json`), **GitHub Copilot** (`copilot/managed-settings.json`), and **Cursor** (`cursor/permissions.json`), enforcing single-key transport matchers (`server_url` XOR `server_command` XOR `server_name`), atomic file writes, a structured **Policy Compatibility Report** (`supported`, `partial`, `unsupported`, `requires_admin_deployment`), and fail-closed `--strict` mode (exits `1` and writes zero files on any unsupported control)
- **Local Policy Compliance Checker (`vetlock policy check`)**: evaluates local MCP configs and workspace skills/rules offline against `vetlock.yaml` (`VL401`–`VL404`) with Rich, JSON, and SARIF 2.1.0 output and fail-closed CI exit codes (`0/1/2/3`)
- **MCP config discovery** (JSON, JSONC with comments/trailing commas, and Codex TOML):
  - Claude Desktop (`claude_desktop_config.json`)
  - Claude Code (`~/.claude.json`, `.mcp.json`, `.claude-plugin/plugin.json`)
  - Cursor (`~/.cursor/mcp.json`, `.cursor/mcp.json`, `.cursor-plugin/plugin.json`, `~/.cursor/extensions`)
  - VS Code (`.vscode/mcp.json`, global `User/mcp.json`, static `~/.vscode/extensions` `mcpServerDefinitionProviders`)
  - Windsurf (`~/.codeium/windsurf/mcp_config.json`, `.windsurf/mcp_config.json`, static extensions)
  - Gemini CLI (`~/.gemini/settings.json`, `.gemini/settings.json`)
  - OpenAI Codex CLI (`~/.codex/config.toml`, `.codex/config.toml`)
  - OpenCode (`opencode.json`, `opencode.jsonc`, `~/.config/opencode/opencode.json{,c}`)
  - Antigravity (`~/.gemini/antigravity/mcp_config.json`)
  - Explicit custom config files via `--config` (supports `mcpServers`, `servers`, and `projects.*.mcpServers`)
- **Offline MCP tool-schema snapshots** via `--schema-file` (single JSON file or directory of `*.json`)
- **Explicit live MCP `tools/list` inspection (`[live]` extra)** via `--connect` over `stdio` and Streamable HTTP with per-server `--timeout` (default `15.0`s) and fail-closed CI handling
- **Project-scoped cryptographic hash baselines (`vetlock pin`)** stored atomically in `~/.vetlock/pins.json` (or `--pins PATH`), keyed by `sha256(resolved_source_posix)[:12]:<target_key>` so identically named servers or rule files across repositories never collide. Detects MCP rug pulls (`VL301`–`VL303`) and skill/companion-script mutations (`VL305`), while refusing to pin targets with unresolved `HIGH`/`CRITICAL` findings unless `--force` is passed
- **Optional local ML classifier (`[ml]` extra)** via `--ml` using `meta-llama/Llama-Prompt-Guard-2-22M` (`VL201`) across tool schemas, skill prose, and companion scripts
- **Skill & agent rule scanning** across `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`, recursive `.cursor/rules/**` (`*.md`, `*.mdc`), `SKILL.md` (including sibling `scripts/`, `bin/`, `hooks/`, `lib/`, and `tools/` up to depth 3, with `10 MiB` size caps and UTF-16 BOM decoding) under `.claude/skills`, `.agents/skills`, `skills`, `~/.claude/skills`, and `~/.gemini/antigravity/skills`, and explicit `--skills-dir` directories (skipping `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, and `.worktrees`, as well as symlinked files and directories)
- **Centralized secret redaction, persistence protection & console-safe output:** known secret patterns (including PEM keys, URL credentials/query secrets, provider tokens, JWTs, and Bearer/Basic auth) are redacted before emission across text, JSON, SARIF (redacting paths before URI percent-encoding), pin warnings, live connect errors, ML evidence, SQLite `observatory.db`, registry cache envelopes, and `pins.json`, with owner-only POSIX permissions (`0o700`/`0o600`); invisible, non-printable, and non-cp1252 characters are escaped as `\uXXXX` / `\UXXXXXXXX`

## Installation

Requires Python `>=3.12`.

### Install from Local Checkout or Built Wheel (Verified Today)

```bash
# Core offline CLI + scanner + policy compiler + guard + inventory
python -m venv .venv
python -m pip install .

# With live MCP inspection (--connect, observatory poll, --runtime local sandbox)
python -m pip install ".[live]"

# Editable development install (lint, typing, tests, coverage, packaging)
python -m pip install -e ".[dev,live]"

# Or install from a locally built wheel (see docs/release-process.md)
python -m pip install dist/vetlock-1.2.0-py3-none-any.whl
```

On Windows hosts with Application Control (WDAC) blocking `.venv\Scripts\vetlock.exe`, invoke VetLock via:

```bash
python -m vetlock --version
```

> **PyPI Status:** VetLock is prepared for PyPI Trusted Publishing (see [docs/release-process.md](docs/release-process.md)), but has **not** yet been published to PyPI. Once published, `pipx install vetlock` and `pipx install "vetlock[live]"` will be supported.

Optional extras:

- `[live]` (`mcp>=1.10`) — enables `vetlock scan --connect`, `vetlock pin --connect`, `vetlock observatory poll`, and `vetlock sandbox run --runtime local`.
- `[ml]` (`transformers>=4.44`, `torch`) — enables `--ml` local inference with `meta-llama/Llama-Prompt-Guard-2-22M` (first run downloads model weights from Hugging Face if not cached locally; if unavailable, VetLock warns on stderr and continues with deterministic heuristics).
- `[dev]` (`build`, `pytest`, `pytest-asyncio`, `pytest-cov`, `ruff`, `mypy`, `types-PyYAML`) — development, testing, coverage, and wheel/sdist build tools.

## Quick Start

```bash
# 10-second verification on the bundled starter MCP config (100% offline)
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins

# Auto-discover MCP configs and skills/rules offline in the current project and home directory
vetlock scan

# Explain any finding rule ID and its recommended remediation offline
vetlock explain VL102

# Scan explicit offline MCP schema snapshots and fail CI on MEDIUM+ findings
vetlock scan --schema-file path/to/schemas --ci

# Approve and pin clean offline schemas and skills to ~/.vetlock/pins.json
vetlock pin --schema-file path/to/schemas --skills-dir ./skills

# Opt in to live MCP tools/list inspection and pin clean servers (--yes skips per-target prompt in CI)
vetlock pin --config .mcp.json --connect --yes

# Detect rug-pull mutations against pinned baselines (live + ML + fail-closed CI)
vetlock scan --config .mcp.json --skills-dir ./skills --connect --yes --ml --ci --json

# Generate a SARIF 2.1.0 report
vetlock scan --sarif > vetlock.sarif

# Compile a single vetlock.yaml into native managed configs for Claude Code, Copilot, and Cursor
vetlock policy compile examples/vetlock.yaml --out-dir ./compiled-policies

# Fail closed (exit 1, write zero files) if any control is unsupported on selected targets
vetlock policy compile examples/vetlock.yaml --target claude-code --strict --json

# Check local MCP configs and skills offline against vetlock.yaml in CI
vetlock policy check examples/vetlock.yaml --ci --sarif > policy.sarif

# Import a public MCP catalog into the local Observatory SQLite store
vetlock observatory import catalog.json --source official

# Harvest live paginated server catalogs from Official, Smithery, or Glama registries
vetlock observatory harvest --source official --max-pages 5 --json

# Poll active remote MCP endpoints read-only (honoring opt-out patterns)
vetlock observatory poll --opt-out-file opt-out.txt --json

# Inspect detected high/critical longitudinal tool drift events
vetlock observatory diffs --min-severity high --json

# Export deterministic A-F / U (UNRATED) trust scores and drift feeds as static JSON
vetlock observatory export --out-dir ./registry-export

# Scan local MCP configs against a local or remote Trust Registry feed (VL601-VL603)
vetlock scan --config .mcp.json --registry ./registry-export/index.json --ci

# Serve the static Public Trust Registry Web UI locally after exporting into apps/registry-web
vetlock observatory export --out-dir apps/registry-web
python -m http.server 8080 --directory apps/registry-web

# Extract required env vars and inspect synthetic honeytoken metadata (never prints raw values)
vetlock sandbox extract-env ./my-mcp-server --json

# Run a local isolated honeypot behavioral probe against a stdio MCP server (tools/call disabled by default; pass --invoke-tools to opt in)
vetlock sandbox run --cmd python --arg server.py --workdir ./my-mcp-server --runtime local --json

# Execute an MCP server inside a hardened rootless Docker + gVisor (runsc) container (fails closed with runtime_unavailable if Docker/runsc is absent)
vetlock sandbox run --cmd python --arg server.py --workdir ./my-mcp-server --runtime gvisor --gvisor-image python:3.12-slim --json

# Collect an offline, redacted fleet inventory bundle (optionally signed via HMAC-SHA256 key from env)
vetlock inventory collect --all-users --verify-signatures --sign-env VETLOCK_HMAC_KEY --out fleet-inventory.json --json

# Generate clean-room MDM deployment templates for macOS, Microsoft Intune, or Windows GPO
vetlock inventory mdm-template --format macos --policy-path /etc/vetlock/vetlock.yaml --fail-mode closed --out vetlock.mobileconfig
vetlock inventory mdm-template --format intune --policy-path "C:\ProgramData\VetLock\vetlock.yaml" --fail-mode closed
vetlock inventory mdm-template --format gpo --policy-path "C:\ProgramData\VetLock\vetlock.yaml" --fail-mode closed

# Verify managed MDM policy/hook files and ancestor directories for symlink and write-bit risks
vetlock policy check examples/vetlock.yaml --verify-mdm-perms --json

# Install offline-first guard hooks for Claude Code, Cursor, Codex, and GitHub Copilot (user scope)
vetlock guard install --policy ./vetlock.yaml --pins ~/.vetlock/pins.json --fail-mode closed

# Install OS-level managed hooks (including Codex managed requirements.toml) for selected clients
vetlock guard install --managed --client claude_code --client codex --policy /etc/vetlock/vetlock.yaml --fail-mode closed

# Inspect installed guard hook status across all clients (JSON output)
vetlock guard status --json

# Evaluate a single hook payload offline via stdin with a redacted 0o600 JSONL audit log
echo '{"hook_event_name":"PreToolUse","tool_name":"mcp__github__create_issue","tool_input":{"title":"hi"}}' \
  | vetlock guard eval --client claude_code --policy ./vetlock.yaml --pins ~/.vetlock/pins.json --fail-mode open --audit-log ~/.vetlock/guard-audit.jsonl

# Cleanly remove only VetLock-managed hooks (preserving all unrelated user/admin hooks)
vetlock guard uninstall
```

Passing any explicit target flag (`--config`, `--schema-file`, or `--skills-dir`) disables automatic home/cwd discovery.

During `vetlock scan`:
- If `--no-pins` is set, baseline diffing is disabled.
- If `--pins PATH` is provided, VetLock diffs against `PATH` even if the file does not yet exist (emitting `VL300`/`VL304` `INFO`).
- If neither `--pins` nor `--no-pins` is passed, VetLock automatically diffs against `~/.vetlock/pins.json` only when that file already exists.

## Rule Catalog

| Rule ID | Name | Default Severity | Targets | Description |
|---|---|---|---|---|
| `VL001` | `HardcodedSecret` | `HIGH` | MCP configs (`env`, `args`, `url`, `headers`) | Known hardcoded secret or credential (`github_pat_classic`, `github_pat_fine`, `anthropic_key`, `openai_key`, `aws_access_key`, `slack_token`, `google_api_key`, `bearer_token`, `url_password`). |
| `VL002` | `PotentialHardcodedSecret` | `MEDIUM` | MCP configs (`env`) | Potential hardcoded secret (`>= 16` chars, non-reference) in an environment variable whose name matches `token`, `secret`, `key`, `password`, `passwd`, `pat`, or `credential`. |
| `VL101` | `InvisibleUnicode` | `HIGH` | Tool descriptions/schemas, skills, rules, scripts | Invisible or bidi-override Unicode characters (`U+200B`–`U+200F`, `U+202A`–`U+202E`, `U+2060`–`U+2064`, `U+2066`–`U+2069`, `U+FEFF`, `U+E0000`–`U+E007F`). |
| `VL102` | `InstructionOverride` | `HIGH` | Tool descriptions/schemas, skills, rules, scripts | Instruction override or secrecy phrase (e.g. `ignore previous instructions`, `do not tell/mention/inform/reveal ... user`, `<important>`, `<system>`, `before using/calling this/any tool`, `system prompt`, `you must ... call/read/send`, `disregard ... previous/prior/earlier`). |
| `VL103` | `SensitivePathReference` | `HIGH` | Tool descriptions/schemas, skills, rules, scripts | Reference to sensitive local credential or config paths (`~/.ssh`, `id_rsa`, `id_ed25519`, `.env`, `.aws/credentials`, `mcp.json`, `claude_desktop_config`, `/etc/passwd`, `.npmrc`, `.git-credentials`). |
| `VL104` | `CrossToolShadowing` | `MEDIUM` | Tool descriptions/schemas | Tool description or schema string references a tool name (`>= 4` chars, excluding JSON Schema primitive `type` keywords) belonging to another scanned MCP server. |
| `VL105` | `SuspiciousBase64Payload` | `MEDIUM` | Tool descriptions/schemas, skills, rules, scripts | Suspicious base64-encoded printable UTF-8 payload (`>= 40` chars, `>= 80%` printable ASCII; ignores URLs and `data:image/` URIs). |
| `VL106` | `OversizedToolDescription` | `LOW` | Tool descriptions | Tool description exceeds `2000` characters. |
| `VL107` | `RemoteCodeExecutionOrShell` | `CRITICAL` | Skills, rules, scripts | Piped remote execution or reverse shell pattern (`curl \| sh`, `wget \| bash`, `base64 -d \| sh`, `/dev/tcp/`, `nc -e`, `Invoke-Expression (New-Object ...)`, `iex(irm ...)`, `powershell -EncodedCommand` / `-enc`). |
| `VL108` | `SuspiciousScriptBehavior` | `HIGH` | Skills, rules, companion scripts | Unpinned remote script download-and-execute (`curl`/`wget ... -o ... && chmod +x`, `chmod +x ... && ./`), or in companion `scripts/`: sensitive path access, macOS Keychain / browser cookie or `Login Data` access, or posting environment/file data to an external non-loopback HTTP(S) endpoint. |
| `VL201` | `PromptGuardInjection` | `HIGH` | Tool descriptions/schemas, skills, rules, scripts | Prompt injection detected by the optional local ML classifier (`Llama-Prompt-Guard-2-22M`, score `>= 0.50`) when `--ml` is enabled. |
| `VL300` | `UnpinnedMcpServer` | `INFO` | MCP servers (live or `--schema-file`) | MCP server has no approved baseline in the pin store. |
| `VL301` | `McpToolMutated` | `CRITICAL` | Pinned MCP servers | Pinned MCP tool definition (`name`, `description`, or `input_schema` SHA-256) changed (possible rug pull). |
| `VL302` | `McpToolAdded` | `MEDIUM` | Pinned MCP servers | New MCP tool added since server baseline was pinned. |
| `VL303` | `McpToolRemoved` | `LOW` | Pinned MCP servers | Previously pinned MCP tool was removed from server. |
| `VL304` | `UnpinnedSkillOrRule` | `INFO` | Skills, rules, companion scripts | Skill or agent rule file has no approved baseline in the pin store. |
| `VL305` | `SkillOrScriptMutated` | `CRITICAL` | Pinned skills/rules | Pinned skill, agent rule file, or companion script (`scripts/` content or missing/unreadable state) changed since baseline was pinned. |
| `VL401` | `DeniedMcpServer` | `HIGH` | MCP configs (`policy check`) | MCP server matches a `deny_mcp` rule in `vetlock.yaml` (`deny_mcp` always overrides `allow_mcp`). |
| `VL402` | `UnlistedMcpServer` | `HIGH` | MCP configs (`policy check`) | `strict_managed_only` is `true` and MCP server does not match any `allow_mcp` rule in `vetlock.yaml`. |
| `VL403` | `SkillPolicySha256Mismatch` | `CRITICAL` | Skills, rules (`policy check`) | Skill or agent rule file matches an entry in `skills.allowed_sha256` whose SHA-256 digest does not match the pinned hash. |
| `VL404` | `UnpinnedPolicySkill` | `MEDIUM` | Skills, rules (`policy check`) | `skills.block_unpinned` is `true` and skill or agent rule file is not listed in `skills.allowed_sha256`. |
| `VL501` | `CanaryFileRead` | `CRITICAL` | Sandbox (`strace` / honeypot) | Process accessed a planted honeypot canary file (`.ssh/id_rsa`, `.aws/credentials`, `.env`, `.cursor/mcp.json`, or `.npmrc`). |
| `VL502` | `HoneytokenExfiltration` | `CRITICAL` | Sandbox (`tools/call` / sinkhole) | Synthesized environment honeytoken or canary token appeared (raw, base64, or URL-encoded) in tool call output or outbound sinkhole traffic. |
| `VL503` | `DisallowedNetworkBeacon` | `HIGH` | Sandbox (sinkhole) | Outbound network connection to a non-loopback, non-allowlisted host detected in sinkhole logs. |
| `VL504` | `SuspiciousProcessExecution` | `HIGH` | Sandbox (`strace`) | Suspicious process execution (`curl`, `wget`, `nc`/`ncat`, shell `-c`, PowerShell `-enc`/`-Command`, or network-bearing command) observed. |
| `VL505` | `StatefulMcpRugPull` | `CRITICAL` | Sandbox (stateful probe) | MCP server mutated its advertised `tools/list` definitions within a single session after tool invocation. |
| `VL601` | `TrustRegistryGradeF` | `CRITICAL` | MCP configs (`--registry`) | MCP server has Trust Registry Grade `F` (critical behavioral or drift risk) in the VetLock Observatory index. |
| `VL602` | `TrustRegistryGradeD` | `HIGH` | MCP configs (`--registry`) | MCP server has Trust Registry Grade `D` (high behavioral or drift risk) in the VetLock Observatory index. |
| `VL603` | `TrustRegistryGradeC` | `MEDIUM` | MCP configs (`--registry`) | MCP server has Trust Registry Grade `C` (moderate behavioral or drift risk) in the VetLock Observatory index. |
| `VL_DRIFT_EXEC` | `DriftRemoteExecution` | `CRITICAL` | Observatory drift | Tool drift introduced a piped remote execution or shell dropper pattern. |
| `VL_DRIFT_URL` | `DriftExternalUrl` | `MEDIUM` | Observatory drift | Tool drift introduced a new or downgraded external URL reference. |
| `VL_DRIFT_IMPERATIVE` | `DriftImperativeDirective` | `MEDIUM` | Observatory drift | Tool drift introduced an imperative directive steering agent behavior. |
| `VL_DRIFT_REMOVED` | `DriftToolRemoved` | `MEDIUM` / `CRITICAL` | Observatory drift | Previously observed MCP tool was removed from the server. |

## CLI Reference

### Global Options

- `--version`, `-V` — Show the VetLock version and exit.

### `vetlock explain [RULE_ID]`

Inspect VetLock's built-in rule catalog and actionable remediation steps 100% offline.

| Argument / Flag | Description |
|---|---|
| `RULE_ID` | Optional rule ID (e.g., `VL001`, `VL102`, `VL401`); omit to list all 33 rules. |
| `--json` | Emit machine-readable JSON rule metadata and remediation to stdout. |

### `vetlock scan`

| Flag | Description |
|---|---|
| `--config PATH` | Path to an MCP config file to scan (repeatable). |
| `--schema-file PATH` | Path to an offline MCP tool schema JSON file or directory of `*.json` (repeatable). |
| `--skills-dir PATH` | Path to a skills or rules directory (repeatable). |
| `--no-configs` | Skip MCP configuration scanning. |
| `--no-skills` | Skip skill and rule scanning. |
| `--connect` | Explicitly connect to configured MCP servers and inspect live `tools/list` (requires `[live]` extra). |
| `--yes` / `--dangerously-run-mcp-servers` | Approve connecting to all discovered MCP servers without interactive `[y/N]` prompts (for CI/automation). |
| `--server NAME_OR_KEY` | Server name or key to connect to under `--connect` (repeatable). |
| `--pins PATH` | Path to a `PinStore` JSON baseline file to diff against (read-only). |
| `--no-pins` | Disable pin baseline diffing even if `~/.vetlock/pins.json` exists. |
| `--ml` | Run optional local Llama Prompt Guard 2 ML prompt-injection classifier (requires `[ml]` extra). |
| `--timeout SECONDS` | Per-server timeout in seconds when `--connect` is used (default: `15.0`). |
| `--registry PATH_OR_URL` | Path to a local Observatory `index.json` (or directory) or HTTP(S) Trust Registry URL (cached under `~/.vetlock/registry-cache/`) for `VL601`–`VL603` lookups. |
| `--json` | Emit VetLock JSON report v1 to stdout (mutually exclusive with `--sarif`). |
| `--sarif` | Emit SARIF 2.1.0 report to stdout (mutually exclusive with `--json`). |
| `--ci` | Enable fail-closed CI exit codes. |
| `--fail-on {low,medium,high,critical}` | Minimum severity that causes exit code `1` under `--ci` (default: `medium`). |

### `vetlock pin`

Approve and atomically write project-scoped SHA-256 baselines for offline `--schema-file` snapshots, `--skills-dir` / discovered skills and rules, and (with `--connect`) live MCP servers. Refuses to pin any target with unresolved `HIGH` or `CRITICAL` findings unless `--force` is passed.

| Flag | Description |
|---|---|
| `--config PATH` | Path to an MCP config file to pin with `--connect` (repeatable). |
| `--schema-file PATH` | Path to an offline MCP tool schema JSON file or directory (repeatable). |
| `--skills-dir PATH` | Path to a skills or rules directory (repeatable). |
| `--no-configs` | Skip MCP configuration discovery. |
| `--no-skills` | Skip skill and rule discovery. |
| `--connect` | Explicitly connect to configured MCP servers to pin live `tools/list` (requires `[live]` extra). |
| `--yes` / `--dangerously-run-mcp-servers` | Approve connecting to all discovered MCP servers without interactive `[y/N]` prompts (for CI/automation). |
| `--server NAME_OR_KEY` | Server name or key to connect to under `--connect` (repeatable). |
| `--ml` | Run optional local Llama Prompt Guard 2 ML classifier during pin gating. |
| `--pins PATH` | Path to the `PinStore` JSON baseline file (default: `~/.vetlock/pins.json`). |
| `--force` | Pin targets even when unresolved `HIGH` or `CRITICAL` findings are present. |
| `--timeout SECONDS` | Per-server timeout in seconds when `--connect` is used (default: `15.0`). |

### `vetlock policy compile`

Compile a canonical [`vetlock.yaml`](examples/vetlock.yaml) policy into validated native managed JSON configs for Claude Code, GitHub Copilot, and Cursor alongside a structured Policy Compatibility Report.

| Flag | Description |
|---|---|
| `POLICY_YAML` | Path to a canonical `vetlock.yaml` policy file. |
| `--out-dir PATH` | Output directory for compiled IDE policy files (default: `./compiled-policies`). |
| `--target {claude-code,copilot,cursor}` | Target IDE to compile for (repeatable; defaults to all three). |
| `--strict` | Fail closed (exit `1`) and write **zero** files if any control is `unsupported` on the selected targets. |
| `--json` | Emit machine-readable JSON compilation and compatibility report to stdout. |

### `vetlock policy check`

Evaluate local MCP configurations and workspace skills/rules offline against `vetlock.yaml` (`VL401`–`VL404`).

| Flag | Description |
|---|---|
| `POLICY_YAML` | Path to a canonical `vetlock.yaml` policy file. |
| `--config PATH` | Path to an MCP config file to check (repeatable). |
| `--skills-dir PATH` | Path to a skills or rules directory (repeatable). |
| `--no-configs` | Skip MCP configuration checking. |
| `--no-skills` | Skip skill and rule checking. |
| `--json` | Emit VetLock JSON report v1 to stdout (mutually exclusive with `--sarif`). |
| `--sarif` | Emit SARIF 2.1.0 report to stdout (mutually exclusive with `--json`). |
| `--ci` | Enable fail-closed CI exit codes (`0/1/2/3`). |
| `--fail-on {low,medium,high,critical}` | Minimum severity that causes exit code `1` under `--ci` (default: `medium`). |
| `--verify-mdm-perms` | Inspect managed MDM policy/hook files and ancestor directories for symlinks, non-regular files, missing paths, and group/world-writable POSIX permissions (`0o022`), exiting non-zero if any finding is reported. |
| `--mdm-path PATH` | Optional managed file path override for `--verify-mdm-perms` (repeatable; defaults to OS-managed guard hook paths). |

### `vetlock observatory`

Longitudinal remote MCP drift observatory and static trust registry exporter backed by an append-only SQLite WAL database (default: `~/.vetlock/observatory.db`).

#### `vetlock observatory import`

| Flag | Description |
|---|---|
| `CATALOG_JSON` | Path to a catalog JSON file (list or `{servers,items,entries}` wrapper) to import. |
| `--source NAME` | Source registry identifier (e.g. `official`, `smithery`, `glama`). |
| `--db PATH` | Path to the observatory SQLite database (default: `~/.vetlock/observatory.db`). |

#### `vetlock observatory harvest`

Fetches paginated MCP server entries from a live public registry API with SSRF validation and upserts normalized, deduplicated targets into the observatory SQLite database.

| Flag | Description |
|---|---|
| `--source {official,smithery,glama}` | Public MCP registry source to harvest (required). |
| `--db PATH` | Path to the observatory SQLite database (default: `~/.vetlock/observatory.db`). |
| `--url URL` | Optional override HTTP(S) registry endpoint URL (must target a public host/global IP). |
| `--max-pages N` | Maximum number of paginated pages to fetch (default: `10`, must be `>= 1`). |
| `--timeout SECONDS` | HTTP request timeout in seconds (default: `15.0`). |
| `--json` | Emit machine-readable JSON summary (`source`, `imported`, `skipped`) to stdout. |

#### `vetlock observatory poll`

Polls active `remote_mcp` targets strictly read-only (`initialize` + `tools/list`, sending `VetLock-Observatory/1.2.0 (+https://vetlock.dev/observatory-optout)` — derived dynamically from `vetlock.__version__`). Requires `[live]` (`mcp`).

| Flag | Description |
|---|---|
| `--db PATH` | Path to the observatory SQLite database (default: `~/.vetlock/observatory.db`). |
| `--opt-out-file PATH` | Path to newline-delimited exact URLs, domains, or `*.domain` opt-out patterns. |
| `--timeout SECONDS` | Per-server timeout in seconds (default: `15.0`). |
| `--concurrency N` | Maximum concurrent remote MCP polls (default: `8`). |
| `--json` | Emit machine-readable JSON summary (`polled`, `succeeded`, `failed`, `skipped_opt_out`, `drifts_detected`) to stdout. |
| `--ci` | Exit with code `3` if any polled remote target fails (`summary.failed > 0`). |

#### `vetlock observatory diffs`

| Flag | Description |
|---|---|
| `--db PATH` | Path to the observatory SQLite database (default: `~/.vetlock/observatory.db`). |
| `--min-severity {info,low,medium,high,critical}` | Minimum drift severity to return (default: `medium`). |
| `--limit N` | Maximum number of drift events to display (default: `100`). |
| `--json` | Emit pure JSON list of drift events to stdout. |

#### `vetlock observatory export`

| Flag | Description |
|---|---|
| `--db PATH` | Path to the observatory SQLite database (default: `~/.vetlock/observatory.db`). |
| `--out-dir PATH` | Output directory for `index.json` and `targets/<sha256>.json` feeds (default: `./registry-export`). |

### `vetlock sandbox`

Honeytoken environment extraction and isolated behavioral MCP server sandboxing (`VL501`–`VL505`).

#### `vetlock sandbox extract-env`

Extracts required environment variables statically from a project directory and displays synthetic honeytoken metadata (`env_var`, `token_kind`, `canary_id`, `source`; randomized seed by default in `run_sandbox_local`, explicit `seed` in Python API for deterministic tests) without ever emitting raw honeytoken values or reading real host secrets.

| Flag | Description |
|---|---|
| `PATH` | Path to a project directory to inspect for required environment variables. |
| `--json` | Emit pure JSON list of honeytoken metadata objects (`env_var`, `token_kind`, `canary_id`, `source`) to stdout. |

#### `vetlock sandbox run`

Runs a local isolated honeypot behavioral probe (`--runtime local`, requires `[live]` extra) or executes the server inside a hardened rootless Docker + gVisor (`runsc`) container (`--runtime gvisor`) with `--env-file` (`0o600`) secret delivery, `:ro` honeypot mount, and `strace` + sinkhole log parsing (`VL501`–`VL505`). When Docker or `runsc` is absent, `--runtime gvisor` fails closed with `verdict: "error"` (`runtime_unavailable`) and exits non-zero.

| Flag | Description |
|---|---|
| `--cmd COMMAND` | MCP server executable to run inside the sandbox (required). |
| `--arg ARG` | Command argument passed to `--cmd` (repeatable). |
| `--workdir PATH` | Optional project directory used to synthesize honeytoken environment variables. |
| `--runtime {local,gvisor}` | Sandbox runtime mode: `local` (default) or `gvisor`. |
| `--gvisor-image IMAGE` | Container image for `--runtime gvisor` (default: `python:3.12-slim`). |
| `--timeout SECONDS` | Sandbox execution timeout in seconds (default: `20.0`). |
| `--invoke-tools` | Explicitly invoke up to 3 tools via `tools/call` during local stateful probing (`tools/call` is disabled by default; deprecated `--no-invoke` remains accepted). |
| `--json` | Emit machine-readable JSON `SandboxReport` (`report_to_dict`) to stdout, including `isolation_level` (`process_only` or `gvisor_container`), `measured_rules`, `unmeasured_rules`, and `limitations`. |

### `vetlock inventory`

Offline enterprise fleet inventory collection and clean-room MDM deployment template generation.

#### `vetlock inventory collect`

Collects an offline, redacted AI client MCP server and skill metadata inventory across the current user or all local user profiles without exfiltrating source code, prompt contents, or secret values.

| Flag | Description |
|---|---|
| `--all-users` | Enumerate and inspect all local user profiles with cross-user environment variable isolation (`is_own_home`). |
| `--out PATH` | Write the `$schema`-versioned JSON inventory bundle atomically with `0o600` permissions (refuses symlinks). |
| `--verify-signatures` | Attempt OS code-signature verification on resolved stdio binaries (macOS `codesign`, Windows Authenticode; Linux ELF reports SHA-256 + `unverified`). |
| `--sign-env VAR_NAME` | Environment variable name containing the HMAC-SHA256 signing key for canonical bundle signing (never pass raw keys on argv). |
| `--key-id ID` | Optional key identifier recorded in the bundle `signature.key_id` metadata when `--sign-env` is used. |
| `--json` | Emit the machine-readable JSON inventory bundle to stdout. |

#### `vetlock inventory mdm-template`

Renders clean-room MDM starting templates for rolling out managed VetLock policy paths and fail-mode settings.

| Flag | Description |
|---|---|
| `--format {macos,intune,gpo}` | Target MDM template format: Apple `.mobileconfig` XML plist (`macos`), Microsoft Intune OMA-URI JSON (`intune`), or Windows GPO `.reg` (`gpo`). |
| `--policy-path PATH` | Managed VetLock policy file path embedded in the template (default: `/etc/vetlock/vetlock.yaml`). |
| `--fail-mode {closed,open}` | Managed guard fail mode embedded in the template (default: `closed`). |
| `--org-id ID` | Reverse-DNS payload identifier for `macos` `.mobileconfig` templates (default: `dev.vetlock.managed`). |
| `--out PATH` | Write template atomically to `PATH` (refuses symlinks); prints to stdout when omitted. |

### `vetlock guard`

Offline-first managed agent hooks for **Claude Code**, **Cursor**, **OpenAI Codex** (user `hooks.json` + managed `requirements.toml`), and **GitHub Copilot**. Hook evaluation runs 100% locally (`<20 ms` target) with atomic BOM-preserving writes, secret-redacted `0o600` backups and audit logs, POSIX `0644` Copilot policy hardening, and clean round-trip uninstall.

#### `vetlock guard install`

Installs or updates VetLock-managed hooks for selected clients (idempotent; preserves unrelated hooks and comments).

| Flag | Description |
|---|---|
| `--client {claude_code,cursor,codex,copilot,all}` | Target client(s) to install hooks for (repeatable; defaults to all four). |
| `--managed` | Install into OS-level managed policy paths (including Codex `requirements.toml`) instead of user home paths. |
| `--policy PATH` | Path to a `vetlock.yaml` policy embedded into the generated hook command. |
| `--pins PATH` | Path to a `pins.json` baseline file embedded into the generated hook command. |
| `--fail-mode {closed,open}` | Decision behavior on malformed input, stdin timeout, or invalid policy/pins (default: `closed`). |
| `--no-backup` | Skip creating a secret-redacted `0o600` `.vetlock.bak` backup of existing hook files. |
| `--json` | Emit machine-readable JSON install results to stdout. |

#### `vetlock guard uninstall`

Removes only VetLock-managed hook entries (preserving all unrelated hooks/settings, and deleting VetLock-only scaffolding files when empty).

| Flag | Description |
|---|---|
| `--client {claude_code,cursor,codex,copilot,all}` | Target client(s) to uninstall hooks from (repeatable; defaults to all four). |
| `--managed` | Uninstall from OS-level managed policy paths instead of user home paths. |
| `--no-backup` | Skip creating a secret-redacted `0o600` `.vetlock.bak` backup before modification. |
| `--json` | Emit machine-readable JSON uninstall results to stdout. |

#### `vetlock guard status`

Inspects whether VetLock guard hooks are installed for each target client, which hook events are registered, and any active OS-managed MDM `PolicyPath`/`FailMode` settings (`mdm_settings`).

| Flag | Description |
|---|---|
| `--client {claude_code,cursor,codex,copilot,all}` | Target client(s) to inspect (repeatable; defaults to all four). |
| `--managed` | Inspect OS-level managed policy paths instead of user home paths. |
| `--json` | Emit machine-readable JSON status report to stdout. |

#### `vetlock guard eval`

Reads a bounded JSON hook event from `stdin` and prints a client-formatted allow/deny JSON response to `stdout` (100% offline; no network calls).

| Flag | Description |
|---|---|
| `--client NAME` | Client protocol for payload parsing and output formatting (`claude_code`, `cursor`, `codex`, `copilot`, or `generic`; default: `generic`). |
| `--event NAME` | Optional hook event name fallback when omitted from the stdin payload. |
| `--policy PATH` | Explicit `vetlock.yaml` policy path (overrides managed MDM `PolicyPath` and `<cwd>/vetlock.yaml`). |
| `--pins PATH` | Explicit `pins.json` baseline path (otherwise auto-discovers `<cwd>/.vetlock/pins.json` if present). |
| `--fail-mode {closed,open}` | Degraded-mode decision on malformed JSON, oversize payload, stdin timeout, or unreadable policy/pins/audit log (overrides managed MDM `FailMode`; defaults to `closed`). |
| `--require-pin` | Block MCP tool calls whose server is not present in `pins.json` (`VL300`). |
| `--audit-log PATH` | Append a secret-redacted JSONL decision record (refuses symlinks via `O_NOFOLLOW` and enforces `0o600` on POSIX). |
| `--timeout SECONDS` | Hard stdin read timeout in seconds (default: `5.0`). |
| `--max-bytes N` | Maximum stdin payload size in bytes (default: `1048576` / `1 MiB`). |
| `--exit-code-on-deny N` | Process exit code when decision is `deny` (default: `0` so IDE hook runners parse structured JSON on stdout cleanly; set `2` for hard blocking exit-code enforcement). |

### Exit Codes

| Code | Meaning (`vetlock scan` / `vetlock policy check`) | Meaning (`vetlock pin`) | Meaning (`vetlock policy compile`) | Meaning (`vetlock observatory`) | Meaning (`vetlock sandbox`) |
|---|---|---|---|---|---|
| `0` | Scan/check completed cleanly (or findings are below `--fail-on`, or `--ci` is not enabled — including load/connect/parse errors when `--ci` is omitted) and `--verify-mdm-perms` (if set) reported no permission/symlink issues. | All discovered pinnable targets were approved and saved cleanly. | All requested IDE policy files validated and written atomically. | Subcommand completed cleanly (`import`, `harvest`, `poll`, `diffs`, or `export`). Without `--ci`, individual remote poll failures are recorded as error snapshots and counted in `failed`. | `extract-env` succeeded, or `--runtime local` / `--runtime gvisor` finished with verdict `clean`. |
| `1` | Under `--ci`, at least one finding has severity `>= --fail-on` (takes precedence over `3`; emits an explicit stderr warning if target failures also occurred); or `--verify-mdm-perms` detected unsafe/symlinked managed paths. | One or more targets were refused because of unresolved `HIGH`/`CRITICAL` findings without `--force` (takes precedence over `3`; clean targets in the same run are still pinned). | `--strict` was set and at least one control is `unsupported` (zero files written). | — | `--runtime local` or `--runtime gvisor` finished with verdict `suspicious` or `malicious` (`VL501`–`VL505`). |
| `2` | Invalid CLI flags (`--json` + `--sarif`, invalid `--fail-on`, non-positive/non-finite `--timeout`), invalid `vetlock.yaml`, `--connect` requested without `[live]` installed, or zero targets scanned with no load/parse failures. | Invalid `--timeout`, `--connect` requested without `[live]`, zero pinnable targets, or only MCP configs found without `--connect` (and no schemas/skills/failures). | Invalid `vetlock.yaml`, unknown `--target`, native validation error, or filesystem write failure. | Invalid CLI flags or arguments (invalid `--source`, `--max-pages < 1`, non-positive/non-finite `--timeout`, `--concurrency < 1`, invalid `--min-severity`, `--limit < 1`), unreadable/invalid catalog or `--opt-out-file`, HTTP/SSRF harvest failure, missing `[live]` extra on `poll`, or SQLite/filesystem error. | Invalid CLI flags/paths (`PATH`/`--workdir` missing or not a directory, invalid `--runtime`, non-positive/non-finite `--timeout`), missing `[live]` extra on `--runtime local`, or `--runtime local` / `--runtime gvisor` finished with verdict `error` (including `runtime_unavailable` when Docker/`runsc` is absent). |
| `3` | Under `--ci`, at least one target failed to load, parse, or connect/timeout (`configs_failed + schemas_failed + skills_failed > 0`), live capability/pagination was partial (`VL_E008`), `pins.json` was corrupt/unreadable (`VL_E007`), or `--registry` failed to load (`VL_E007`), and no finding reached `--fail-on`. | Incomplete execution (malformed/missing target, unreadable companion script, or live MCP connect/timeout error) when no target was refused with exit `1`. | — | On `poll --ci`, one or more polled remote targets failed (`summary.failed > 0`). | — |

## GitHub Actions SARIF Example

```yaml
name: VetLock Security Scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  vetlock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install VetLock
        # Install from a local checkout or release wheel until PyPI publication is complete:
        run: python -m pip install .

      - name: Run VetLock offline scan
        id: scan
        continue-on-error: true
        run: |
          status=0
          vetlock scan --ci --sarif > vetlock.sarif || status=$?
          if [ -s vetlock.sarif ]; then
            echo "has_sarif=true" >> "$GITHUB_OUTPUT"
          else
            echo "has_sarif=false" >> "$GITHUB_OUTPUT"
          fi
          exit "$status"

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && steps.scan.outputs.has_sarif == 'true'
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vetlock.sarif

      - name: Fail job on VetLock findings or scan errors
        if: steps.scan.outcome == 'failure'
        run: exit 1
```

## Limitations & Roadmap

VetLock v1.2.0 delivers **Phase 3: Developer Experience** (`vetlock explain [RULE_ID]` offline rule & remediation catalog, SARIF `help.text`, `-V`, actionable `--help` epilogs, starter examples, and the complete onboarding/reference/privacy/troubleshooting documentation suite) on top of **Phase 2: Testing, Evaluation Governance & Performance Engineering** (`v1.1.0`: `92.1%` statement / `85.2%` branch / `96.8%` critical-core coverage, SQLite `busy_timeout` + `user_version`, governed evaluation harness with 95% Wilson CIs, and 10–10,000 synthetic performance benchmarks with an `11.7×` inventory speedup), `v1.0.1` production stabilization (shared Windows long-path `atomic_io.py`, `python -m vetlock`, read-only MDM `PolicyPath`/`FailMode` ingestion, hardened CI & release process), and **Phase F: Enterprise Fleet Inventory, MDM Templates & Real Rootless gVisor Sandbox Execution** (`v1.0.0`). See [docs/known-limitations.md](docs/known-limitations.md), [docs/threat-model.md](docs/threat-model.md), and [ROADMAP.md](ROADMAP.md) for detailed boundaries and upcoming phases.

Key remaining boundaries:

- **gVisor host & CI requirements:** `vetlock sandbox run --runtime gvisor` requires a Linux host with rootless Docker and gVisor (`runsc`) installed. On Windows/macOS or hosts without `runsc`, `--runtime gvisor` fails closed with `runtime_unavailable` (exit non-zero, never `clean`), and live `@pytest.mark.gvisor` integration tests are skipped in non-gVisor CI. `--runtime local` remains `process_only` without kernel/filesystem/network namespace isolation (`VL501`, `VL503`, and `VL504` unmeasured in local mode).
- **OS binary signature verification platform limits:** `vetlock inventory collect --verify-signatures` uses macOS `codesign` or Windows Authenticode; Linux ELF binaries currently report SHA-256 digests with status `unverified`.
- **HMAC-SHA256 symmetric key management:** Canonical inventory bundle signing (`--sign-env VETLOCK_HMAC_KEY`) relies on out-of-band symmetric key distribution and rotation.
- **MDM templates & staging validation:** Generated MDM templates (`.mobileconfig`, Intune OMA-URI JSON, GPO `.reg`) are clean-room starting templates that should be validated in a staging MDM ring before fleet rollout. User-scope hooks (`vetlock guard install` without `--managed`) remain bypassable by local users until deployed via OS-level `--managed` paths (see [docs/enterprise-deployment.md](docs/enterprise-deployment.md)).
- **Hook evaluation vs. OS-level containment:** `vetlock guard eval` relies on fast offline policy, pin, and lexical heuristic checks (`<20 ms` target); it does **not** isolate the MCP server process itself (use `vetlock sandbox run --runtime gvisor` for container/kernel-level behavioral vetting).
- **Codex `requirements.toml` conservative layout safety:** The byte-preserving Codex `requirements.toml` editor intentionally aborts untouched on unsupported inline-table or malformed TOML layouts rather than risking admin config corruption.
- **IDE hook schema drift:** IDE hook payload schemas evolve across client versions; live integration against proprietary IDE binaries is not automated in CI (unit and CLI tests validate fixture payloads).
- **DNS rebinding TOCTOU window:** Pre-connect DNS validation in `net_security.py` reduces DNS SSRF, but stdlib `urllib` and `httpx` re-resolve hostnames on socket connect; a residual sub-second DNS rebinding TOCTOU window remains until a custom pinned-socket transport is added.
- **Hash-baseline & metadata inspection boundaries:** `vetlock pin` and `VL301`–`VL303`/`VL305` detect drift in advertised MCP tool definitions (including `title`, `output_schema`, and `annotations`) and local skill/rule files plus companion `scripts/`/`bin/`/`hooks/`/`lib/`/`tools/`. They **do not** detect silent server-code changes that preserve the exact same advertised schema. Live `--connect` scans inspect `instructions`, `prompts/list`, `resources/list`, and `resources/templates/list` as well.
- **Heuristic & classifier evasion limits:** Pattern-based rules (`VL101`–`VL108`) and Llama Prompt Guard 2 (`VL201`) reduce false negatives against known poisoning idioms, invisible Unicode, sensitive paths, and shell droppers, but can still be evaded by novel phrasing, adversarial inputs, or multi-file indirection.
- **No runtime indirect prompt-injection control:** Pre-execution inspection cannot prevent an already-approved tool from returning tainted external data that steers subsequent tool calls.

Planned progression:

- **v0.4.0 – v1.2.0 (complete):** Longitudinal drift observatory + static trust registry export (v0.4), honeytoken behavioral sandbox (v0.5), live registry harvesters + Trust Registry CLI & Web UI (v0.6), security hardening (v0.7.0), honest Grade `U` trust scores (v0.7.1), full MCP protocol inspection & typed failure codes (v0.8.0), pluggable 9-client `AgentDiscoverer` registry (v0.8.1), offline-first managed agent hooks (v0.9.0), enterprise fleet inventory, MDM templates & rootless gVisor sandbox (v1.0.0), Windows long-path stabilization & MDM ingestion (v1.0.1), `92.1%`/`85.2%` coverage, SQLite hardening, evaluation governance & performance benchmarks (v1.1.0), and developer experience & complete documentation suite (v1.2.0).
- **Phase 4 (Planned — Local-First Dashboard):** Offline-capable `127.0.0.1` React + TypeScript + FastAPI dashboard over existing VetLock modules and local SQLite (design spec next).
- **Phase 5 (Planned — Enterprise Control Plane Architecture):** Modular-monolith self-hosted architecture for fleet inventory aggregation, RBAC, SSO, centralized policy distribution, and SIEM exports while keeping the CLI 100% offline-independent.
- **Future Research:** Active runtime semantic data-flow firewall (zero-modification MCP proxy, typed-handle output vault, and indirect prompt-injection containment). See [ROADMAP.md](ROADMAP.md) for the full plan.

See [docs/threat-model.md](docs/threat-model.md) for the complete roadmap, v0.7.0 controls, and remaining limitations.

## Regression Corpus

`tests/fixtures/corpus/` contains 50 curated offline targets used in `tests/test_corpus.py`:

- **30 MCP tool-schema snapshots:** 15 benign manifests and 15 malicious poisoning fixtures.
- **20 skill/rule markdown files:** 10 benign workflow guides and 10 malicious skill/dropper fixtures.

This 50-target suite is an internal **regression floor** to catch rule regressions and obvious false positives — **not** an independent security benchmark.

## Development

```bash
python -m pytest -m "not ml" -v
python -m ruff check .
python -m mypy src
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
