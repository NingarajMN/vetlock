# Show HN Post (DRAFT)

> **Status:** `DRAFT — DO NOT PUBLISH EXTERNALLY WITHOUT MAINTAINER APPROVAL`

---

**Title:** `Show HN: VetLock – Offline-first security scanner and cross-IDE policy compiler for MCP and AI skills`  
**URL:** `https://github.com/NingarajMN/vetlock`

**Author Comment:**

Hi HN,

I built **VetLock** (Apache-2.0, Python 3.12+) to solve a specific problem I kept running into with AI coding assistants (Claude Code, Cursor, Codex, GitHub Copilot, VS Code): developer machines are accumulating local MCP servers and `SKILL.md` instruction packages with broad filesystem and credential access, yet most scanning tools either require uploading local tool schemas to a vendor cloud API or auto-launch untrusted stdio commands during discovery.

VetLock is **strictly offline by default** — zero network calls, zero API tokens, zero telemetry, and zero automatic server execution unless you explicitly pass `--connect` (which prompts `[y/N]` per target and strips loader env vars like `LD_PRELOAD`/`NODE_OPTIONS`/`PYTHONPATH` in an isolated temp `cwd`).

What's implemented today (`v1.2.0`):
- **Static discovery across 9 AI clients** (`claude-desktop`, `claude-code`, `cursor`, `vscode`, `windsurf`, `gemini-cli`, `codex` TOML, `opencode`, `antigravity`), plugin manifests, and static JS parsing of VS Code `mcpServerDefinitionProviders` without executing JavaScript.
- **Offline scanning & remediation:** Secrets (`VL001`–`VL002`), invisible Unicode / instruction overrides / credential path refs / cross-tool shadowing / base64 / shell droppers (`VL101`–`VL108`), plus `vetlock explain <RULE_ID>` and SARIF 2.1.0 output with fail-closed exit code `3` on incomplete scans.
- **No silent TOFU pinning (`vetlock pin`):** Project-scoped SHA-256 baselines for MCP tool schemas and skill bundles (`VL300`–`VL305`); `vetlock scan` is strictly read-only on `pins.json`.
- **Cross-IDE policy compiler (`vetlock policy compile`):** Compiles one canonical `vetlock.yaml` into native validated configs for Claude Code, GitHub Copilot, and Cursor, with an explicit compatibility report (`--strict` fails closed and writes zero files if an IDE cannot enforce a rule natively).
- **Offline pre-tool guard hooks (`vetlock guard`)** and **zero-source-code fleet inventory (`vetlock inventory collect`)** with read-only macOS/Windows MDM ingestion.

**Honest limitations I want to call out upfront** (documented in `docs/known-limitations.md`):
- Our bundled regression corpus is currently 50 `dev` fixtures (not an independent external benchmark — our evaluation harness explicitly reports `eval: null` until we curate a larger independent held-out set).
- Live gVisor container execution (`--runtime gvisor`) requires a Linux host with rootless Docker + `runsc`; `--runtime local` is `process_only` and reports `unmeasured_rules` honestly.
- Real proprietary IDE binaries and live enterprise Jamf/Intune fleets have not been end-to-end tested yet (only isolated temporary profiles and synthetic plists/registries in CI).
- Pre-execution scanning and hooks do not stop runtime indirect prompt injection from an already-approved tool returning tainted external data.

I'd love critical technical feedback from HN — especially around bypasses, Windows/macOS edge cases, and whether cross-IDE policy compilation or offline fleet inventory is actually useful in your environment.
