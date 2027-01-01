# Technical Blog Post: Designing an Offline-First Security Scanner for MCP and AI Coding Environments (DRAFT)

> **Status:** `DRAFT — DO NOT PUBLISH EXTERNALLY WITHOUT MAINTAINER APPROVAL`

---

## Introduction

When developers adopt Claude Code, Cursor, Codex, and GitHub Copilot, their local machines quietly gain a new supply chain: JSON/TOML MCP configurations, auto-downloaded `npx`/`uvx` stdio servers, VS Code extension server providers, and Markdown instruction packages (`SKILL.md` plus companion `scripts/` directories).

While building **VetLock** (an Apache-2.0 security and governance CLI), we ran into five real-world engineering constraints that forced us to rethink how local AI security tooling should be designed.

---

## 1. Never Execute Untrusted MCP Servers During Discovery

Early MCP scanners treated discovery and live `tools/list` introspection as one step: parse `.cursor/mcp.json`, spawn `npx -y some-mcp-server`, and inspect its tools. From a security standpoint, running an untrusted local command *to decide whether to trust it* violates basic supply-chain safety (also highlighted in the official MCP security best practices).

VetLock splits this boundary strictly:
- **Default (`vetlock scan`):** 100% static offline inspection of configs, offline tool-schema snapshots (`--schema-file`), plugin manifests, static JS AST-like literal extraction for VS Code `mcpServerDefinitionProviders`, and `SKILL.md` + companion script bundles (including UTF-16LE BOM decoding so attackers cannot hide payloads behind NUL bytes).
- **Explicit Opt-In (`--connect`):** Prints redacted target previews to `stderr`, prompts `[y/N]` per server (failing closed on `EOF` unless `--yes` is explicitly passed in CI), strips loader/env injection variables (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`, etc.), and spawns stdio servers inside an isolated temporary working directory.

---

## 2. Fail Closed on Incomplete Scans (Why Exit Code `3` Matters)

In CI pipelines, a scanner that logs a JSON parse error or times out on a corrupt `pins.json` and exits `0` creates silent security blindness. VetLock tracks exact `CoverageStats` and typed failure codes (`VL_E001`–`VL_E009`):
- Exit `0`: Clean
- Exit `1`: Findings meeting `--fail-on` threshold
- Exit `2`: CLI/config/usage error
- Exit `3`: Incomplete scan (`incomplete_scan: true` in JSON, `executionSuccessful: false` in SARIF 2.1.0)

And `vetlock scan` is strictly read-only on `pins.json` — it never silently Trust-On-First-Use (TOFU) pins a compromised baseline.

---

## 3. Cross-IDE Policy Compilation Without Silent Drops

Enterprises rarely standardize on one AI IDE. Teams run Claude Code, Cursor, GitHub Copilot, and Codex side by side, each with distinct native managed config schemas:
- Claude Code and GitHub Copilot require **exactly one matcher key** per server entry (`serverUrl` XOR `serverCommand` XOR `serverName`) and do not natively enforce per-tool glob allowlists.
- Cursor `permissions.json` supports `<server>:<tool>` allowlists but does not natively support `deny_mcp` entries.

Instead of silently omitting unsupported controls, `vetlock policy compile` emits a structured **Compatibility Report** (`supported`, `partial`, `unsupported`, `requires_admin_deployment`) and provides a `--strict` flag that exits `1` and writes zero files whenever any control cannot be natively enforced.

---

## 4. Real-World Cross-Platform Traps We Hit & Fixed

- **Windows `MAX_PATH` (`260`-char) atomic write failures:** Long temporary file suffixes broke atomic replacement at 247+ characters on Windows 11 with `LongPathsEnabled=0`. Consolidating all 7 writers onto `vetlock.atomic_io` (compact `.vl_<12hex>.tmp` names + transparent `\\?\` extended-length path handling + `O_NOFOLLOW` symlink refusal) resolved long-path failures cleanly without touching the Windows Registry.
- **Windows Application Control (WDAC):** Enterprise Windows hosts frequently block unsigned `.venv\Scripts\*.exe` launchers. Adding `src/vetlock/__main__.py` allows full CLI execution via `python -m vetlock ...`.
- **Policy wildcard edge case caught by branch testing:** Expanding branch coverage to `85.2%` surfaced a subtle bug where `"*."` stripped its trailing dot to `"*"` before checking `startswith("*.")`, matching every host.
- **Redundant SHA-256 binary hashing:** Synthetic 25-server fleet inventory benchmarking revealed we were hashing the same ~75 MB `node.exe` binary 25 times per run (`1,783 ms`). Per-invocation symlink-preserving memoization dropped latency to `153 ms` (**11.7× speedup**).

---

## 5. Radical Honesty Over Security Theater

Security engineers are rightly skeptical of inflated claims. We ship `docs/known-limitations.md`, `docs/evaluation-governance.md` (with 95% Wilson CIs and explicit `eval: null` reporting until an independent 1,000+ sample corpus is curated), and honest `UNRATED` Grade `U` / `unmeasured_rules` reporting across our Observatory and sandbox.

Explore the code and try the 5-minute offline quickstart: `https://github.com/NingarajMN/vetlock`
