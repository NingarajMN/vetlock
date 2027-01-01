# VetLock 3-Minute Product Demonstration Script (DRAFT)

> **Status:** `DRAFT — Uses ONLY real, verified v1.2.0 commands and bundled synthetic fixtures (100% offline).`

---

## Scene 1 — Clean Offline Baseline (30 seconds)
Show that VetLock installs cleanly and runs 100% offline without executing MCP servers or requiring API keys:

```bash
vetlock --version
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins
```
*Narration:* "Notice zero network calls, zero API tokens, and an explicit Coverage line showing 1 config scanned, 0 failed."

## Scene 2 — Catching a Poisoned MCP Tool Schema & Reviewing Remediation (45 seconds)
Run against a bundled synthetic prompt-injection schema snapshot and inspect the rule remediation offline:

```bash
vetlock scan --schema-file tests/fixtures/corpus/mcp/malicious/system_prompt_override.json --no-configs --no-skills --no-pins
vetlock explain VL102
```
*Narration:* "VetLock flags `VL102` (InstructionOverride) with redacted evidence and tells developers to run `vetlock explain VL102` for immediate offline remediation guidance — also embedded directly into SARIF 2.1.0 for GitHub Code Scanning."

## Scene 3 — Cross-IDE Policy Compilation & Compatibility Honesty (45 seconds)
Compile one canonical `vetlock.yaml` into native configs for Claude Code, GitHub Copilot, and Cursor:

```bash
vetlock policy compile examples/vetlock.yaml --out-dir ./demo-policies
vetlock policy check examples/vetlock-starter.yaml --config examples/mcp-sample.json --no-skills --ci
```
*Narration:* "One YAML policy generates validated native files for Claude Code, Copilot, and Cursor, and explicitly flags every control that a given IDE cannot enforce natively so security teams never assume false protection."

## Scene 4 — Zero-Source-Code Fleet Inventory & Guard Hooks (45 seconds)
Show privacy-preserving inventory metadata and local guard hook status *(presenter note: run `vetlock inventory collect --json` inside an isolated demo profile when recording screen demos so local host usernames or directory paths are not exposed on camera)*:

```bash
vetlock inventory collect --json
vetlock guard status --client all
```
*Narration:* "Inventory exports client names, server transports, env key names (never values), and SHA-256 digests — zero source code, zero prompt text, zero secrets."

## Scene 5 — Closing (15 seconds)
Point viewers to `docs/quickstart.md`, `docs/privacy.md`, and `docs/known-limitations.md`.
