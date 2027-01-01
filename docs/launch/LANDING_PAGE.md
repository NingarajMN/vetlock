# VetLock Product Landing Page (DRAFT)

> **Status:** `DRAFT — DO NOT PUBLISH EXTERNALLY WITHOUT MAINTAINER APPROVAL`  
> **Accuracy check:** Contains zero fabricated customer logos, endorsements, adoption counts, certifications, revenue, or unverified accuracy percentages.

---

## Hero Section

**Headline:**  
**Secure Your AI Coding Assistants and MCP Servers — Without Sending Your Code to the Cloud.**

**Subheadline:**  
VetLock is an Apache-2.0, offline-first CLI to discover, scan, pin, and govern MCP servers, agent skills (`SKILL.md`), and IDE hooks across Claude Code, Cursor, GitHub Copilot, Codex, VS Code, and 4 more AI coding clients.

**Primary CTA:** `Read the 5-Minute Quickstart` (`docs/quickstart.md`)  
**Secondary CTA:** `View on GitHub (Apache-2.0)` (`https://github.com/NingarajMN/vetlock`)

```bash
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins
vetlock explain VL102
vetlock policy compile examples/vetlock.yaml --out-dir ./compiled-policies
```

---

## Why VetLock?

### 1. Offline-by-Default, Zero Telemetry
Every default command runs 100% locally with zero network calls, zero API tokens, and zero silent MCP server execution. Centralized redaction protects credentials across terminal, JSON, SARIF, backups, and SQLite databases.

### 2. Discover Everything Across 9 AI Clients
Automatically find MCP configs, plugin manifests, static VS Code extension server definitions, `SKILL.md` + companion scripts, and workspace rules (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules`, `copilot-instructions.md`) — without executing untrusted JavaScript or stdio commands.

### 3. One Policy (`vetlock.yaml`), Multiple IDEs
Write one declarative YAML policy and compile validated native managed configurations for **Claude Code**, **GitHub Copilot**, and **Cursor** — with an honest compatibility report and fail-closed `--strict` mode so restrictions are never dropped silently.

### 4. Cryptographic Pinning & Offline Guard Hooks
Detect MCP tool rug pulls and mutated skills via project-scoped SHA-256 baselines (`vetlock pin`), enforce offline pre-tool hooks (`vetlock guard`) across Claude Code, Cursor, Codex, and Copilot, and collect zero-source-code HMAC-signed fleet inventories (`vetlock inventory collect`).

---

## Built for Security Engineers Who Demand Honest Evidence
- **Fail-closed CI exit codes:** `0` clean, `1` findings, `2` config/usage error, `3` incomplete scan (errors never masquerade as a passing build).
- **SARIF 2.1.0 with built-in remediation:** Upload directly to GitHub Code Scanning with deterministic fingerprints and rule-level fix guidance.
- **Transparent boundaries:** Read our full [Threat Model](../threat-model.md), [Known Limitations](../known-limitations.md), and [Evaluation Governance](../evaluation-governance.md).
