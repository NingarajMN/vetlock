# LinkedIn Launch Post (DRAFT)

> **Status:** `DRAFT — DO NOT PUBLISH EXTERNALLY WITHOUT MAINTAINER APPROVAL`

---

AI coding assistants (Claude Code, Cursor, Codex, GitHub Copilot, VS Code) are quickly becoming standard engineering tools — and with them, local MCP servers and `SKILL.md` agent packages have created a brand-new developer supply chain.

Most teams running multiple AI IDEs hit two immediate roadblocks:
1. Security policies prohibit uploading proprietary configs, tool schemas, or workspace files to a third-party cloud scanner.
2. Each IDE has its own incompatible MCP configuration and managed-settings format.

Today I'm sharing **VetLock** (Apache-2.0) — a local-first, **offline-by-default** security and governance CLI for AI coding environments.

What it does today (`v1.2.0`):
- **Static discovery across 9 AI clients** + plugin manifests + static VS Code extension definitions + `SKILL.md` companion scripts — without executing untrusted commands or JavaScript
- **Zero-cloud scanning & built-in remediation** (`vetlock explain <RULE_ID>`, JSON v1, and SARIF 2.1.0 with deterministic fingerprints)
- **Project-scoped SHA-256 baseline pinning** (`vetlock pin`) to catch MCP tool rug pulls and mutated skill files (no silent TOFU)
- **Cross-IDE policy compiler** (`vetlock.yaml` → native validated configs for Claude Code, GitHub Copilot, and Cursor, with fail-closed `--strict` compatibility reporting)
- **Offline pre-tool guard hooks** (`vetlock guard`) and **zero-source-code fleet inventory** (`vetlock inventory collect`) with read-only macOS/Windows MDM ingestion

We also documented our threat model, known limitations (including where static heuristics and local sandboxes stop), and evaluation governance openly in the repo.

If you're an AppSec engineer, platform lead, or developer securing MCP adoption across a multi-IDE team, I'd love your honest technical feedback — especially on where this breaks or what would make it genuinely useful in your workflow.

Repo & 5-minute quickstart: https://github.com/NingarajMN/vetlock

#AppSec #DevSecOps #AISecurity #MCP #OpenSource #SoftwareEngineering
