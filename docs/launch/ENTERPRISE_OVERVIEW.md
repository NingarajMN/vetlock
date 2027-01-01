# VetLock Enterprise Product Overview (DRAFT)

> **Status:** `DRAFT — DO NOT DISTRIBUTE EXTERNALLY WITHOUT MAINTAINER APPROVAL`  
> **Honesty Rule:** Clearly distinguishes **shipped today (`v1.2.0` Apache-2.0)** from **planned future architecture (`v1.3+` / `v2.0+`)**.

---

## Executive Summary

Engineering teams rapidly adopt Claude Code, Cursor, GitHub Copilot, and OpenAI Codex alongside third-party MCP servers and Markdown agent skills. Security and platform teams need visibility and governance across all of these tools **without uploading confidential source code, prompts, or credentials to a cloud vendor**.

**VetLock** is an offline-first AI coding environment security and governance platform licensed under **Apache-2.0**.

---

## Capabilities Available Today (`v1.2.0` Open-Source CLI)

1. **Multi-Client Static Discovery (9 AI Clients):** Discovers MCP configs, plugin manifests, static VS Code extension providers, `SKILL.md` + companion scripts, and workspace rules without executing untrusted commands or JavaScript.
2. **Offline Security Scanning & CI Gating:** Detects hardcoded secrets (`VL001`–`VL002`), prompt injection / invisible Unicode / credential path refs / cross-tool shadowing / shell droppers (`VL101`–`VL108`), and emits JSON v1 and SARIF 2.1.0 reports with built-in remediation (`vetlock explain`) and fail-closed incomplete-scan exit code `3`.
3. **Cross-IDE Managed Policy Compiler (`vetlock.yaml`):** Compiles a single declarative YAML policy into native validated configurations for Claude Code, GitHub Copilot, and Cursor with transparent compatibility reporting (`--strict` mode).
4. **Offline Managed Guard Hooks & MDM Ingestion:** Installs/manages offline pre-tool hooks (`vetlock guard`) across Claude Code, Cursor, Codex (including byte-preserving `requirements.toml`), and GitHub Copilot, with read-only macOS Managed Preferences and Windows Registry (`HKLM\SOFTWARE\Policies\VetLock`) ingestion and `--verify-mdm-perms` permission auditing.
5. **Zero-Source-Code Fleet Inventory:** `vetlock inventory collect` produces canonical, HMAC-SHA256-signed metadata bundles (client names, transports, env/header **key names only**, config/binary/skill SHA-256 digests, optional macOS `codesign`/Windows Authenticode checks) while exporting zero source code, prompts, or secret values.
6. **Clean-Room MDM Starting Templates:** Generates macOS `.mobileconfig`, Microsoft Intune OMA-URI JSON, and Windows GPO `.reg` templates (`vetlock inventory mdm-template`).

---

## Planned Roadmap (Not Yet Implemented)

- **Local-First Dashboard (`v1.3.0`, Community Edition):** 100% local `127.0.0.1` web UI over existing VetLock modules and local SQLite (design specs in `docs/product/`).
- **Self-Hosted Enterprise Control Plane (`v2.0.0`, Planned):** Modular-monolith self-hosted VPC / Kubernetes deployment adding centralized fleet inventory aggregation, OIDC/SAML SSO, RBAC, Ed25519 signed policy distribution, Slack/SIEM drift alerting, and audit logging while keeping the CLI 100% offline-independent (architecture specs in `docs/enterprise/`).

---

## Verification Transparency

- **Verified in CI (`v1.1.0` 3-OS & `v1.2.0` Linux CI):** `879` passing non-ML tests, `92.05%` statement coverage, `mypy --strict` across 54 source files, `ruff` clean, cross-platform Windows/macOS/Linux support (including Windows `>260`-char paths and WDAC `python -m vetlock`).
- **Explicitly Not Yet Validated:** Live proprietary IDE binary integration, live production MDM staging-ring rollouts, live Linux gVisor (`runsc`) host validation, formal compliance certifications (SOC 2 / ISO), and an independent 1,000+ held-out detection evaluation corpus. See `docs/known-limitations.md`.
