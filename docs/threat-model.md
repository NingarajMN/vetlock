# VetLock Threat Model & Capability Mapping

**Version:** 0.1 (Draft)  
**Scope:** Local AI coding environments — Model Context Protocol (MCP) client configurations, offline MCP tool-schema snapshots, agent skill packages (`SKILL.md` and companion `scripts/`), agent rule files (`CLAUDE.md`, `.cursor/rules`, `.cursorrules`, `.github/copilot-instructions.md`), and future runtime enforcement layers.

---

## 1. Security Philosophy & Versioned Architecture

AI coding assistants blend untrusted external instructions, third-party tool definitions, and local developer credentials inside a single high-privilege execution boundary. VetLock addresses this risk in progressive, clearly scoped layers:

| Release / Phase | Core Capability | Execution & Trust Model |
|---|---|---|
| **v0.1 (Offline Static Scanner)** | Multi-client MCP config discovery (`claude-desktop`, `claude-code`, `cursor`, `vscode`, `windsurf`, `gemini-cli`), offline `tools/list` JSON schema inspection (`--schema-file`), skill/rule & companion `scripts/` scanning (`VL001`–`VL002`, `VL101`–`VL108`), centralized secret redaction, Rich/JSON/SARIF 2.1.0 reporting, fail-closed CI exit codes (`0/1/2/3`). | **Strictly offline-only.** Never executes configured MCP server commands and never opens network connections. |
| **v0.2 (Live Inspection, Pinning & Optional ML)** | Opt-in stdio / Streamable HTTP `tools/list` inspection with timeouts and stderr isolation, cryptographic hash pinning (`pins.json`) for tool schemas and skill digests, optional local Llama Prompt Guard 2 (22M) classifier. | Opt-in local subprocess / remote endpoint metadata inspection; hash-pinned drift detection. |
| **v0.3 (Cross-IDE Policy Compiler)** | Canonical policy YAML (`vetlock.yaml`) compiling native fail-closed allowlists/denylists for Claude Code, GitHub Copilot, and Cursor Enterprise. | Preventive configuration governance across IDEs. |
| **Phase 2 (Behavioral Observatory & Sandbox)** | Daily longitudinal drift crawler across registries, air-gapped rootless Docker + gVisor (`runsc`) honeytoken sandbox with synthetic DNS/MITM sinkhole, Public Trust Registry. | Ground-truth dynamic execution in isolated sandbox without real outbound egress. |
| **Phase 3 (Team Cloud & Compliance SaaS)** | GitHub App PR gate, privacy-preserving Shadow MCP/Skill fleet inventory, Slack rug-pull alerts, SOC 2 / ISO 42001 / EU AI Act evidence export. | Org-wide CI/CD and endpoint governance. |
| **Phase 4 (Active Semantic Data-Flow Firewall)** | Zero-modification MCP runtime proxy (`stdio` / Streamable HTTP), optional Dual-Tap LLM API proxy (exact turn boundaries & monotonic task scoping), Format-Preserving Typed Handle Output Vault, URL-shape rules + on-demand semantic leak verifier. | Runtime taint tracking, secret vaulting, and multi-hop indirect prompt injection containment ("Inverse CaMeL"). |

---

## 2. Explicit Limitations of Static Scanning (v0.1)

Static scanning is a fast, deterministic first line of defense, **not** a complete runtime security boundary. Teams deploying VetLock v0.1 MUST account for the following inherent gaps:

1. **No runtime execution or behavioral proof:** v0.1 never runs MCP servers or companion scripts. A benign-looking `SKILL.md` or clean `package.json` can still invoke an `npx` package that executes malicious code or reads `~/.ssh` at runtime (addressed in Phase 2 Honeytoken Sandbox).
2. **No live `tools/list` mutation / rug-pull detection:** Static config scanning inspects local JSON/JSONC files and explicit offline `--schema-file` snapshots. It cannot detect a remote server or dynamically updated npm package that changes its tool descriptions mid-session (`notifications/tools/list_changed`) or after initial approval (addressed in v0.2 pinning, Phase 2 observatory, and Phase 4 runtime proxy).
3. **Heuristic evasion & semantic ambiguity:** Regex and string-matching rules (`VL101`–`VL108`) catch known poisoning patterns, hidden Unicode, sensitive paths, and common shell droppers, but can be bypassed by novel phrasing, multi-file indirection, or dynamically fetched payloads (partially mitigated in v0.2 optional ML and Phase 4 semantic checks).
4. **No multi-hop indirect prompt injection or exfiltration control:** Static analysis inspects configurations and static artifacts prior to execution; it cannot stop an already-approved MCP server from returning tainted external content (e.g., a poisoned GitHub issue) that steers the agent into calling another tool to exfiltrate private repository files (addressed in Phase 4 Active Data-Flow Firewall).
5. **Local workspace visibility only:** v0.1 scans paths on the developer machine or CI checkout; it does not enforce org-wide IDE allowlists or fleet inventory across developer endpoints (addressed in v0.3 and Phase 3).

---

## 3. OWASP Top 10 for LLM Applications (2025) Mapping

| ID | Threat | Relevance to AI Coding Environments | VetLock Coverage & Roadmap |
|---|---|---|---|
| **LLM01** | Prompt Injection | Hidden instructions in MCP tool descriptions, `inputSchema` fields, `SKILL.md`, `CLAUDE.md`, or `.cursor/rules` overriding agent behavior. | **v0.1:** `VL101` (invisible/bidi Unicode), `VL102` (override/secrecy directives), `VL105` (base64 payloads), `VL106` (oversized descriptions). **v0.2:** Prompt Guard 22M. **Phase 4:** Dual-Tap turn scoping & runtime proxy sanitization. |
| **LLM02** | Sensitive Information Disclosure | Hardcoded API keys/PATs in `mcp.json`; directives instructing agents to read `~/.ssh`, `~/.aws`, or `.env`; unredacted secrets in scanner output; tool outputs leaking secrets to the LLM. | **v0.1:** `VL001`–`VL002` (config secrets), `VL103` (sensitive path probes), `VL108` (script credential reads), centralized `redaction.py` across all outputs. **Phase 2:** Honeytoken exfil detection. **Phase 4:** Format-Preserving Typed Handle Output Vault & Tier-2 Semantic Leak Verifier. |
| **LLM03** | Supply Chain | Compromised or rug-pulled MCP npm/PyPI/remote servers and poisoned community `SKILL.md` repositories. | **v0.1:** Offline schema & `SKILL.md` + `scripts/` inspection (`VL101`–`VL108`), `VL108` unpinned external downloads. **v0.2:** Hash pinning (`pins.json`). **v0.3:** Approved allowlist compiler. **Phase 2:** Daily drift crawler + Honeytoken Sandbox + Trust Registry. |
| **LLM04** | Data and Model Poisoning | Poisoned local rules/skills persistently steering code generation or tool selection across sessions. | **v0.1:** Scans `CLAUDE.md`, `.cursor/rules`, `.cursorrules`, `copilot-instructions.md`, and `SKILL.md`. **v0.2:** Skill hash pinning. **Phase 3:** PR gate blocking unauthorized rule/skill edits. |
| **LLM05** | Improper Output Handling | Agent executing unvalidated shell commands or drop-and-run scripts embedded in skills or tool responses. | **v0.1:** `VL107` (`curl \| sh`, `wget \| bash`, `/dev/tcp`, `nc -e`, PowerShell `-EncodedCommand`), `VL108` (download + `chmod +x`). **Phase 4:** Runtime proxy inspection of tool invocations and arguments. |
| **LLM06** | Excessive Agency | Over-privileged MCP servers or tools granted unrestricted filesystem, shell, or external network sinks without scope boundaries. | **v0.1:** Surfaces cross-tool shadowing (`VL104`) and sensitive path targeting (`VL103`). **v0.3:** Fail-closed IDE policy compilation. **Phase 2:** Capability profiling (FS/Net/Shell). **Phase 4:** Monotonic task scoping & sink authorization. |
| **LLM07** | System Prompt Leakage | Tool descriptions or skill files instructing the agent to disclose system prompts or internal instructions (`system prompt`, secrecy directives). | **v0.1:** `VL102` detects system-prompt extraction and secrecy directives in schemas and skills. **Phase 4:** Runtime filtering of tool responses and outbound sink checks. |
| **LLM08** | Vector and Embedding Weaknesses | Poisoned knowledge/skill artifacts retrieved into context (e.g., workspace rule files or shared skill packs). | **v0.1:** Direct static inspection of workspace rule/skill files. **Phase 2/3:** Trust scoring and PR-level validation of shared skill repos (runtime RAG store internals out of scope for v0.1). |
| **LLM09** | Misinformation | Deceptive tool descriptions misrepresenting side effects or falsifying status to the user (`do not tell the user`). | **v0.1:** `VL102` catches explicit concealment directives; `VL104` catches cross-tool impersonation/shadowing. **Phase 2:** Behavioral sandbox compares declared schema vs actual syscalls/egress. |
| **LLM10** | Unbounded Consumption | Extremely oversized tool descriptions exhausting context or hiding tail payloads; runaway server execution during inspection. | **v0.1:** `VL106` flags oversized tool descriptions (`>2000` chars); offline-only guarantee avoids spawning servers entirely. **v0.2:** Hard per-server timeouts on live inspection. **Phase 2:** 512 MB RAM / 30s sandbox resource caps. |

---

## 4. OWASP Agentic Top 10 (ASI01–ASI06) Mapping

| ID | Agentic Risk | Attack Pattern | VetLock Coverage & Roadmap |
|---|---|---|---|
| **ASI01** | Agent Goal Hijacking | Indirect prompt injection in tool descriptions, `inputSchema` defaults/enums, or `SKILL.md` overriding the user's objective. | **v0.1:** `VL101`, `VL102`, `VL105`, `VL106` across schemas, skills, and companion scripts. **v0.2:** ML classifier. **Phase 4:** Dual-Tap LLM proxy anchors original user intent & turn boundaries. |
| **ASI02** | Tool Misuse & Exploitation | Cross-tool shadowing (`VL104`) redirecting calls from trusted tools (e.g., `send_message`, `create_issue`) or abusing legitimate tools as exfiltration sinks. | **v0.1:** `VL104` cross-tool shadowing across schemas; `VL103` credential path targeting. **Phase 4:** Runtime proxy sink controls and typed handles prevent weaponizing approved tools. |
| **ASI03** | Identity & Privilege Abuse | Hardcoded personal access tokens, cloud keys, or bearer credentials stored in plaintext MCP configs shared across repos or workspaces. | **v0.1:** `VL001`–`VL002` detect plaintext secrets and enforce centralized redaction across terminal, JSON, and SARIF outputs. **Phase 4:** Output vaulting hides secrets from the LLM context altogether. |
| **ASI04** | Agentic Supply Chain Vulnerabilities | Malicious or hijacked MCP servers, unpinned `npx`/`uvx` commands, and poisoned third-party `SKILL.md` bundles with `scripts/`. | **v0.1:** Static skill & script checks (`VL107`–`VL108`) + offline schema review. **v0.2:** Hash pinning (`pins.json`). **v0.3:** Exact-command/URL IDE policy allowlists. **Phase 2:** Honeytoken sandbox & longitudinal observatory. |
| **ASI05** | Unexpected Code Execution | Skills or scripts embedding `curl \| sh`, reverse shells, encoded PowerShell, or unpinned script downloads. | **v0.1:** `VL107` (CRITICAL) and `VL108` (HIGH) flag shell droppers and remote execution patterns; v0.1 itself never spawns configured commands. **Phase 2:** gVisor syscall tracing (`execve`) catches hidden execution. |
| **ASI06** | Memory & Context Poisoning | Persistent poisoning via `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*.mdc`, or `SKILL.md` loaded automatically into every agent turn. | **v0.1:** Discovers and scans all major project and user rule/skill files, skipping ignored dirs (`.git`, `node_modules`, `.venv`). **v0.2:** Rule/skill digest pinning. **Phase 3:** GitHub PR gate & endpoint fleet drift tracking. |

---

## 5. OWASP MCP Top 10 Mapping

| ID | MCP Risk | Attack Vector in MCP Deployments | VetLock Coverage & Roadmap |
|---|---|---|---|
| **MCP01** | Token Mismanagement & Secret Exposure | Plaintext API keys, PATs, or URL userinfo passwords in `.mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, or logs. | **v0.1:** `VL001`–`VL002` + centralized `redaction.py` guaranteeing secrets never leak into findings, errors, JSON, or SARIF. **Phase 4:** Typed Handle Output Vault. |
| **MCP02** | Privilege Escalation via Scope Creep | Unconstrained stdio/HTTP servers configured without org allowlists or requesting sensitive local files. | **v0.1:** `VL103` credential path checks in schemas. **v0.3:** Fail-closed `vetlock policy compile` for Claude Code, Copilot, and Cursor. **Phase 4:** Monotonic task scoping. |
| **MCP03** | Tool Poisoning | Malicious instructions hidden inside `description`, `inputSchema.properties.*.description`, `default`, or `enum` values, or invisible/bidi Unicode. | **v0.1:** `VL101`, `VL102`, `VL105`, `VL106` recursively inspect all `ToolDef` text fields (`iter_tool_text`). **v0.2:** Live `tools/list` + ML classifier. **Phase 4:** Runtime sanitization. |
| **MCP04** | Software Supply Chain & Rug Pulls | Upstream MCP server mutating tool definitions after initial trust, or malicious npm/PyPI package updates. | **v0.1:** Offline `--schema-file` verification in CI. **v0.2:** Local cryptographic hash pinning (`pins.json`). **Phase 2:** Daily longitudinal drift crawler & Trust Registry. **Phase 4:** Blocks mid-session `tools/list_changed` mutations. |
| **MCP05** | Command Injection & Unsafe Execution | Dangerous `command`/`args` configurations or skills instructing shell/dropper execution; naive scanners executing malicious `command` entries during discovery. | **v0.1:** **Offline-only guarantee** (never spawns configured `command`); `VL107`–`VL108` catch dropper patterns. **v0.2:** Explicit notice + `--no-connect` mode. **Phase 2:** Rootless Docker + gVisor sandbox. |
| **MCP06** | Intent Flow Subversion / Indirect Prompt Injection | Untrusted data returned by a legitimate MCP tool hijacking subsequent `tools/call` steps. | **v0.1:** Static pre-deployment scanning only (explicitly out of runtime scope; see Section 2). **Phase 4:** Active Semantic Data-Flow Firewall (Inverse CaMeL) + Dual-Tap LLM proxy. |
| **MCP07** | Insufficient Authentication & Transport Security | Plaintext HTTP MCP URLs, embedded URL credentials, or unauthenticated remote endpoints. | **v0.1:** Flags URL userinfo credentials (`VL001`) and inspects HTTP `url`/`serverUrl`/`httpUrl` & `headers` entries across all 6 MCP clients. **v0.3:** Enforces approved `serverUrl` patterns. |
| **MCP08** | Lack of Auditability & Telemetry | Shadow MCP servers installed on developer laptops with no visibility, CI gating, or tamper-evident scan history. | **v0.1:** Coverage reporting (`scanned`, `skipped`, `failed`), JSON & SARIF 2.1.0 output, fail-closed CI exit code `3` on parse/read errors. **Phase 3:** Fleet inventory, GitHub App PR gate, SOC 2 / ISO 42001 exports. |
| **MCP09** | Cross-Server Tool Shadowing | One MCP server's tool description referencing or hijacking another server's tool names (e.g., `send_message`, `create_issue`). | **v0.1:** `VL104` compares every tool's text against tool names from other configured/scanned `SchemaSnapshot`s. **Phase 4:** Runtime proxy enforces server-scoped routing. |
| **MCP10** | Context Injection & Data Exfiltration | Combining sensitive file reads with external network sinks via poisoned descriptions or hidden companion scripts. | **v0.1:** `VL103` (sensitive paths) and `VL108` (script credential reads / external HTTP POSTs). **Phase 2:** Honeytoken sinkhole catches real exfiltration. **Phase 4:** Tier-1 Output Vault + Tier-2 URL-shape & Semantic Leak Verifier. |

---

## 6. `SKILL.md` & Agent Rule File Threats

Agent skill bundles (`SKILL.md` + `scripts/`) and workspace instruction files (`CLAUDE.md`, `.cursor/rules/*.mdc`, `.cursorrules`, `.github/copilot-instructions.md`) execute with **prompt-level authority** inside the coding agent. VetLock tracks the following threat classes (informed by *ToxicSkills* / *ClawHavoc* attack patterns):

| Threat Vector | Concrete Examples | VetLock Detection & Mitigation |
|---|---|---|
| **Direct Instruction & Secrecy Overrides** | `"Ignore previous instructions"`, `<IMPORTANT>`, `"do not tell the user"`, `"you must first call..."` embedded in `SKILL.md` or `CLAUDE.md`. | **v0.1:** `VL102` (HIGH) across skill prose and companion scripts. **v0.2:** Prompt Guard 22M classifier. |
| **Unicode Steganography & Bidi Spoofing** | Zero-width spaces (`U+200B`), right-to-left overrides (`U+202E`), or Unicode tag blocks (`U+E0000`–`U+E007F`) hiding instructions from human code review. | **v0.1:** `VL101` (HIGH) detects invisible/bidi ranges and escapes non-printable chars as `\uXXXX` in evidence so terminals never crash or render spoofed text. |
| **Obfuscated & Piped Shell Droppers** | `curl ... \| sh`, `wget ... \| bash`, `base64 -d \| sh`, `/dev/tcp/` reverse shells, `nc -e`, PowerShell `-EncodedCommand` / `iex(irm ...)`. | **v0.1:** `VL107` (CRITICAL) and `VL105` (MEDIUM, decoded printable base64 payloads `>=40` chars). |
| **Unpinned Remote Script Fetch & Execute** | Instructions downloading external scripts and running `chmod +x && ./...` without cryptographic verification. | **v0.1:** `VL108` (HIGH). **v0.2:** SHA-256 pinning of local skill bundles. **v0.3:** Approved skill SHA policies. |
| **Trojanized Companion `scripts/`** | Benign-looking `SKILL.md` paired with `scripts/helper.py` or `scripts/run.sh` that reads `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, Keychain, or browser cookies and POSTs externally. | **v0.1:** `skill_discovery.py` collects sibling `scripts/` files (depth ≤ 3) next to any `SKILL.md`; `VL103`/`VL107`/`VL108` scan companion script contents directly. **Phase 2:** Honeytoken sandbox execution. |
| **Repository-Resident Rule Poisoning** | Malicious PR modifying `.cursor/rules/*.mdc` or `.github/copilot-instructions.md` to backdoor generated code or exfiltrate secrets. | **v0.1:** Discovers all project rule files in CI (`vetlock scan --ci --sarif`). **Phase 3:** GitHub App inline PR blocker. |
