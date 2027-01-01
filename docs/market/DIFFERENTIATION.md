# VetLock Competitive Differentiation & Positioning

**Status:** **STRATEGIC POSITIONING — HYPOTHESES REQUIRE CUSTOMER VALIDATION**

---

## 1. Core Positioning Statement

> **"Discover, assess, and govern AI coding assistants, MCP servers, and agent integrations across an organization while keeping sensitive data local."**

---

## 2. Verified Technical Differentiators (Shipped Today in `v1.2.0`)

1. **Truly Offline-First by Default (Zero Mandatory Cloud API or Token):**
   - Unlike **Snyk Agent Scan** (which depends on Snyk's cloud API for core threat analysis) or **Microsoft Agent 365 / Cisco AI Defense SaaS** (cloud control planes), VetLock performs full MCP config discovery, skill/companion-script scanning, cryptographic pinning, cross-IDE policy compilation, offline guard hook evaluation, and fleet inventory collection with **zero network calls and zero API keys**.
2. **Unified Cross-IDE Governance Compiler + Local Offline Hooks:**
   - Compiles one canonical `vetlock.yaml` into native validated managed settings for **Claude Code, GitHub Copilot, and Cursor**, transparently reporting unsupported controls (`--strict` fail-closed), AND pairs it with offline pre-tool hooks (`vetlock guard`) across **Claude Code, Cursor, OpenAI Codex, and GitHub Copilot**.
   - Neither Snyk, Cisco, Microsoft, nor MCP gateways combine cross-IDE native managed config compilation + offline local hooks + cryptographic skill pinning in one lightweight Apache-2.0 CLI.
3. **Zero-Source-Code Fleet Inventory + Clean-Room MDM Ingestion:**
   - `vetlock inventory collect` inventories 9 AI coding clients, plugins, static VS Code extensions, stdio binary SHA-256/signatures, and skill digests across local users while exporting **zero source code, prompt text, or secret values** — signed with HMAC-SHA256 and paired with read-only macOS/Windows MDM ingestion.
4. **Honest Evidence & Fail-Closed Engineering Credibility:**
   - Explicit incomplete-scan exit code (`3`), typed failure codes (`VL_E001`–`VL_E009`), honest `UNRATED` Grade `U` Observatory scores, honest `unmeasured_rules` sandbox reporting, centralized secret redaction across every sink, and full Windows long-path + WDAC (`python -m vetlock`) support.

---

## 3. Where VetLock Is NOT Differentiated (Do Not Compete Head-On Here)

- **Do NOT compete as a generic multi-cloud LLM red-teaming suite** (Cisco AI Defense / Palo Alto Prisma AIRS dominate large multi-cloud enterprises).
- **Do NOT compete on proprietary cloud threat-intel scale yet** (Snyk has a dedicated threat research org and massive cloud telemetry; VetLock wins on local deterministic integrity, offline privacy, and cross-IDE governance).
- **Do NOT reinvent an enterprise HTTP API gateway** (complement open-source gateways like IBM ContextForge or Docker MCP Gateway rather than replacing them).

---

## 4. Complementary "Better Together" Narrative

VetLock fits naturally **alongside** existing enterprise stacks:
- **With MCP Gateways:** Gateways secure *approved remote MCP traffic*; VetLock discovers and blocks *unrouted Shadow MCP servers and malicious `SKILL.md` bundles* on developer laptops and in Git repos.
- **With GitHub Advanced Security / Code Scanning:** VetLock outputs native SARIF 2.1.0 with built-in remediation (`help.text`) and deterministic fingerprints directly into existing PR security workflows.
- **With Existing MDM (Jamf / Intune / GPO):** VetLock generates clean-room templates and reads native OS MDM settings without requiring a heavy kernel endpoint agent.
