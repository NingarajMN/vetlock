# VetLock Market Analysis (AI Coding Environment & MCP Security)

**Research Date:** 2027-01-01  
**Epistemic Rule:** Every statement below explicitly distinguishes **[VERIFIED]** public facts (from official vendor docs, public GitHub repos, and market announcements) from **[ASSUMPTION / HYPOTHESIS]** (requiring customer interview validation).

---

## 1. Market Context & Structural Tailwinds

1. **Rapid Enterprise Adoption of Agentic Coding & MCP [VERIFIED]:**
   - The Model Context Protocol (MCP) has become the de facto open standard connecting AI coding assistants (Claude Code, Claude Desktop, Cursor, GitHub Copilot, VS Code, Windsurf, Gemini CLI, OpenAI Codex, OpenCode) to local developer tools and remote APIs.
   - Alongside MCP servers, developers increasingly commit and share executable Markdown instruction packages (`SKILL.md` + companion scripts, `CLAUDE.md`, `AGENTS.md`, `.cursor/rules`).
2. **Consolidation Signals Real Enterprise Demand [VERIFIED]:**
   - **Snyk acquired Invariant Labs**, integrating `mcp-scan` into **Snyk Agent Scan** (`snyk/agent-scan`) and Snyk's commercial AI security platform.
   - **Cisco** launched **Cisco AI Defense** (with MCP supply-chain scanning, catalog/gateway controls, and runtime enforcement) alongside its open-source Apache-2.0 **`cisco-ai-defense/mcp-scanner`**.
   - **Microsoft** aligned **Entra (Agent IDs)**, **Purview (DSPM for AI / DLP)**, **Defender (runtime protection)**, **Global Secure Access MCP Firewall**, and **Agent 365** around enterprise agent & Shadow MCP governance.
   - Open-source MCP gateways (**`agentgateway`**, **IBM ContextForge**, **Docker MCP Gateway**, **LiteLLM Proxy**) and commercial entrants (Palo Alto Prisma AIRS, AWS Bedrock AgentCore Gateway, Akto, Lasso Security, Permit.io) are rapidly forming a distinct **MCP Security & Governance** stack.

---

## 2. Key Market Segments

| Segment | Primary Security Pain | Existing Buyer Behavior |
|---|---|---|
| **Developer Endpoint & Supply Chain ("Shift-Left / Local")** | Developers install untrusted local stdio/HTTP MCP servers & `SKILL.md` bundles carrying credential access, prompt injections, or rug-pull updates | **[VERIFIED]** Open-source scanners (`snyk/agent-scan`, `cisco-ai-defense/mcp-scanner`) exist; **[ASSUMPTION]** privacy-sensitive orgs resist scanners requiring cloud API tokens or sending local tool metadata off-device. |
| **Multi-IDE Policy Governance** | Engineering teams mix Claude Code, Cursor, Codex, and GitHub Copilot simultaneously; each vendor uses different native managed config formats & hook schemas | **[VERIFIED]** Native enterprise controls exist per vendor (Claude Code `managed-settings.json`, Copilot managed settings, Cursor Enterprise permissions), but are siloed per vendor. **[ASSUMPTION]** Cross-IDE unified policy compilation (`vetlock.yaml`) is underserved. |
| **MCP Network Gateways / Runtime Proxies** | Production agents calling backend enterprise APIs need SSO, RBAC, and centralized routing | **[VERIFIED]** Crowded category (IBM ContextForge, `agentgateway`, Docker MCP Gateway, Microsoft Global Secure Access, Cisco AI Defense, AWS AgentCore). |
| **Enterprise Fleet Governance & Compliance** | CISOs need visibility into Shadow MCP across laptops, drift history, and audit evidence without uploading proprietary code | **[VERIFIED]** Large enterprise suites (Snyk Enterprise, Cisco AI Defense, Microsoft Agent 365) bundle this into expensive sales-led platform contracts. **[ASSUMPTION]** Mid-market and regulated self-hosted teams (50–1,000 devs) lack an affordable, offline-first, self-hosted alternative. |

---

## 3. Underserved Customer Needs [HYPOTHESES TO VALIDATE]

1. **Truly Offline-First, Zero-Cloud-Dependency Scanning & Governance:** Regulated enterprises (FinServ, Healthcare, Defense, IP-heavy software) want deep scanning, cryptographic pinning, and guard hooks that run **100% locally without a vendor cloud API token** (`SNYK_TOKEN`, Cisco API key, or external LLM judge).
2. **Vendor-Neutral Multi-IDE Policy Compilation & Enforcement:** Teams running Cursor + Claude Code + Copilot + Codex cannot govern all four with Microsoft Agent 365 or a single IDE's admin console alone.
3. **Transparent, Self-Hosted Pricing for 50–1,000 Seat Engineering Teams:** Incumbents sell MCP governance inside custom-quoted enterprise platform bundles; mid-market security teams need a clean, low-friction path from Apache-2.0 CLI → self-hosted Team/Enterprise control plane.
4. **Honest Evidence Over Black-Box AI Claims:** AppSec teams are skeptical of opaque "AI-powered" scanners; deterministic SHA-256 pinning, reproducible SARIF 2.1.0, explicit incomplete-scan exit codes (`3`), and honest `UNRATED` / `unmeasured_rules` reporting build technical credibility.

---

## 4. Adoption Barriers & Market Risks [HONEST ASSESSMENT]

1. **Incumbent Platform Bundling:** Enterprises already paying for Snyk Enterprise, Cisco Security Cloud, or Microsoft E5 + Defender/Purview may prefer a "good enough" bundled checkbox over onboarding a new standalone vendor.
2. **IDE Vendor Native Convergence:** Anthropic, Cursor, OpenAI, and GitHub may standardize or tighten built-in MCP registries, signed extensions, and admin controls over time, compressing standalone scanner differentiation.
3. **Crowded Open-Source Scanner Landscape:** Both Snyk (`snyk/agent-scan`, Apache-2.0) and Cisco (`cisco-ai-defense/mcp-scanner`, Apache-2.0) offer free Apache-2.0 CLI scanners backed by massive marketing and distribution budgets.
4. **Proof Gaps Today:** VetLock currently has **zero** public PyPI downloads, **zero** design partners, **zero** independent held-out `eval` benchmark samples (`corpus_v2` planned), and unvalidated live enterprise MDM/IDE integrations.
