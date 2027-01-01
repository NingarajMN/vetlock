# Ideal Customer Profile (ICP) & Buyer Personas

**Status:** **INITIAL HYPOTHESES — TO BE VALIDATED THROUGH 20 CUSTOMER INTERVIEWS**

---

## 1. Primary Ideal Customer Profile (Beachhead Segment)

| Attribute | Target Beachhead ICP | Rationale |
|---|---|---|
| **Company Size** | **50 – 1,000 software engineers** (Series B–D SaaS, fintech, healthtech, enterprise dev-tools, defense/regulated software) | Large enough to feel real Shadow MCP & compliance pressure; small/agile enough to adopt an open-source CLI + self-hosted governance tool without 12-month Cisco/Microsoft ELA cycles. |
| **AI Coding Tool Footprint** | Multi-IDE environment (**2+ of Claude Code, Cursor, GitHub Copilot, OpenAI Codex, Windsurf**) | Single-IDE Microsoft-only shops default to Microsoft Purview/Defender; multi-IDE teams acutely feel fragmented MCP/skill governance pain. |
| **Privacy & Security Posture** | Strict IP / source-code residency rules (SOC 2, ISO 27001, HIPAA, PCI-DSS, or FinServ security policies banning code/config upload to third-party SaaS scanners) | Directly rewards VetLock's 100% offline-first, zero-telemetry, self-hosted architecture. |
| **Infrastructure Maturity** | Uses GitHub Actions / GitLab CI + Jamf Pro / Kandji / Microsoft Intune for laptop fleet management | Ready to consume SARIF PR gates, compiled IDE policies, and MDM templates immediately. |

---

## 2. Anti-ICP (Who NOT to Chase First)
- **Solo hobbyists / < 10-person startups:** Great open-source community champions, but rarely pay for centralized governance/SSO/RBAC (serve happily for free via Community Edition).
- **10,000+ seat Fortune 100 conglomerates on Day 1:** 9–18 month procurement, mandatory SOC 2 Type II + FedRAMP + custom SAML/SIEM checklists before first dollar; target only after mid-market pilots prove product-market fit.
- **Zero-IDE non-technical organizations:** VetLock specifically secures AI coding environments and developer agent integrations.

---

## 3. Core Personas

### Persona 1: Technical Champion — Staff Security / AppSec / DevSecOps Engineer
- **Pain:** Developers paste unvetted MCP server snippets and `SKILL.md` repos from GitHub/X into Cursor and Claude Code; secrets leak into `.cursor/mcp.json`; CI has no visibility into agent configs.
- **Evaluation Criteria:** Installs in 2 minutes, runs offline with zero tokens, clean SARIF output in GitHub PRs, low false positives, readable Apache-2.0 Python code they can audit themselves.
- **Trigger Event:** Internal security audit flags Shadow MCP usage, or a public MCP rug-pull / poisoned skill incident hits Hacker News.

### Persona 2: Economic Buyer — Head of Security / VP Engineering / CISO (Mid-Market)
- **Pain:** Board / enterprise customers ask *"How are you governing AI coding agents and MCP integrations?"* during enterprise sales security questionnaires and SOC 2 audits.
- **Buying Motivation:** Fast time-to-governance across all IDEs, defensible privacy posture (no source code leaves laptops), predictable self-hosted seat pricing, audit-ready inventory & policy enforcement.

### Persona 3: Operational Stakeholder — IT / Endpoint Engineering Lead (MDM Owner)
- **Pain:** Needs clean Jamf/Intune/GPO deployment artifacts that don't break developers' laptops, don't corrupt existing configs, and survive Windows WDAC & long-path realities.
- **Evaluation Criteria:** Non-destructive hook installs with backups, clean uninstall, zero heavy kernel driver crashes, read-only MDM `PolicyPath` ingestion.
