# Customer Discovery Interview Guide (20-Interview Validation Plan)

**Status:** **PREPARED GUIDE — ZERO INTERVIEWS CONDUCTED YET** (Do not contact external prospects without maintainer approval; do not fabricate responses.)

---

## 1. Interview Objectives

Before building the Phase 4 Local Dashboard or Phase 5 Enterprise Control Plane, conduct **20 structured 30-minute discovery interviews** with Staff AppSec engineers, Heads of Security, Platform Engineering leads, and IT/MDM owners to validate:
1. Whether **Shadow MCP & `SKILL.md` governance** is a top-3 security pain today or a "nice-to-have" next year.
2. Which specific VetLock capabilities drive adoption vs. which ones already exist in their Snyk / Cisco / Microsoft stack.
3. Whether **offline-first / self-hosted** is a decisive buying requirement or merely a preference.
4. Which features justify paid **Team / Enterprise** budget vs. staying on free open-source CLI.

---

## 2. Interview Rules (Mom-Test Discipline)

- **Do NOT pitch VetLock for the first 20 minutes.** Ask about past behavior, real incidents, and existing budgets — never *"Would you use X?"*
- **Record exact quotes, tools used, and blockers** in an anonymized notes table after each call.
- **Disconfirming evidence is gold:** Explicitly probe why they might choose Snyk, Microsoft, or internal scripts instead.

---

## 3. Core 30-Minute Question Script

### Part A — Current AI Coding Environment (5 min)
1. Which AI coding tools are your engineers actually using today (Claude Code, Cursor, GitHub Copilot, Codex, Windsurf, Gemini CLI)? How many are officially approved vs. shadow-installed?
2. Walk me through the last time a developer requested or installed a new MCP server or agent skill/rule file. How did security find out?

### Part B — Pain & Incidents (8 min)
3. What specific AI-coding security issue has cost your team the most time or caused the biggest scare in the last 6 months (secret leaks in MCP configs, unvetted stdio packages, prompt injections, compliance questionnaires)?
4. When a customer or auditor asks *"How do you govern AI coding agents and MCP servers?"*, what evidence do you hand them today?
5. What tools have you already tried or evaluated for this (Snyk Agent Scan, Cisco, Microsoft Purview/Defender/Agent 365, MCP gateways, internal scripts)? What fell short?

### Part C — Privacy, Deployment & Workflow Constraints (7 min)
6. Does your security policy allow a CLI scanner to upload local MCP tool schemas, repo skill files, or config metadata to a third-party vendor cloud?
7. If you wanted to enforce an MCP allowlist/denylist across both Cursor and Claude Code today, how would your team roll it out (Git PR checks, Jamf/Intune MDM, or network gateway)?
8. Where do you want alerts and reports to land (GitHub SARIF/PR comments, local UI, Slack, Splunk/Sentinel)?

### Part D — Concept Check & Willingness to Pay (10 min — Demo / Walkthrough Only Here)
9. Show a 3-minute live offline CLI workflow (`vetlock scan`, `vetlock explain`, `vetlock policy compile`, `vetlock inventory collect --json`). Ask: *"Which single part of this would you actually run this week, and which parts feel unnecessary?"*
10. *"If you had centralized fleet inventory, signed policy distribution, SSO/RBAC, and drift alerts self-hosted in your VPC, which budget line would pay for it, and what price range per developer per month feels reasonable vs. too expensive?"*
11. *"Would you be willing to run the free Apache-2.0 CLI on a staging machine next week and give candid feedback?"* (Design partner qualification test.)

---

## 4. Tracking Rubric (Fill Only with Real Interview Evidence)

| Metric | Target | Current Actual |
|---|---:|---:|
| Completed interviews (ICP personas) | `20` | `0` |
| Prospects confirming multi-IDE MCP/skill governance as an active 2027 priority | `>= 12 / 20` | `0` |
| Prospects requiring offline/self-hosted (rejecting cloud-upload scanners) | `>= 10 / 20` | `0` |
| Prospects committing to test open-source CLI in staging | `>= 5` | `0` |
| Prospects indicating budget authority for `\$10–\$30/user/mo` governance | `>= 5` | `0` |
