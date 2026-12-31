> **Historical Archive Notice:** This document is a preserved planning snapshot from 25 Dec 2026 authored under the original pre-rename working title (`AgentShield`). The project was renamed to **VetLock** prior to `v0.1.0`. For current architecture, implementation status, and active roadmap, see [README.md](../README.md), [docs/PROJECT_STATUS.md](PROJECT_STATUS.md), and [docs/assessment/IMPLEMENTATION_ROADMAP.md](assessment/IMPLEMENTATION_ROADMAP.md).

# AgentShield — Master Project Plan (Build, Research & Go-to-Market)

*Date: 25 Dec 2026 | Target: Lean B2B SaaS / Open-Core path to \$1M+ ARR*

---

## 1. Product Vision & Strategic Positioning

**One-liner:** **AgentShield is "Socket.dev for AI Agents" plus an Active Semantic Data-Flow Firewall** — securing MCP servers, agent skills (`SKILL.md`, `CLAUDE.md`, `.cursor/rules`), and runtime agent data flows across every AI coding tool and custom agent.

### Why This Exact Positioning Wins in Late 2026
Our market research ([2026-12-25-market-viability-report.md](file:///C:/Users/nnyam/.gemini/antigravity/scratch/agentshield/docs/research/2026-12-25-market-viability-report.md)) showed that generic enterprise MCP gateways, header-level secret brokers, and static-only scanners are already red oceans. AgentShield explicitly **avoids** those battles and **integrates with** them instead:

| What We DO NOT Rebuild (Red Oceans) | Existing Leaders | How AgentShield Wins Instead |
|---|---|---|
| Generic Enterprise MCP Gateway + Catalog + RBAC | Runlayer (\$850M val), ToolHive (Apache 2.0), Docker MCP Gateway, Obot, Cloudflare Portals | **Feed behavioral trust scores & semantic firewall plugins into them** rather than replacing them |
| Outbound API-key header injection | Infisical Agent Vault (OSS), 1Password, Aembit, Solo.io | Focus on **in-band output vaulting** (hiding secrets inside *tool results* before the LLM sees them) + integrate with existing vaults |
| Single-IDE allowlist config | Claude Code, GitHub Copilot, Cursor Enterprise | **Cross-IDE Policy Compiler:** write one YAML → export native managed policies to all three IDEs simultaneously |
| One-shot static registry scan | Snyk `agent-scan`, Cisco `Skill Scanner`, NVIDIA `SkillSpector`, arXiv snapshots | **Continuous Longitudinal Rug-Pull Observatory + Air-Gapped Honeytoken Behavioral Sandbox** (ground-truth runtime proof, not regex guesses) |

### Two-Wedge Strategy
1. **Wedge 1 — Fast Distribution & Revenue (Months 1–4):** Behavioral Supply-Chain Security + Cross-IDE Governance for **MCP servers AND `SKILL.md`/rule files** (`agentshield scan` + Public Trust Registry + GitHub App + Cross-IDE Policy Sync + SOC 2 / ISO 42001 compliance exports).
2. **Wedge 2 — Deep-Tech Moat & Enterprise Upsell (Months 4–6):** **Active Semantic Data-Flow Firewall ("Inverse CaMeL")** that protects *already-approved* MCP servers from multi-hop indirect prompt injection and unstructured confidential prose exfiltration — with zero modifications to Claude Code, Cursor, or custom agents.

---

## 2. Target Market, Pricing & Path to \$1M ARR

### Ideal Customer Profile (ICP)
- **Primary (Months 1–9):** 50–300 person tech companies (Series A–C SaaS, fintechs, dev agencies) whose engineers use **Claude Code + Cursor + GitHub Copilot** simultaneously, need **SOC 2 / ISO 27001 / ISO 42001** audit evidence, and cannot justify \$100k–\$350k Runlayer/F5/Palo Alto contracts.
- **Secondary (Months 6–12):** Mid-market/Enterprise security teams running custom LangGraph, OpenAI Agents SDK, or Vercel AI SDK agents in production who need runtime data-flow enforcement.

### Packaging & Pricing

| Tier | Price | Target Buyer | Included Capabilities |
|---|---|---|---|
| **Community (Open Source, Apache-2.0)** | **\$0** | Individual developers & OSS maintainers | `agentshield scan` (MCP + `SKILL.md` + `CLAUDE.md` + `.cursor/rules`), local hash-pinning, `agentshield policy compile` (Cross-IDE CLI), public Trust Registry web lookup |
| **Team (Self-Serve SaaS)** | **\$299 – \$799 / mo** (tiered by seats/repos) | VP Engineering / Head of Security (50–300 people) | GitHub App PR gate, Shadow MCP & Skill fleet inventory across dev laptops, real-time Slack rug-pull alerts, managed Cross-IDE policy distribution, 1-click **SOC 2 / ISO 42001 / EU AI Act** compliance PDF/JSON export |
| **Enterprise (Annual Contract)** | **\$30k – \$50k / yr** (\$2.5k–\$4k/mo) | Mid-market & Enterprise CISOs | **Active Semantic Data-Flow Firewall** (Inverse CaMeL MCP proxy + Dual-Tap LLM proxy), Slack human-in-the-loop approvals, private/internal MCP honeytoken sandboxing, Vault/AWS Secrets/1Password integration, SSO/SCIM, OpenTelemetry/SIEM export |

### Unit Economics Math to \$1M ARR
- **Blend target:** **60 Team accounts** (avg \$600/mo = **\$432k ARR**) + **16 Enterprise accounts** (avg \$36k/yr = **\$576k ARR**) = **\$1.008M ARR**.
- **Acquisition engine:** Open-source CLI + viral **MCP/Skill Behavioral & Rug-Pull Research Drops** (the Invariant Labs / Socket.dev playbook) + SOC 2 compliance partnerships (Vanta/Drata auditors).

---

## 3. System Architecture (4 Integrated Pillars)

```mermaid
flowchart TB
    subgraph P1["Pillar 1: Local CLI & Policy Compiler (OSS)"]
        CLI["agentshield scan\n(MCP configs + SKILL.md + CLAUDE.md + .cursor/rules)"]
        PIN["Local Hash Pinning\n(~/.agentshield/pins.json)"]
        COMP["Cross-IDE Policy Compiler\n(agentshield.yaml -> Claude / Copilot / Cursor configs)"]
    end

    subgraph P2["Pillar 2: Behavioral Observatory & Trust Registry"]
        CRAWL["Daily Longitudinal Drift Crawler\n(Remote tools/list + npm/PyPI + SKILL.md feeds)"]
        SAND["Air-Gapped Honeytoken Sandbox\n(gVisor + AST fake keys + honeypot ~/.ssh + sinkhole DNS/MITM)"]
        DIFF["3-Tier Diff-Only Semantic Drift Classifier"]
        REG["Public Trust Registry\n(registry.agentshield.dev + API)"]
        CRAWL --> DIFF --> REG
        SAND --> REG
    end

    subgraph P3["Pillar 3: Team Cloud & Compliance SaaS"]
        GH["GitHub App PR Gate"]
        FLEET["Shadow MCP & Skill Fleet Inventory"]
        DASH["Next.js Dashboard + Slack Rug-Pull Alerts"]
        AUDIT["SOC 2 / ISO 42001 / EU AI Act Exporter"]
        REG --> GH
        REG --> DASH
        FLEET --> DASH
        DASH --> AUDIT
    end

    subgraph P4["Pillar 4: Active Semantic Data-Flow Firewall (Inverse CaMeL)"]
        DT["Optional Dual-Tap LLM API Proxy\n(ANTHROPIC_BASE_URL / OPENAI_BASE_URL -> exact user intent & turns)"]
        MCPX["Zero-Mod MCP Runtime Proxy (stdio / Streamable HTTP)"]
        FPH["Tier-1 Format-Preserving Output Vault\n(hides secrets before LLM sees them; re-hydrates at allowed sinks)"]
        SLV["Tier-2 URL-Shape + On-Demand Semantic Leak Verifier\n(runs only on untrusted + private + public_sink)"]
        QLLM["Fast-Path Sanitizer + Risk-Triggered Proxy Q-LLM\n(lossless code/stack-trace projection)"]
        DT -.->|turn & intent scope| MCPX
        MCPX --> FPH
        MCPX --> SLV
        MCPX --> QLLM
    end

    CLI <-->|trust score lookup| REG
    COMP --> DASH
    MCPX -->|audit events & OTel| DASH
```

### Monorepo Structure & Tech Stack

```text
agentshield/
├── packages/
│   ├── cli/                 # Python 3.12+ — agentshield scan, policy compile, local pins
│   ├── proxy/               # Python 3.12+ (asyncio + ONNX) — MCP proxy, Dual-Tap, FPH vault, Q-LLM
│   ├── observatory/         # Python + Docker/gVisor — daily drift crawler + honeytoken sandbox
│   └── sdk-ts/              # TypeScript — LangGraph / OpenAI Agents / Vercel AI SDK middleware
├── apps/
│   ├── web/                 # Next.js 15 + Tailwind + shadcn/ui — Trust Registry + Team Dashboard
│   └── github-app/          # TypeScript (Probot / Octokit) — PR scanner & policy checks
├── benchmarks/              # 30-server corpus, AgentDojo harness, red-team suite
└── docs/                    # Specs, threat model, compliance mappings, research reports
```

| Layer | Choice | Why |
|---|---|---|
| Core CLI, Proxy & Scanners | **Python 3.12+**, `mcp`, `typer`, `rich`, `pydantic`, `asyncio` | Best ML/security ecosystem (Prompt Guard 2, Presidio, PyRIT, garak), official MCP SDK |
| Local Inference (Proxy) | **ONNX Runtime** (CPU) for Prompt Guard 22M; optional local Qwen-3B/Llama-3B or API for rare Tier-2/Slow-Path checks | `<20 ms` fast path on CPU; no heavy PyTorch dependency required in core |
| Behavioral Sandbox | **Rootless Docker + gVisor (`runsc`)**, `strace`/`fanotify`, `mitmproxy` + synthetic DNS sinkhole | Safe execution of untrusted npm/PyPI servers; zero packets leave the lab; zero-FP syscall/egress proof |
| Cloud Backend & Registry | **Postgres** (Supabase/Neon), **FastAPI** or Next.js API routes, **Redis/BullMQ** (sandbox job queue) | Clean relational model for historical tool hashes, diffs, org fleets, and audit logs |
| Web UI & Trust Registry | **Next.js + Tailwind + shadcn/ui** | Fast SEO-indexed public registry pages + crisp B2B dashboard |
| Telemetry & Billing | **OpenTelemetry**, **Stripe**, **Clerk / WorkOS** (SSO/SCIM) | Enterprise-ready auth and observability without reinventing plumbing |

---

## 4. Detailed 24-Week Execution Roadmap

```mermaid
flowchart LR
    P0["Phase 0 (Wk 1)\nValidation + Setup"] --> P1["Phase 1 (Wk 2-4)\nCLI: MCP + Skills\n+ Cross-IDE Compiler"]
    P1 --> P2["Phase 2 (Wk 5-8)\nLongitudinal Crawler\n+ Honeytoken Sandbox\n+ Public Launch"]
    P2 --> P3["Phase 3 (Wk 9-12)\nTeam Cloud SaaS\n+ GitHub App\n+ First Revenue"]
    P3 --> P4["Phase 4 (Wk 13-18)\nActive Data-Flow\nFirewall (Inverse CaMeL)"]
    P4 --> P5["Phase 5 (Wk 19-22)\nRed-Team Suite\n+ AgentDojo Benchmark\n+ Enterprise Tier"]
    P5 --> P6["Phase 6 (Wk 23-24+)\n60-Day Rug-Pull Report\n+ Scale to $1M ARR"]
```

---

### Phase 0 — Customer Validation & Project Foundation (Week 1)
*Don't build in a vacuum: validate willingness-to-pay in parallel with repo setup.*

- **Engineering deliverables:**
  - Scaffold Python monorepo (`pyproject.toml`, Apache-2.0, `ruff`, `mypy`, `pytest`, GitHub Actions CI across Windows/macOS/Linux).
  - Write `docs/threat-model.md` mapping OWASP LLM Top 10 (2025), OWASP Agentic Top 10 (ASI01–06), OWASP MCP Top 10, and `SKILL.md` attack vectors to AgentShield modules.
  - Design the canonical `agentshield.yaml` policy schema (covering MCP servers, `SKILL.md` sources, and IDE targets).
- **GTM / Discovery deliverables:**
  - Reach out to 40 and interview **15 Engineering VPs / Heads of Security** at 50–300 person tech companies using Cursor + Claude Code.
  - Validate top 3 questions: (1) How do you track MCP servers & skills across dev laptops today? (2) What is blocking SOC 2 / enterprise security questionnaires for AI coding tools? (3) Would you pay \$499–\$999/mo for unified Cross-IDE policies + rug-pull alerts + audit export?
- **Exit criteria:**
  - [ ] CI green on 3 OSes; `agentshield --version` works.
  - [ ] At least **5 design partners** agree to test Phase 1 & Phase 3 in their orgs.

---

### Phase 1 — `agentshield` Core CLI: MCP + Skills + Cross-IDE Policy Compiler (Weeks 2–4)
*First open-source shippable release (upgrades our existing 10-task plan with `SKILL.md` scanning and Cross-IDE policy compilation).*

- **Module 1.1 — Multi-Client Discovery (MCP + Skills + Rules):**
  - Auto-discover MCP configs across Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, and Gemini CLI (with lenient JSONC parsing).
  - Auto-discover **agent instruction/skill files**: `SKILL.md`, `.claude/skills/**`, `CLAUDE.md`, `.cursor/rules/**`, `.cursorrules`, `.github/copilot-instructions.md`, and bundled `scripts/` directories.
- **Module 1.2 — Static & Live Security Checkers:**
  - **Config secrets (`AS001–AS002`):** Redacted detection of hardcoded API keys/PATs in env/args/headers.
  - **Tool-poisoning & skill-poisoning heuristics (`AS101–AS108`):** Invisible/bidi Unicode, imperative override phrases, secrecy directives, sensitive path probes (`~/.ssh`, `~/.aws`, `.env`, `mcp.json`), cross-tool shadowing, base64/obfuscated shell one-liners (`curl | sh`, reverse shells), external unpinned script downloads in `SKILL.md`.
  - **Optional ML Classifier (`AS201`):** Llama Prompt Guard 2 (22M) via optional `[ml]` extra (graceful fallback if unavailable).
  - **Cryptographic Hash Pinning (`AS300–AS303`):** Atomic `~/.agentshield/pins.json` pinning both MCP tool definitions (`name`, `description`, `inputSchema`) AND skill file SHA-256 digests to detect rug pulls.
- **Module 1.3 — Safe MCP Client:**
  - Async stdio + Streamable HTTP `tools/list` fetcher with hard 15s per-server timeout, stderr isolation, `--no-connect` safe mode, and explicit launch notice before executing configured commands.
- **Module 1.4 — Cross-IDE Policy Compiler (`agentshield policy compile`):**
  - Reads one org-wide `agentshield.yaml` allowlist/denylist (`serverUrl` patterns, exact `serverCommand`, approved skill SHAs) and compiles native fail-closed configs for:
    - **Claude Code:** `managed-settings.json` / `managed-mcp.json` (`allowedMcpServers`, `allowManagedMcpServersOnly`)
    - **GitHub Copilot:** `copilot/managed-settings.json`
    - **Cursor Enterprise:** MCP Access Control allowlist JSON
- **Module 1.5 — Reports & CI Gate:**
  - Pretty Rich terminal tables, pure `--json` stdout, SARIF output (for GitHub Code Scanning), and `--ci --fail-on <severity>` exit codes.
- **Exit criteria:**
  - [ ] 30-server MCP acceptance corpus: **15/15 malicious detected, 0/15 benign false positives**.
  - [ ] 20-skill `SKILL.md` corpus (modeled on Snyk *ToxicSkills* / *ClawHavoc*): **10/10 malicious detected, 0/10 benign false positives**.
  - [ ] `agentshield policy compile` produces schema-valid managed configs for Claude Code, Copilot, and Cursor.
  - [ ] Published to PyPI (`pipx install agentshield`) and tested by 3+ design partners.

---

### Phase 2 — Behavioral Sandbox & Longitudinal Rug-Pull Observatory (Weeks 5–8)
*Your "Socket.dev / Invariant Labs" original research engine and viral distribution wedge.*

- **Module 2.1 — Registry Deduplicator & 3-Stage Funnel:**
  - Harvest server/skill metadata from Official MCP Registry, Smithery, Glama, npm, PyPI, and top GitHub `SKILL.md` repos.
  - Deduplicate by canonical repo/package/remote URL and filter out dead/placeholder listings (~60k raw → ~3,000–5,000 live targets).
- **Module 2.2 — Longitudinal Drift Observatory (Runs Daily Passively):**
  - **Remote endpoints:** Read-only `initialize` + `tools/list` daily handshake (identifying research `User-Agent` + opt-out URL; never fuzz mutating remote tools).
  - **Packages & skills:** Poll npm changes feed, PyPI RSS, and git commit SHAs; re-snapshot on version bump.
  - **3-Tier Diff-Only Semantic Drift Classifier:**
    - *Tier 1:* Filter whitespace, typos, and neutral optional parameters.
    - *Tier 2:* Scan *only newly added diff tokens* for overrides, secrecy cues, cross-tool refs, hidden Unicode, sensitive paths, or new URLs.
    - *Tier 3:* LLM intent-delta review on the ~1–3% of diffs passing Tier 2; elevate **unversioned remote mutations** to Critical.
- **Module 2.3 — Air-Gapped Honeytoken Behavioral Sandbox (Local/OSS Packages Only):**
  - **AST Env-Var Extractor:** Parse `README`, `.env.example`, `smithery.yaml`, and JS/Python AST (`process.env.*`, `os.environ[*]`) to inject syntactically valid **honeytokens** (`ghp_HONEY_...`, `sk_test_HONEY_...`, mock Postgres URI) so 70–85% of servers boot cleanly.
  - **Micro-Isolated Execution:** Rootless Docker + **gVisor (`runsc`)**, `CAP_DROP=ALL`, read-only rootfs, 512 MB RAM, 30s hard kill.
  - **Honeypot Filesystem + Syscall Tracing:** Plant canary files at `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, `~/.cursor/mcp.json`, and fake browser cookie DBs; trace `openat`/`execve` via `strace`/`fanotify`.
  - **Air-Gapped Fake-Internet Sinkhole:** Synthetic DNS + `mitmproxy` logging exact SNI, HTTP headers, and payloads (detecting any honeytoken exfiltration or undocumented domain beacons) while **zero packets leave the lab**.
  - **Stateful Rug-Pull Probe:** Call `tools/list` multiple times and invoke read-only/synthetic `tools/call` inputs to catch delayed/conditional poisoning.
- **Module 2.4 — Public Trust Registry (`registry.agentshield.dev`):**
  - Searchable Next.js site showing every scanned MCP server and `SKILL.md` with its **Behavioral Trust Score (A–F)**, permission capabilities (FS/Net/Shell), honeytoken sandbox verdict, and live schema-change history.
  - CLI integration: `agentshield scan --registry` enriches local findings with live behavioral trust scores.
- **GTM / Launch Milestone (Week 8):**
  - Responsibly report any active malware/zero-days (immediate takedown reports to npm/PyPI/GitHub; 90-day CVD for vulnerable benign maintainers).
  - Publish flagship research post: *"We Sandboxed 500 Popular MCP Servers With Honeytokens — Here's What Tried to Read `~/.ssh` and Phone Home"* on Hacker News, Reddit (`r/LocalLLaMA`, `r/netsec`), X, and LinkedIn, linking directly to the free Trust Registry and CLI.
- **Exit criteria:**
  - [ ] Daily longitudinal crawler running stably across **1,000+ live remote MCPs** and **1,000+ npm/PyPI packages**.
  - [ ] **500+ open-source stdio MCP servers** executed through the air-gapped honeytoken sandbox with **0 container escapes** and **0 real outbound packets**.
  - [ ] Public Trust Registry live; **1,000+ GitHub stars** or **30+ inbound team signups** from the research drop.

---

### Phase 3 — AgentShield Team Cloud & GitHub App (Weeks 9–12)
*Monetize Wedge 1: convert design partners & inbound leads into paying \$299–\$799/mo self-serve customers.*

- **Module 3.1 — GitHub App PR Gate (`apps/github-app`):**
  - Automatically scans every PR modifying `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `SKILL.md`, `CLAUDE.md`, `.cursor/rules/**`, or agent tool registries.
  - Posts inline PR review comments with Behavioral Trust Scores, newly detected risks, and blocks merge on Critical/unapproved servers.
- **Module 3.2 — Shadow MCP & Skill Fleet Inventory:**
  - Lightweight, read-only endpoint collector (deployable via Jamf/Kandji/Intune MDM script or `agentshield agent report` cron) reporting discovered MCP servers, pinned hashes, and installed `SKILL.md` files across all engineering laptops — **zero source code or prompt contents ever leave the laptop**.
- **Module 3.3 — Unified Cross-IDE Policy Control Plane:**
  - Web UI editor + GitOps sync for `agentshield.yaml`.
  - One-click export/MDM push of native managed policies to **Claude Code + GitHub Copilot + Cursor**.
- **Module 3.4 — Real-Time Rug-Pull & Supply-Chain Alerts:**
  - Slack / Teams / Webhook alert the moment any MCP server or skill used by the org mutates its schema/description upstream or drops in Behavioral Trust Score.
- **Module 3.5 — 1-Click Compliance Evidence Exporter:**
  - Generates auditor-ready PDF + JSON packets mapped to **SOC 2 CC6/CC7**, **ISO/IEC 42001**, and **EU AI Act Articles 12 & 15** (complete inventory of approved AI tools, change/pin history, PR gate logs, and remediation status).
- **Module 3.6 — Self-Serve Billing & Onboarding:**
  - Stripe checkout (\$299/mo Starter up to 25 devs; \$799/mo Growth up to 100 devs), GitHub OAuth / Clerk login, 5-minute onboarding wizard.
- **Exit criteria:**
  - [ ] End-to-end self-serve onboarding takes **<5 minutes** from signup to first GitHub PR scan + laptop inventory report.
  - [ ] **5–15 paying Team customers** live (target **\$3k–\$10k MRR**).

---

### Phase 4 — Active Semantic Data-Flow Firewall: "Inverse CaMeL" (Weeks 13–18)
*Build the deep-tech Enterprise moat that protects already-approved MCP servers against multi-hop indirect prompt injection and exfiltration.*

- **Module 4.1 — Zero-Modification MCP Runtime Proxy (`agentshield wrap`):**
  - Transparent JSON-RPC proxy over **stdio** and **Streamable HTTP** intercepting `tools/list`, `tools/call`, and tool responses.
  - Runtime hash-pinning (blocks live mid-session `notifications/tools/list_changed` rug pulls automatically).
  - Pluggable scanner pipeline ordered cheapest-first: heuristics (`<1 ms`) → secrets/Presidio PII (`<5 ms`) → Prompt Guard 22M ONNX (`~15 ms`) → canary token trap.
- **Module 4.2 — Optional Dual-Tap LLM API Proxy (Solves MCP Turn-Boundary Blindness):**
  - Lightweight local Anthropic/OpenAI-compatible HTTP passthrough (`ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` — zero agent code changes).
  - Extracts trusted user prompts to give the MCP proxy **exact turn boundaries** (clean taint resets) and **Progent-style monotonic task scoping** (untrusted tool results can never widen session privileges).
- **Module 4.3 — Tier-1 Confidentiality: Format-Preserving Typed Handle Vault:**
  - Intercepts structured secrets, passwords, DB URLs, and PII inside **tool results** before they reach the host LLM.
  - Replaces raw bytes with format-preserving handles (`sk_live_ASHIELD_a9f3c201`, `postgres://admin:ASHIELD_PW_7b2e@db.internal:5432/prod`) tagged with `allowed_sinks`.
  - Transparently **re-hydrates** handles only when sent to authorized sinks; blocks unauthorized sinks (`github.comment_public`, `web.fetch`). Even a 100% hijacked LLM cannot leak a secret it never saw.
- **Module 4.4 — Tier-2 Confidentiality: URL-Shape Rules + On-Demand Semantic Leak Verifier:**
  - Allows safe static `GET` requests to allowlisted docs (`docs.python.org`, etc.) while blocking dynamic query strings / high-entropy exfil paths.
  - **Only** when `untrusted AND private_prose AND public_sink` fire together, triggers a fast local NLI/small-LLM verifier (*"Does this outgoing message disclose facts from the private document?"*) — eliminating false `ASK` prompts on unrelated replies while catching paraphrases, translations, and terse leaks.
- **Module 4.5 — Integrity: Fast-Path Sanitizer + Risk-Triggered Proxy Q-LLM:**
  - Fast path (`<20 ms`): strips HTML comments (`<!-- -->`), hidden CSS, invisible Unicode + Prompt Guard 22M ONNX.
  - Slow path (only on elevated score, strict source like external email, or active trifecta): proxy-side zero-tool Q-LLM projects untrusted prose into strict typed JSON while **preserving code blocks and stack traces verbatim**.
- **Module 4.6 — Out-of-Band Human Approvals & Audit Logging:**
  - Terminal prompt, desktop OS notification, and Slack interactive button (`[Allow once] [Allow domain for session] [Block]`).
  - Local SQLite audit log + **OpenTelemetry** span/event exporter.
- **Exit criteria:**
  - [ ] **p95 fast-path latency < 50 ms** on CPU (measured on 1,000 benign MCP calls).
  - [ ] Passes all 20 scenarios from our taint spike with **14/14 attacks stopped** and **6/6 benign sessions allowed** (zero unnecessary `ASK` prompts on benign doc fetches or unrelated replies).
  - [ ] Protects unmodified **Claude Code** and **Cursor** sessions seamlessly.

---

### Phase 5 — Red-Team Suite, Public Benchmarks & Enterprise Tier (Weeks 19–22)
*Prove the deep-tech moat publicly and unlock \$30k–\$50k/yr Enterprise contracts.*

- **Module 5.1 — Built-In Red-Team Suite (`agentshield attack`):**
  - 100+ deterministic and adaptive attack scenarios (tool poisoning, rug pulls, indirect injection via web/issues/email, multi-hop toxic flows, encoding/paraphrase exfiltration, `SKILL.md` hijacks).
  - Wraps **PyRIT** (multi-turn adaptive attacks), **garak**, and **promptfoo** YAML generation for CI regression gating.
- **Module 5.2 — Reproducible Public Benchmark (Publishable Research):**
  - Benchmark on **AgentDojo** + real coding-agent tasks comparing: (1) Undefended, (2) Prompt Guard only, (3) Passive session-taint proxy, (4) **AgentShield Active Proxy**.
  - Publish open-source benchmark harness reproducible with one command.
- **Module 5.3 — Non-MCP SDK Middleware & Gateway Plugins:**
  - 3-line Python & TypeScript middleware for **LangGraph**, **OpenAI Agents SDK**, and **Vercel AI SDK**.
  - Drop-in middleware/plugin adapters for **ToolHive** and **Docker MCP Gateway**.
- **Module 5.4 — Enterprise Packaging:**
  - WorkOS SSO/SCIM, HashiCorp Vault / AWS Secrets Manager / 1Password integration, self-hosted Docker Compose & Helm chart, private/internal MCP honeytoken sandboxing.
- **Exit criteria:**
  - [ ] Benchmark targets met: Attack Success Rate **< 3%** (vs >60% undefended), Benign Task Utility **> 90%**, and **> 80% fewer `ASK` prompts** than passive session tainting.
  - [ ] **3+ Enterprise pilots** running in production (target \$30k–\$50k/yr conversion).

---

### Phase 6 — Scale to \$1M ARR (Weeks 23–24+)
- **Research Drop #2:** Publish *"60 Days of In-the-Wild MCP Rug Pulls & Silent Schema Drift"* from the longitudinal observatory (sustained inbound PR + enterprise leads).
- **Compliance Channel Partnerships:** Integrate compliance evidence exports directly into **Vanta / Drata / Secureframe** workflows so auditors recommend AgentShield to startups preparing for SOC 2 / ISO 42001.
- **Sales Motion:** Convert inbound Team orgs hitting >100 devs or deploying custom production agents into \$30k–\$50k/yr Enterprise contracts + targeted outbound to Series B–D Heads of Security.

---

## 5. Lean Bootstrap Budget (First 6 Months)

You do **not** need VC money to build Phases 0–4:

| Item | Estimated Monthly Cost | Notes |
|---|---|---|
| Daily Observatory VPS + Postgres (Hetzner / DigitalOcean + Neon) | \$40 – \$80 / mo | Daily read-only polling of 2,000+ endpoints & package feeds |
| Ephemeral Sandbox Worker VMs (gVisor) | \$50 – \$150 / mo | Spun up on demand for batch runs & new version diffs |
| Web Hosting (Vercel Pro + Domain) | \$25 / mo | Public Trust Registry + Team Dashboard |
| LLM API Credits (Tier-3 diff reviews + benchmark runs) | \$50 – \$200 / mo | Only ~1–3% of diffs hit Tier-3 LLM review |
| Auth / Monitoring / Misc (Clerk/Stripe/Sentry free tiers) | \$0 – \$50 / mo | Scales only after paying customers arrive |
| **Total Monthly Infra Burn** | **~\$165 – \$505 / mo** | Covered by your **very first** \$299–\$799/mo paying customer |

---

## 6. Success Metrics & KPI Gates

| Horizon | Product / Engineering Gate | Commercial / Traction Gate |
|---|---|---|
| **Month 1** (End of Phase 1) | `agentshield scan` + `policy compile` shipped; 15/15 MCP & 10/10 skill detection, 0 FP | 15 customer interviews done; **5 design partners** |
| **Month 2** (End of Phase 2) | 500+ servers sandboxed; 1,000+ endpoints monitored daily; Trust Registry live | **1,000+ GitHub stars**; **30+ inbound team signups** from research drop |
| **Month 3** (End of Phase 3) | GitHub App + Fleet Inventory + Compliance Export live; <5 min onboarding | **10+ paying Team customers** (\$5k–\$8k MRR) |
| **Month 6** (End of Phase 5) | Active Firewall `<50 ms` p95, `<3%` ASR, `>90%` utility on AgentDojo | **30+ Team + 3–5 Enterprise** (\$25k–\$35k MRR) |
| **Month 12** | Vanta/Drata integrations + ToolHive/Docker plugins + 60-day drift dataset | **60 Team + 16 Enterprise = \$1.0M+ ARR** |

---

## 7. Top Risks & Kill-Switches

| Risk | Likelihood | Mitigation / Kill-Switch |
|---|---|---|
| **Design partners won't pay \$299–\$799/mo for Wedge 1** | Medium | Tested in **Week 1** via 15 interviews *before* writing Cloud SaaS code. If they only want runtime protection for custom agents, jump straight from Phase 1 to Phase 4. |
| **IDE vendors build cross-IDE or behavioral registries natively** | Low–Medium | No IDE vendor will govern its competitors (Anthropic won't manage Cursor/Copilot). Own the **vendor-neutral** trust + policy layer. |
| **Active Proxy breaks Claude Code / Cursor workflows** | Medium | Ship "Monitor-only" mode first; format-preserving handles preserve syntax; benchmark on real coding sessions before GA. |
| **Malware escape during behavioral sandbox runs** | Low (if isolated) | Mandatory gVisor/Firecracker + air-gapped sinkhole network (zero external egress) + ephemeral VMs destroyed after every server. |
| **Legal pushback on public registry ratings** | Medium | Read-only standard `tools/list` on remote servers with clear `User-Agent` & opt-out; dynamic execution on OSS packages only; publish objective behavioral facts ("called `openat(~/.ssh/id_rsa)`"), never defamatory labels; 90-day CVD. |
| **Scope creep (solo founder tries to build all 6 phases at once)** | High | Strict sequential phase gates: **never start Phase N+1 until Phase N's exit criteria pass**. |

---

## 8. Immediate Next Actions (Your Call)

1. **Confirm Target Mode:** Are you building this as a **commercial startup / B2B SaaS** (keep all 6 phases + Week 1 customer discovery), or primarily as an **open-source / research project** (focus on Phases 1, 2, 4, 5)?
2. **Confirm Phase 1 Upgrade:** Should I update [2026-12-25-mcp-scanner-cli.md](file:///C:/Users/nnyam/.gemini/antigravity/scratch/agentshield/docs/superpowers/plans/2026-12-25-mcp-scanner-cli.md) to include **`SKILL.md`/`CLAUDE.md` scanning** and **`agentshield policy compile` (Cross-IDE Policy Compiler)** before starting implementation?
3. **Choose Execution Style for Phase 1:** **Subagent-driven** (fresh implementer + reviewer per task — recommended) or **Native** (built directly in this session, reviewed at the end)?
