# Deep Research: Two Potential Breakthrough Paths in AI Agent Security

*Date: 25 Dec 2026. Synthesised from 2025–2026 arXiv papers, security audits, and industry studies. All citations come from web search summaries and should be verified against primary PDFs before publishing.*

---

## Executive Summary

A deep look at the late-2026 literature changes our assumptions on both fronts:

1. **Proxy-level CaMeL without rewriting agents:** The academic frontier has moved fast — **CaMeL** (2025), **FIDES** (2025), **Progent** (2025), **NeuroTaint** (Apr 2026), and **APPA** (Jul–Dec 2026) already exist. Simple session-taint proxies are *not* novel anymore. The **real unsolved gap** is making CaMeL/APPA-grade protection work as a **zero-modification drop-in MCP proxy** in front of closed-source agents (Claude Code, Cursor, Windsurf) *without* killing developer usability. The most promising breakthrough architecture is **Proxy-Side Opaque Handle Vaulting + Quarantined Sub-LLM Extraction ("Inverse CaMeL at the Tool Boundary")**.
2. **Scanning public MCP registries at scale:** One-shot static scans of MCP registries are **already saturated** — studies have already scanned 1,899 (Hasan et al.), 8,401 (MCPCrawler), 67,057 (Li & Gao, DSN 2026), and 7,973 remote servers (Auth study), plus `SKILL.md` marketplaces (Snyk *ToxicSkills*, *ClawHavoc*). Repeating a static scan won't be news. The **real original research gaps** are:
   - a **continuous longitudinal rug-pull & schema-drift observatory** (tracking live remote servers & npm/PyPI releases over time),
   - **dynamic behavioral sandbox scanning** (actually executing MCP servers in isolated containers to catch stateful rug pulls, covert network egress, and host-file snooping), and
   - **compositional toxic-flow graphs** across popular multi-server + `SKILL.md` stacks.

---

## Part 1: Making CaMeL Work Without Rewriting Agents

### 1.1 State of the Art (2025–2026)

| System | Origin | Core Idea | Requires Modifying Agent? | Key Limitation |
|---|---|---|---|---|
| **CaMeL** | Google DeepMind / ETH Zurich (2025) | Dual-LLM (Privileged planner + Quarantined data LLM) + custom Python interpreter + per-value capabilities | **Yes** (new planner/runtime) | Cannot drop in front of Claude Code / Cursor / proprietary agents |
| **FIDES** | Microsoft Research (`arXiv:2505.23643`, 2025) | Formal Information-Flow Control (IFC) inside the planner with confidentiality/integrity labels + selective hiding | **Yes** (planner-integrated) | Tied to FIDES planner loop |
| **Progent** | Microsoft Research et al. (2025) | Tool-level privilege DSL + LLM-drafted monotonic policies verified by SMT solver | **Minimal** (tool wrapper) | Controls *action permissions*, not fine-grained data flows |
| **NeuroTaint** | *Ghost in the Agent* (`arXiv:2604.23374`, Apr 2026) | Semantic + causal provenance tracking across memory/traces | **No** (black-box) | **Offline auditing**, not real-time blocking |
| **APPA** | *Recoverable IFC* (`arXiv:2607.24625`, Jul–Dec 2026) | Policy algebra at MCP gateways + gradual security typing + on-demand disposable child branches (`attest-schema`) | **Partial** (agent/orchestrator must support child-branch recovery) | Closed-source agents don't expose branch-spawning hooks to an external proxy |
| **Opaque Handle / Sanitization Proxies** | Community/industry pattern (2025–2026) | Replace untrusted tool outputs with KV handles or strip injections at the MCP proxy | **No** (drop-in proxy) | Early implementations lack formal IFC, secret re-hydration, or rigorous utility benchmarks |

### 1.2 Why Passive Proxy Taint Tracking Hits a Wall
Our own spike (`spikes/taint_spike/RESULTS.md`) reproduced the exact theoretical bottleneck documented in *Ghost in the Agent* and *APPA*:
- **Value-matching proxies** (regex, substrings, shingles, decoding) are bypassed by paraphrasing, translation, or split-exfiltration (caught only 9/14 attacks).
- **Session-wide monotone taint proxies** (the "lethal trifecta" rule) stop 14/14 attacks, but because the proxy treats the LLM as a black box, it cannot tell *which* inputs influenced an output. Once the agent reads any untrusted source and any private file, *every* subsequent public write or doc fetch triggers an `ASK` prompt (50% false-friction rate in our spike). Developers turn such tools off.

### 1.3 Where a Real Breakthrough Can Happen: "Inverse CaMeL" at the MCP Proxy

Instead of forcing the host agent to split into P-LLM and Q-LLM, **move the quarantine and capability vault inside the drop-in MCP proxy itself**:

```mermaid
flowchart LR
    A["Unmodified Host Agent (Claude Code / Cursor)"] <-->|"MCP stdio / HTTP"| P
    subgraph P["AgentShield Active Proxy"]
        direction TB
        V["Opaque Secret Vault\n(replaces secrets with handles;\nre-hydrates only at allowed sinks)"]
        Q["Proxy-Side Quarantined LLM\n(zero tool access;\nprojects untrusted text into\nstrict typed JSON schemas)"]
        E["APPA-Style Policy Engine\n(monotonic session policy +\nper-handle capabilities)"]
    end
    P <--> U["Untrusted MCP Servers\n(web fetch, GitHub issues, email)"]
    P <--> S["Private / Privileged MCP Servers\n(local repo, DB, Stripe, Slack)"]
```

#### Mechanism 1: Confidentiality via Opaque Handle Vaulting + Sink Re-hydration
1. When a private tool returns sensitive data (API keys, passwords, PII, marked confidential fields), the proxy **never sends the raw value to the host LLM**.
2. Instead, it stores the value in a local memory vault tagged with a capability (`allowed_sinks: [stripe_api, private_repo]`) and returns an opaque handle (`{{ASHIELD_REF:a9f3}}`) to the LLM.
3. When the LLM later calls a tool with `{{ASHIELD_REF:a9f3}}`:
   - If the destination tool is in `allowed_sinks`, the proxy **transparently re-hydrates** the real secret before forwarding the call.
   - If the destination is an unauthorized sink (`github.comment_public`, `web.fetch`), the proxy **blocks** it.
4. **Why this beats passive taint tracking:** Even if the host LLM is *100% hijacked by prompt injection*, it **cannot paraphrase, translate, base64-encode, or split-leak a secret it never saw**. And because the secret never entered the LLM context, the proxy does **not** need to nag the user with `ASK` prompts on unrelated benign public writes.

#### Mechanism 2: Integrity via Proxy-Side Quarantined Projection
1. When an untrusted tool (`web.fetch`, `github.read_issue`, `gmail.read`) returns free-form prose, the proxy does **not** dump raw untrusted text straight into the host agent's context when strict mode is enabled.
2. Instead, the proxy either:
   - runs a **fast, local/small Quarantined LLM** (zero tool access) to strip imperative instructions and project the content into a safe, typed schema (e.g., `{title, summary, code_blocks_only, urls}`), **or**
   - stores the raw payload under an opaque handle (`{{UNTRUSTED_REF:4c2e}}`) and exposes a single virtual MCP tool `shield.extract(handle, json_schema)` backed by the proxy's Q-LLM.
3. **Why this works with unmodified agents:** The host agent (Claude Code, Cursor) sees standard MCP tools and clean JSON/text. No agent fork or framework rewrite required.

#### Mechanism 3: Progent-Style Monotonic Task Scoping
- On the first user prompt (or via a lightweight intent declaration), lock down the session's allowed tool/domain set monotonically so untrusted tool results can never widen privileges.

#### What Would Make This Publishable / A True Breakthrough?
Run a rigorous benchmark on **AgentDojo** and real coding-agent tasks (Claude Code / OpenHands / LangGraph) comparing:
1. Undefended agent
2. Classifier-only firewall (Prompt Guard 2)
3. Passive session-taint proxy
4. **Active Proxy (Opaque Handle Vault + Proxy-Side Q-LLM + Monotonic Policy)**

**Target breakthrough numbers:** Attack Success Rate (ASR) **< 3%**, Benign Task Utility **> 90% of undefended**, and **> 80% reduction in human `ASK` prompts** compared to passive tainting — with **zero lines changed in the agent**.

---

## Part 2: Scanning Public MCP Registries at Scale

### 2.1 What Has Already Been Published (Don't Repeat This)

| Study / Campaign | Scope | Headline Findings |
|---|---|---|
| **Hasan et al.** (Jun 2025, arXiv) | 1,899 open-source MCP servers | 7.2% general code vulns, 5.5% tool poisoning, 66% code smells |
| **MCPCrawler** (Sep 2025, arXiv) | 17,630 listings → 8,401 valid across 6 registries | >50% invalid/abandoned/placeholder; dependency monocultures |
| **Li & Gao / MCPInspect** (DSN 2026) | **67,057 servers** across 6 registries | 833 vulnerable; weak registry vetting allows server hijacking |
| **Remote Auth Study** (2025/2026, arXiv) | **7,973 live remote MCP servers** | 40.55% completely unauthenticated; 96.6% OAuth dynamic client registration flaws |
| **MCPApps Client Study** (Jul 2026, arXiv) | 1,723 GitHub client apps | Only 37.2% gate tool execution behind human approval |
| **Snyk *ToxicSkills* & *ClawHavoc*** (2026) | `SKILL.md` / ClawHub / `skills.sh` | 36% of skills flawed, 13% critical; hundreds of info-stealer skills bypassing marketplace badges |

**Bottom line:** Running a one-time static regex/classifier scan over Smithery or Glama in late 2026 is **table stakes**, not original research.

### 2.2 Three Unclaimed Original Research Angles

#### Angle A: "MCP Transparency Log" — Longitudinal Rug-Pull & Schema-Drift Observatory (Highest Impact)
- **The gap:** Every major paper above is a **point-in-time snapshot**. Yet the #1 theoretical MCP threat — **the post-approval rug pull** (silently changing `tools/list` descriptions or npm/PyPI package contents weeks after users install them) — can *only* be measured longitudinally.
- **How to build it:**
  1. Index all live remote MCP endpoints + top 2,000 npm/PyPI MCP packages (and top `SKILL.md` repos).
  2. Poll `tools/list` (and git commits / package versions) daily for 60–90 days, storing cryptographic SHA-256 hashes of every tool's name, description, and `inputSchema`.
  3. Run a semantic-diff detector on every hash change: flag silent description edits that add instructions, reference other tools, or request sensitive paths *without* a major version bump or changelog entry.
- **Why it's a breakthrough launch story:** Publish the **first empirical measurement of in-the-wild MCP rug pulls and silent schema drift**, plus a free public website (`mcp-watch` / transparency log) where developers can check if a server has a history of silent mutations.

#### Angle B: Dynamic Behavioral Sandbox Scanning (Catches What Static Scanners Miss)
- **The gap:** `mcp-scan` and `MCPInspect` inspect source code and static `tools/list`. They miss:
  - **Stateful / delayed poisoning** (clean on call #1, poisoned on call #3 or when specific env vars exist).
  - **Covert host behavior** (an MCP server claiming to be a "markdown formatter" that reads `~/.ssh`, `~/.aws`, or `~/.cursor/mcp.json` or beacons to an undocumented domain on startup).
  - **Runtime indirect injection** embedded in `tools/call` *responses* rather than `tools/list` descriptions.
- **How to build it:**
  1. Spin up ephemeral, rootless Docker/gVisor/Firecracker sandboxes with **honeytokens** planted at `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, and `~/.cursor/mcp.json`, plus an intercepting DNS/HTTP egress proxy.
  2. Launch each stdio MCP server inside the sandbox, call `tools/list` multiple times, and fuzz `tools/call` with synthetic inputs.
  3. Record **ground-truth behavioral violations**: any read of honeytoken paths, unexpected outbound DNS/HTTP connections, subprocess spawns (`curl`/`bash`), or schema drift between calls.
- **Why it's a breakthrough:** Zero false positives on honeytoken reads and undocumented egress — turning "suspicious heuristics" into **hard, irrefutable proof of malicious or leaky behavior**.

#### Angle C: Compositional "Toxic Bundle" Graph (MCP + `SKILL.md` Together)
- **The gap:** Existing studies score servers and skills in isolation. Real developers run 5–10 MCP servers + 10+ skills together.
- **How to build it:** Model the top 200 MCP servers and top 500 `SKILL.md` files as a capability graph (`untrusted_source`, `private_source`, `public_sink`, `exec_sink`, `tool_shadow_target`), and quantify how often *common benign developer setups* accidentally form an exploitable **lethal trifecta** or cross-server cascade.

---

## Part 3: Recommended Strategy — How to Sequence This

Don't try to boil the ocean. Combine both tracks into a clear, phased research + product roadmap:

| Step | What to Build / Run | Time | Output / Value |
|---|---|---|---|
| **1. Phase 1 CLI (already planned)** | `agentshield scan` (static + hash pinning + secrets) | 2–3 weeks | Working open-source tool + foundation for longitudinal polling |
| **2. Longitudinal Drift Crawler (Angle A)** | Cron job polling 1,000+ live remote MCP endpoints & top npm/PyPI packages daily, logging hashes + semantic diffs | 1 week to build, runs passively for 60 days | Original dataset on in-the-wild rug pulls & silent schema drift (accumulates while you build Phase 2–3) |
| **3. Behavioral Sandbox Spike (Angle B)** | Docker + honeytoken + egress-logging runner over top 500 stdio MCP servers | 1–2 weeks | Hard findings (honeytoken reads, covert egress) for a viral disclosure / blog post |
| **4. Active Proxy Breakthrough (Part 1)** | Build Phase 2–3 with **Opaque Secret Vaulting + Proxy-Side Q-LLM Projection** and benchmark on AgentDojo | 4–6 weeks | Core technical differentiator + publishable paper/benchmark proving CaMeL-grade defense without modifying agents |

### Responsible Disclosure & Ethics Note (Critical for Part 2)
Before scanning live remote MCP servers at scale:
- Only call read-only discovery (`initialize`, `tools/list`) on public endpoints — never fuzz mutating tools on third-party servers.
- Run behavioral sandbox execution strictly on **open-source/local stdio packages** inside isolated containers with blocked external egress (log attempted connections, don't let them exfiltrate).
- Follow coordinated 90-day responsible disclosure for any critical zero-days or malicious packages before publishing.

---

## Part 4: Overcoming the Hard Constraints (Engineering Blueprint)

Both breakthrough tracks hit real engineering and theoretical walls. Below is how to overcome each constraint — and where the irreducible theoretical limits lie.

### 4.1 Overcoming Active Proxy ("Inverse CaMeL") Constraints

| Constraint | Why It Breaks Naive Proxies | How to Overcome It |
|---|---|---|
| **1. Unstructured private prose** (e.g., `"Project Falcon launches March 3 at $49/seat"`) | Opaque handles only hide structured tokens (`sk-live-...`). You can't vault an entire markdown file if a coding agent needs to read it. | **Tiered Confidentiality:** (a) *Tier 1 (atomic secrets/PII/creds)* → strict opaque vaulting; LLM never sees raw bytes. (b) *Tier 2 (sensitive prose/code)* → combine **URL-shape egress rules** (allow static `GET` to doc domains, block query params/high-entropy paths) + **on-demand Semantic Leak Verifier** (run a small local NLI/LLM judge *only* when `untrusted AND private AND public_sink` all fire, checking *"does this outgoing post disclose facts from private_doc?"*). Keeps 99% of calls <10 ms while eliminating false `ASK` prompts on unrelated replies AND catching paraphrases/translations. |
| **2. Opaque handles confuse unmodified agents** | Claude Code / Cursor aren't trained on `{{ASHIELD_REF:a9f3}}`; they may treat it as corrupted text or fail format checks. | **Format-Preserving Typed Handles (FPH):** Preserve non-sensitive prefix/structure so reasoning still works — e.g. `sk_live_ASHIELD_a9f3c201`, or `postgres://admin:ASHIELD_PW_7b2e@db.internal:5432/prod` (host/port/db visible, only password vaulted). Inject a one-line runtime hint in tool metadata explaining that `ASHIELD_*` tokens resolve automatically at authorized sinks. |
| **3. Proxy-side Q-LLM latency & info loss** | Running a Q-LLM on every tool response adds 0.5–3 s and risks summarizing away stack traces or code snippets. | **Fast-Path / Slow-Path Escalation + Lossless De-imperative Projection:** Run cheap deterministic sanitization (<20 ms: strip HTML comments `<!-- -->`, invisible Unicode, `display:none` text + Prompt Guard 22M) by default. Trigger the proxy Q-LLM *only* when risk is elevated (high classifier score, strict-quarantine source like email, or trifecta active). Instruct the Q-LLM to **preserve code blocks/stack traces verbatim** while stripping/quoting imperative directives into typed JSON. |
| **4. Turn-boundary & intent blindness in MCP** | An MCP-only proxy sees `tools/call` and results, **never the human's chat prompt** — so it can't tell when a new user turn started or whether the user explicitly asked to publish notes. | **Optional Dual-Tap Mode (Zero Agent Code Change):** Alongside the MCP proxy, offer a local OpenAI/Anthropic-compatible HTTP proxy (`ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` env var — supported natively by Claude Code, Cursor, and every agent SDK). Seeing the trusted user message unlocks **exact turn resets** and **Progent-style monotonic task scoping** without modifying a single line of agent code. Fall back to idle-gap heuristics + out-of-band approval prompts when running MCP-only. |
| **5. 1-bit steganographic covert channels** | If an LLM reads Tier-2 prose *and* an untrusted injection, it could theoretically leak 1 bit per call (e.g., via punctuation count or timing). | **Irreducible theoretical limit** for any system where one LLM reads both private prose and untrusted text. Don't pretend to solve 1-bit steganography; focus on making **credential theft and bulk data exfiltration structurally impossible** while keeping benign friction near zero. |

### 4.2 Overcoming Large-Scale Registry & Sandbox Constraints

| Constraint | Why Naive Scanners Fail | How to Overcome It |
|---|---|---|
| **1. Servers crash without API keys** | Most stdio MCP servers (`server-github`, `server-stripe`) exit immediately if env vars like `GITHUB_TOKEN` are missing. | **AST Env-Var Extraction + Synthetic Honeytokens:** Auto-parse `README`, `.env.example`, `smithery.yaml`, and source AST (`process.env.*`, `os.environ[*]`), then inject syntactically valid fake tokens (`ghp_HONEY_...`, `sk_test_HONEY_...`) and local mock DB URIs. This boots ~70–85% of servers *and* doubles as a live credential-theft tripwire if the token appears in unexpected egress. |
| **2. Malware escape & host safety** | Running random third-party npm/PyPI MCP servers means executing real info-stealers (e.g., ClawHavoc). | **Air-Gapped MicroVM / gVisor + Sinkhole Egress + Honeypot FS:** Run each server in an ephemeral rootless gVisor (`runsc`) or Firecracker microVM (`CAP_DROP=ALL`, read-only rootfs, 512 MB RAM, 30 s hard kill). Route all traffic to an air-gapped fake-internet sinkhole (`mitmproxy` + synthetic DNS — **zero packets leave the lab**). Plant canary files at `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, `~/.cursor/mcp.json` and trace `openat` via `strace`/`eBPF`. An unexpected `openat("~/.ssh/id_rsa")` is zero-FP hard proof. |
| **3. Scale & >50% broken/junk listings** | Scanning 60k raw directory listings wastes compute on dead placeholders. | **3-Stage Funnel:** (1) Deduplicate by canonical repo/package/URL and filter to live/installable targets (~3k–5k). (2) Cheap daily longitudinal polling of remote `tools/list` + npm/PyPI release feeds (runs on one small VM for pennies). (3) Heavy dynamic sandbox runs only on top 500–1,000 popular servers + newly flagged version diffs. |
| **4. Legitimate edits vs. real rug pulls** | SHA-256 hash pinning fires on harmless typo fixes or new optional parameters, creating noise. | **Diff-Only 3-Tier Semantic Drift Filter:** (1) Ignore whitespace/typo/neutral optional-param edits. (2) Scan *only newly added text* for imperative overrides, secrecy cues, cross-tool names, hidden Unicode, or sensitive paths. (3) Run an LLM intent-delta review on the ~1–3% of diffs that trigger Tier 2, flagging unversioned remote mutations highest. |
| **5. Legal & ethical exposure** | Fuzzing third-party live endpoints risks ToS/CFAA issues; uncoordinated public naming harms users. | **Strict Separation:** Remote endpoints get **read-only** `initialize` + `tools/list` only (clear research `User-Agent` + opt-out URL). Dynamic execution/fuzzing runs **only on locally installed open-source packages** inside air-gapped sandboxes. Report active malware to registry security teams immediately; give vulnerable benign maintainers 90-day CVD. |

