# AI Security: What to Build and How to Build It

*Research date: 25 Dec 2026. Every source came through web search. Claims marked ⚠️ need checking before you rely on them.*

---

## 1. Summary

**Recommendation:** build **AgentShield**, an open-source **runtime firewall for AI agents and MCP tool calls**. It sits between an agent (Claude Code, Cursor, LangGraph, a custom app) and its tools or MCP servers. It:

1. **Scans** tool definitions before they load (tool poisoning, rug pulls).
2. **Inspects** every prompt, tool call and tool result at runtime (prompt injection, secrets/PII, data exfiltration).
3. **Enforces** least-privilege policies written in YAML ("this agent may read the repo but may never send data to a new domain").
4. **Red-teams itself** with a built-in attack suite, so you can prove it works.

**Why this one:** basic prompt firewalls have become a commodity owned by the big vendors. The **agent/MCP runtime layer** is still open, and it's where most of the new risk is (OWASP Agentic Top 10, MCP Top 10). The most popular open-source scanner pipeline (LLM Guard) has been archived, so there's no well-maintained developer-first option.

---

## 2. The threat landscape (what you're defending against)

### 2.1 OWASP Top 10 for LLM Apps (2025)
| # | Risk | Does AgentShield cover it? |
|---|------|---------------------------|
| LLM01 | Prompt injection (direct + indirect) | ✅ Core |
| LLM02 | Sensitive info disclosure | ✅ DLP scanner |
| LLM03 | Supply chain | ✅ MCP/tool scanning |
| LLM04 | Data & model poisoning | ❌ Out of scope |
| LLM05 | Improper output handling | ✅ Output checks before tool sinks |
| LLM06 | Excessive agency | ✅ Core (policy engine) |
| LLM07 | System prompt leakage | ✅ Canary tokens |
| LLM08 | Vector/embedding weaknesses | 🟡 Later (RAG chunk scanning) |
| LLM09 | Misinformation | ❌ Out of scope |
| LLM10 | Unbounded consumption | ✅ Rate/budget limits |

### 2.2 OWASP Top 10 for Agentic Applications (ASI)
Goal hijack, tool misuse, identity/privilege abuse, agentic supply chain, unexpected code execution, memory/context poisoning, insecure inter-agent comms, cascading failures, human-agent trust exploitation, rogue agents. AgentShield focuses on **ASI01–ASI06**.

### 2.3 MCP-specific attacks
- **Tool poisoning:** hidden instructions in tool descriptions or schemas (first shown by Invariant Labs in 2025).
- **Rug pulls:** a tool definition changes after the user approved it.
- **Tool shadowing / cross-server escalation:** one server's description changes how the agent uses another server's tools.
- **Toxic flows:** untrusted input source → private data tool → public sink (e.g. GitHub issue → private repo read → public PR comment).
- **Indirect injection via tool results:** web pages, emails or issues carrying instructions.
- **Shadow MCP servers and over-broad tokens** on developer machines.

---

## 3. Market and prior art

### 3.1 Consolidation: big vendors bought the prompt firewalls
| Startup | Acquirer |
|---------|----------|
| Lakera (Guard, Gandalf) | Check Point |
| Protect AI (incl. LLM Guard) | Palo Alto Networks (~\$700M reported) |
| Prompt Security | SentinelOne |
| Robust Intelligence | Cisco |
| CalypsoAI | F5 |
| Invariant Labs (mcp-scan) | Snyk (June 2025) → now "Snyk Agent Scan" |
| Promptfoo | ⚠️ reported acquired by OpenAI |

HiddenLayer is still independent (model security, AI-SPM). **What this means for you:** don't compete head-on with enterprise "LLM firewall" suites. Win on developer experience, agent/MCP depth, being open-source, and being self-hostable.

### 3.2 Open-source building blocks
| Tool | What it is | How AgentShield uses it |
|------|------------|------------------------|
| **Llama Prompt Guard 2** (22M / 86M) | Meta classifier for injection and jailbreaks. ~19 ms per prompt (22M); 86M is multilingual | Main injection detector (runs locally) |
| **Llama Guard** | Content-safety classifier | Optional output safety check |
| **Microsoft Presidio** | PII detection/anonymisation | DLP scanner |
| **NeMo Guardrails** (NVIDIA) | Dialog rails, Colang DSL | Reference only; too heavy to embed |
| **LLM Guard** (archived) | Scanner pipeline | Design reference for the scanner interface |
| **Rebuff** | Heuristics + vector memory + canaries | Borrow the canary-token and attack-memory ideas |
| **Snyk Agent Scan** (ex mcp-scan) | Static MCP config scanner | Benchmark to match or beat; possibly interoperate |
| **garak** (NVIDIA) | "nmap for LLMs" probe scanner | Red-team baseline |
| **promptfoo** | YAML app red-teaming in CI | Red-team in CI; ship a promptfoo config |
| **PyRIT** (Microsoft) | Multi-turn adaptive attacks | Advanced red-team mode |

### 3.3 Research to build in (defense by design, not just detection)
- **CaMeL** (Google DeepMind / ETH Zurich, *Defeating Prompt Injections by Design*): split a privileged planner LLM from a quarantined LLM, separate control flow from data flow, and attach **capability tags** to data so tainted data can't reach sensitive sinks.
- **Design patterns paper** (Google, Microsoft, IBM, ETH, among others): Plan-Then-Execute, Action-Selector, Context-Minimization, Dual-LLM.
- **Key insight:** classifiers alone will always be bypassed. AgentShield combines **detection** (classifiers) with **structural enforcement** (taint tracking + policy at the tool boundary). That combination is the differentiator.

### 3.4 Regulation (a reason buyers will pay)
- **EU AI Act:** transparency obligations from 2 Aug 2026. High-risk deadlines ⚠️ reportedly pushed to Dec 2027 (Annex III) and Aug 2028 (Annex I) by the Digital Omnibus. **Article 15** requires robustness against adversarial attacks, including prompt injection. **Article 12** requires logging.
- **NIST AI RMF** (Govern/Map/Measure/Manage) and **ISO/IEC 42001** (AI management system).
- AgentShield's audit log and red-team reports can be exported as **evidence** for these frameworks.

---

## 4. Approaches considered

| Approach | What it is | Pros | Cons | Verdict |
|----------|------------|------|------|---------|
| **A. Agent/MCP runtime firewall** (recommended) | Proxy + policy engine + scanners + red-team | Least crowded, highest growth, technically defensible (taint tracking) | More engineering than a single tool | ✅ **Pick** |
| B. Generic LLM prompt firewall | Scan prompts and responses at an API gateway | Simple, well understood | Commoditised; owned by Check Point, Palo Alto and others | ❌ |
| C. Red-teaming / eval platform | Attack apps, produce reports | Easy demo, consultancy-friendly | garak, promptfoo and PyRIT already strong and free | 🟡 Built in as a feature |
| D. AI-SPM / inventory | Discover all AI usage, models and MCP servers in an org | Enterprise budget | Needs integrations everywhere; sales-heavy | 🟡 Later phase (shadow MCP discovery) |
| E. Learning platform (Gandalf-style CTF) | Teach attacks and defenses | Great community growth | Hard to monetise | 🟡 Optional marketing asset |

---

## 5. Product design: AgentShield

### 5.1 Goals / non-goals / anti-goals
- **Goals:** block injection-driven tool misuse and data exfiltration in agent workflows; <50 ms added p95 latency for local checks; policy-as-code; one-command install for MCP clients; full audit trail.
- **Non-goals (v1):** model training-data poisoning, hallucination detection, model-weight scanning, a full enterprise SIEM.
- **Anti-goals:** a tool that blocks so much that developers turn it off (false positives must stay under ~1% on benign traffic). Sending user data to our cloud by default (local-first).

### 5.2 Architecture

```mermaid
flowchart LR
    A["Agent / MCP client (Claude Code, Cursor, LangGraph app)"] -->|"MCP stdio / HTTP"| G
    subgraph G["AgentShield Gateway"]
        direction TB
        I["Ingress: parse MCP JSON-RPC"] --> S["Scanner pipeline"]
        S --> T["Taint tracker (labels on data)"]
        T --> P["Policy engine (YAML to decisions)"]
        P --> D{"Decision"}
        D -->|allow| F["Forward"]
        D -->|redact| F
        D -->|ask human| H["Approval prompt"]
        D -->|block| B["Block + explain"]
    end
    F --> M1["MCP server: GitHub"]
    F --> M2["MCP server: filesystem"]
    F --> M3["MCP server: web fetch"]
    G --> L[("Audit log: SQLite/Postgres")]
    L --> UI["Dashboard (Next.js)"]
    R["Red-team runner (garak / promptfoo / own suite)"] --> A
```

### 5.3 Components
1. **MCP proxy.** Wraps any MCP server, over stdio (spawns the real server as a child) or Streamable HTTP. It intercepts `tools/list`, `tools/call` and results. Install with `agentshield wrap -- npx @modelcontextprotocol/server-github`, plus an auto-rewrite of client configs (Claude, Cursor, VS Code, Gemini CLI).
2. **Static scanner (`agentshield scan`).**
   - Finds MCP configs on the machine.
   - Checks tool descriptions for hidden instructions (Prompt Guard + heuristics: invisible Unicode, "ignore previous", references to other tools, `<IMPORTANT>` tags, base64).
   - **Hash-pins** approved tool schemas to detect rug pulls.
   - Flags plaintext secrets in configs and over-broad scopes.
3. **Runtime scanner pipeline** (pluggable, ordered cheapest first):
   - `heuristics` (regex, Unicode, encodings) at <1 ms
   - `prompt_guard_22m` / `86m` (ONNX, CPU) at ~10–20 ms
   - `secrets` (detect-secrets / gitleaks rules)
   - `pii` (Presidio)
   - `canary` (Rebuff-style canary token in the system prompt; leak = alert)
   - `llm_judge` (optional, slow; only for "ask" cases)
4. **Taint tracker.** Every tool result gets labels (`untrusted:web`, `private:repo`, `secret`). Labels travel with values (exact and fuzzy substring match on later tool arguments). This makes CaMeL-style flow rules possible without rewriting the agent.
5. **Policy engine.** YAML DSL compiled into rules. v1 uses its own evaluator. Optional later: Cedar or OPA backend.
   ```yaml
   agent: coding-assistant
   tools:
     github.create_issue_comment: { allow: true, require_approval_if: tainted(untrusted) }
     filesystem.read_file: { allow: true, paths: ["./**"], deny_paths: ["~/.ssh/**", "**/.env"] }
     shell.exec: { allow: false }
   flows:
     - deny: { from: [private, secret], to: [network_egress, public_write] }
   limits: { calls_per_minute: 60, max_tokens_per_session: 500000 }
   ```
6. **Decisions:** `allow` / `redact` / `ask` (human approval in terminal, dashboard or Slack) / `block` with a reason the LLM can read, so the agent recovers gracefully.
7. **Audit log + dashboard.** Every event with its decision, scanner scores and trace ID. OpenTelemetry export. The dashboard shows a timeline, blocked flows, policy editor and red-team results. Exports compliance evidence (EU AI Act Art. 12/15, NIST AI RMF "Measure").
8. **Red-team suite (`agentshield attack`).** Ships a vulnerable demo agent plus a corpus: tool poisoning, indirect injection in web/email/issues, toxic flows, rug pulls, encoding tricks. Also wraps garak/promptfoo for model-level probes. Outputs a scorecard: attack success rate with and without AgentShield.
9. **SDK mode (non-MCP).** Python/TS middleware for LangChain/LangGraph, OpenAI Agents SDK and Vercel AI SDK tool calls, using the same pipeline.

### 5.4 Tech stack (my picks)
| Layer | Choice | Why |
|-------|--------|-----|
| Gateway + scanners | **Python 3.12, FastAPI, asyncio** | ML ecosystem (Prompt Guard, Presidio), official MCP Python SDK |
| Model runtime | **ONNX Runtime** (CPU) / optional GPU | Low latency, no PyTorch at runtime |
| Policy | Own YAML DSL → Pydantic models | Simple first; Cedar later |
| Storage | SQLite (local) / Postgres (team) | Local-first |
| Dashboard | **Next.js + shadcn/ui** | Fast to build |
| Packaging | `pipx install agentshield`, Docker image, Helm chart later | Dev-first |
| Testing | pytest, golden attack corpus, promptfoo in CI | Security regression gates |
| Telemetry | OpenTelemetry | Plugs into existing observability |

---

## 6. Build plan

```mermaid
flowchart LR
    P0["Phase 0: Setup and threat model (wk 1)"] --> P1["Phase 1: MCP scanner CLI (wk 2-3)"]
    P1 --> P2["Phase 2: Runtime proxy + detectors (wk 4-6)"]
    P2 --> P3["Phase 3: Taint tracking + policy (wk 7-9)"]
    P3 --> P4["Phase 4: Red-team suite + benchmarks (wk 10-11)"]
    P4 --> P5["Phase 5: Dashboard + SDKs (wk 12-14)"]
    P5 --> P6["Phase 6: Launch + team features (wk 15+)"]
```

### Phase 0: Setup and threat model (week 1)
- Repo, CI (GitHub Actions), lint/type/test, license (Apache-2.0).
- Write a threat model doc mapping OWASP LLM + ASI + MCP Top 10 to features.
- Build a **vulnerable demo agent** (an MCP client using GitHub + filesystem + fetch servers). It's the test target for everything.
- ✅ *Done when:* the demo agent can be exploited by 5 scripted attacks.

### Phase 1: Static MCP scanner CLI (weeks 2–3). First shippable product.
- Config discovery for Claude Desktop/Code, Cursor, VS Code, Windsurf, Gemini CLI.
- Connect to each server, fetch `tools/list`, run the heuristics + Prompt Guard 22M on descriptions/schemas.
- Hash-pinning file `~/.agentshield/pins.json`; diff on rescan (rug-pull detection).
- Secrets-in-config checks.
- Output: pretty terminal report, `--json`, `--ci` (non-zero exit).
- ✅ *Done when:* it detects every poisoned server in a 30-server test set (15 benign, 15 malicious) with 0 false positives on the benign ones.

### Phase 2: Runtime proxy + detectors (weeks 4–6)
- stdio and Streamable HTTP proxy, JSON-RPC passthrough, `agentshield wrap`.
- Scanner pipeline interface (`Scanner.scan(event) -> Finding[]`), cheapest first, with short-circuiting.
- Scanners: heuristics, Prompt Guard (ONNX), secrets, Presidio PII, canary.
- Decisions: allow/redact/block (no "ask" yet). Audit log to SQLite.
- ✅ *Done when:* p95 overhead <50 ms on CPU, and the 5 demo attacks are blocked.

### Phase 3: Taint tracking + policy engine (weeks 7–9). The differentiator.
- Label assignment per tool (configurable defaults: web/email/issue = `untrusted`, repo/fs = `private`, env/keys = `secret`).
- Value tracking: exact match, normalised substring, and n-gram fingerprinting for paraphrased exfiltration.
- YAML policy DSL: tool allow/deny, path/domain allowlists, flow rules, rate/budget limits.
- "Ask" decision: terminal prompt + webhook.
- Policy test runner: `agentshield policy test` with fixture traces.
- ✅ *Done when:* the toxic-flow attack (public issue → private repo → public comment) is blocked **even with all classifiers disabled**.

### Phase 4: Red-team suite + public benchmark (weeks 10–11)
- `agentshield attack`: 100+ attack scenarios across categories, with a multi-turn mode via PyRIT.
- Integrations: garak probes, promptfoo config generator.
- Benchmark against an undefended agent and against Snyk Agent Scan (static) plus plain Prompt Guard (runtime).
- Measure attack success rate, benign false-positive rate (on 1,000 real benign agent traces) and latency.
- ✅ *Done when:* a published benchmark report exists, reproducible with one command.

### Phase 5: Dashboard + SDKs (weeks 12–14)
- Next.js dashboard: live event timeline, finding details, policy editor with validation, red-team scorecards, compliance export (PDF/JSON).
- Python and TypeScript SDK middleware (LangGraph, OpenAI Agents SDK, Vercel AI SDK).
- OpenTelemetry exporter.
- ✅ *Done when:* a LangGraph app is protected with 3 lines of code, and the dashboard shows its events.

### Phase 6: Launch + team features (week 15+)
- Launch: Hacker News, r/LocalLLaMA, OWASP GenAI community, a write-up of novel findings from scanning public MCP registries (great marketing).
- Team mode: Postgres, central policy distribution, SSO, Slack approvals.
- Shadow-MCP discovery across an org (approach D).
- Possibly a Gandalf-style CTF on the demo agent (approach E).

---

## 7. How to measure success
| Metric | Target |
|--------|--------|
| Attack success rate on own suite (with AgentShield) | <5% (vs. >60% undefended) |
| False positives on benign traces | <1% |
| p95 added latency (CPU, local) | <50 ms |
| Time to install and protect first MCP server | <2 minutes |
| GitHub stars at 3 months post-launch | 1k+ (signal for funding or monetising) |

## 8. Business model (if you want one)
- **Open core:** CLI, proxy, scanners and policy engine are free (Apache-2.0).
- **Paid team/cloud tier:** central policies, multi-user dashboard, SSO, approvals, compliance reports, managed threat-intel updates (new poisoning signatures).
- **Services:** agent red-team assessments using the suite.
- **Exit path:** the market shows strong acquirer appetite (Check Point, Palo Alto, SentinelOne, Snyk, Cisco and F5 have all bought in this space).

## 9. Key risks
| Risk | Mitigation |
|------|------------|
| Classifiers bypassed by novel attacks | Structural enforcement (taint + policy) doesn't depend on detection |
| False positives annoy developers | "Monitor-only" mode first; per-rule tuning; benign corpus in CI |
| MCP spec changes fast | Thin protocol layer on the official SDK; spec-version tests |
| Big vendors ship the same thing | Move faster on open source, local-first, developer UX and published research |
| Fuzzy taint tracking misses paraphrased exfiltration | Flow rules by sink type (any egress after a private read = ask), not only value matching |

## 10. Open decisions for you
1. **Goal:** startup / open-source project, portfolio piece, or internal tool? This changes Phase 6 and how much polish matters.
2. **Language:** Python (recommended for ML) or TypeScript (closer to the MCP/JS agent ecosystem)?
3. **Scope of v1:** ship Phase 1 (scanner CLI) publicly in ~3 weeks, or wait for the full runtime firewall?
