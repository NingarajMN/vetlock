# VetLock System Architecture

VetLock is a local-first, modular Python 3.12+ security and governance platform designed around one foundational invariant: **every default operation runs strictly offline without executing untrusted MCP servers or transmitting customer data.**

---

## 1. High-Level Data Flow

```mermaid
flowchart TD
    subgraph Discovery["1. Static Offline Discovery (Zero Execution)"]
        A["AgentDiscoverer Registry\n(9 IDE Clients + Plugins + Static VS Code Ext)"]
        B["Skill & Rule Discovery\n(SKILL.md + scripts/bin/hooks/lib/tools + IDE Rules)"]
        C["Offline Schema Snapshots\n(--schema-file JSON)"]
    end

    subgraph OptIn["2. Explicit Opt-In Inspection"]
        D["Live MCP Client (--connect)\nPer-target [y/N] Consent + Safe Env + Temp CWD"]
        E["Observatory & Trust Registry\n(HTTPS-only public policy via net_security.py)"]
        F["Behavioral Sandbox\n(Local Honeypot or Rootless Docker + gVisor)"]
    end

    subgraph Engine["3. Analysis, Integrity & Policy Engine"]
        G["Secret Checks (VL001-VL002)"]
        H["Lexical & Skill Heuristics (VL101-VL108)"]
        I["Optional Local ML (VL201)"]
        J["PinStore SHA-256 Diffing (VL300-VL305)"]
        K["Policy Evaluator & Compiler (VL401-VL404)"]
    end

    subgraph Outputs["4. Centralized Redaction & Outputs"]
        L["vetlock.redaction (Mandatory Boundary)"]
        M["Rich Terminal / JSON v1 / SARIF 2.1.0"]
        N["IDE Managed Configs & Guard Hooks"]
        O["Signed Fleet Inventory Bundle (HMAC-SHA256)"]
        P["SQLite WAL Observatory (user_version=1)"]
    end

    A --> G
    A --> K
    B --> H
    B --> J
    B --> K
    C --> H
    C --> J
    D --> H
    D --> J
    E --> L
    F --> L
    G --> L
    H --> L
    I --> L
    J --> L
    K --> L
    L --> M
    L --> N
    L --> O
    L --> P
```

---

## 2. Package & Module Map (`src/vetlock/`)

| Package / Module | Responsibility |
|---|---|
| `vetlock/cli.py`, `__main__.py` | Typer CLI surface (`scan`, `pin`, `explain`, `policy`, `guard`, `inventory`, `observatory`, `sandbox`), CI exit-code arbitration (`0`/`1`/`2`/`3`), UTF-8 stdout safety |
| `vetlock/models.py`, `errors.py` | Immutable dataclasses (`ServerConfig`, `ToolDef`, `SkillArtifact`, `Finding`, `CoverageStats`, `TargetError`) and typed failure code catalog (`VL_E001`–`VL_E009`) |
| `vetlock/atomic_io.py` | Cross-platform atomic file replacement (`fsync` + `os.replace`), compact sibling temps (`.vl_<12hex>.tmp`), Windows extended-length paths (`\\?\...`), and symlink-refusing `lstat`/`O_NOFOLLOW` primitives |
| `vetlock/redaction.py` | Centralized secret redaction across strings, JSON trees, findings, URLs, backups, SQLite rows, and owner-only (`0o600`/`0o700`) permission enforcement |
| `vetlock/net_security.py` | Centralized URL/IP/DNS validation (`public`, `private`, `local_approved` policies), non-canonical IPv4/IPv6/IMDS blocks, and redirect hop/downgrade validation |
| `vetlock/consent.py` | Fail-closed interactive per-target `[y/N]` consent prompt on stderr for `--connect` |
| `vetlock/discovery.py` & `vetlock/agents/` | Pluggable `AgentDiscoverer` registry across 9 IDE clients, JSONC parser, Codex TOML parser, plugin manifest scanner, and static JS VS Code extension extractor (`vscode_extensions.py`) |
| `vetlock/skill_discovery.py` | Bounded depth/size discovery of `SKILL.md`, companion scripts (`scripts/`, `bin/`, `hooks/`, `lib/`, `tools/`), and workspace rule files with symlink refusal |
| `vetlock/scanner.py` & `vetlock/checks/` | Orchestrates `secrets.py` (`VL001`–`VL002`), `heuristics.py` (`VL101`–`VL106`), `skills.py` (`VL107`–`VL108`, UTF-16LE support), and optional `classifier.py` (`VL201`) |
| `vetlock/mcp_client.py` | Opt-in read-only MCP inspection (`initialize`, `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`) with sanitized stdio env & isolated temp `cwd` |
| `vetlock/pins.py` | Project-scoped SHA-256 baseline store (`pins.json`) for MCP tools, skills, and companion scripts (`VL300`–`VL305`) |
| `vetlock/policy/` | Pydantic `vetlock.yaml` schema (`schema.py`), cross-IDE compiler (`compiler.py`), native schema validator (`validator.py`), and offline evaluator (`evaluator.py`, `VL401`–`VL404`) |
| `vetlock/guard/` | Offline-first IDE hook lifecycle installer (`installer.py`), byte-preserving `tomllib`-validated Codex `requirements.toml` editor (`toml_editor.py`), and `<20 ms` local stdin hook evaluator (`evaluator.py`) |
| `vetlock/inventory/` | Offline multi-user fleet inventory collector (`collector.py`) with cross-user env isolation & per-run binary hash memoization, HMAC-SHA256 bundle signer (`bundle.py`), and clean-room MDM templates + read-only MDM ingestion (`mdm.py`) |
| `vetlock/observatory/` | SQLite WAL store (`store.py`, `PRAGMA busy_timeout = 5000`, `PRAGMA user_version = 1`), registry normalization & harvesters (`registry.py`, `harvesters.py`), read-only poller (`poller.py`), drift engine (`drift.py`), honest Grade `A`–`F`/`U` scoring (`scoring.py`), and Trust Registry client (`client.py`) |
| `vetlock/sandbox/` | Synthetic `VLHONEY...` env extractor (`env_extractor.py`), planted honeypot workspace (`honeypot.py`), sinkhole log parser (`sinkhole.py`), local runner (`runner.py`), and hardened rootless Docker + gVisor container executor (`gvisor_exec.py`) |
| `vetlock/report.py` | Rule catalog (`RULE_CATALOG` with remediation guidance) and redacted Rich text, JSON v1, and SARIF 2.1.0 renderers |

---

## 3. Core Architectural Invariants

1. **Defense-in-Depth Redaction:** Even if a caller bypasses `scanner.py` and invokes `render_json()`, `render_sarif()`, `render_text()`, `ObservatoryStore`, or `build_inventory_bundle()` directly, each sink re-applies `vetlock.redaction`.
2. **Crash-Safe & Symlink-Safe Persistence:** All state writes (`pins.json`, IDE hooks, `.vetlock.bak` backups, inventory bundles, Observatory JSON feeds, compiled policies) route through `vetlock.atomic_io` with `O_NOFOLLOW`, `fsync`, and `os.replace`.
3. **Fail-Closed Degradation:** Parse errors, corrupt `pins.json`, missing policy files, unavailable gVisor runtimes, and unreadable hook stdin fail closed rather than silently reporting clean.
4. **Honest Capability & Coverage Reporting:** Every scan reports exact `CoverageStats`, every sandbox run reports `isolation_level`, `measured_rules`, and `unmeasured_rules`, and unpolled Observatory targets report Grade `U` (`score: null`).
