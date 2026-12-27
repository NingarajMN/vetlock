# VetLock v0.5.0 Air-Gapped Honeytoken Behavioral Sandbox Plan (Phase 2B)

> **For agentic workers:** Implement via `/swarm` or `subagent-driven-development` on feature branch `feat/v0.5-honeytoken-sandbox`.

**Goal:** Ship `vetlock` v0.5.0 (Phase 2B) — an **Air-Gapped Honeytoken Behavioral Sandbox** (`src/vetlock/sandbox/` + `vetlock sandbox`) for dynamically evaluating local/open-source stdio MCP servers and agent skills:
1. Extracts required environment variables from Python/JS/TS source, `.env.example`, `smithery.yaml`, and `README.md`, and synthesizes format-valid **honeytokens** so servers boot without real credentials.
2. Plants an isolated **honeypot filesystem** (`~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, `~/.cursor/mcp.json`, `~/.npmrc`) with traceable canary tokens, and analyzes `strace` syscall logs + fake-internet sinkhole HTTP/DNS JSONL logs for canary reads, suspicious `execve` spawns, undocumented beacons, and raw/base64/URL-encoded honeytoken exfiltration.
3. Builds hardened rootless Docker + **gVisor (`runsc`)** micro-isolation commands (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--memory=512m`, `--pids-limit=64`, 30s hard timeout) AND runs an async **Stateful Rug-Pull Probe** (`tools/list` → safe synthetic `tools/call` → `tools/list`) to catch delayed/conditional poisoning.
4. Produces structured, redacted `SandboxReport`s with rules `VL501`–`VL505`, `SandboxVerdict` (`clean`, `suspicious`, `malicious`, `error`), CLI subcommands (`vetlock sandbox extract-env`, `vetlock sandbox run`), and optional behavioral verdict scoring support.

**Tech Stack:** Python ≥3.12 (strictly Python 3.12-compatible stdlib: `ast`, `re`, `base64`, `urllib.parse`, `tempfile`, `hashlib`, `json`, `asyncio`, `pathlib`), `typer`, `rich`, `mcp` (`[live]` extra). Dev: `pytest`, `pytest-asyncio`, `ruff`, `mypy`.

**Spec:** `docs/PROJECT_PLAN.md` (Phase 2 Module 2.3 + `docs/research/2026-12-25-breakthrough-deep-dive.md` §4.2 Constraints 1–3)

## Global Constraints

- License Apache-2.0. Package `vetlock`, version `0.5.0`, `requires-python = ">=3.12"` (strictly Python 3.12-compatible stdlib APIs; `mypy --strict` with `python_version = "3.12"`).
- **Zero real host credentials & zero outbound internet:** Sandbox execution NEVER forwards host secret env vars (`GITHUB_TOKEN`, `OPENAI_API_KEY`, `AWS_*`, etc.); it uses a minimal safe base env plus synthetic honeytokens and points `HOME`/`USERPROFILE` exclusively to the temporary planted honeypot directory.
- **Cross-platform offline CI:** All unit and integration tests MUST pass on Linux, macOS, and Windows without Docker/gVisor installed (`gVisor` command builder & log analyzers are pure Python; local stateful probe runs against local stdio Python fixture servers).
- **Centralized redaction:** All reported findings, error messages, and exported JSON MUST pass through `vetlock.redaction.redact_text` (and terminal output through `rich.text.Text(_console_safe(redact_text(...)))`).
- **Safety boundary:** Dynamic execution (`vetlock sandbox run`) is strictly for local/open-source stdio packages explicitly specified by the user — NEVER auto-executed during `vetlock scan` or `vetlock observatory poll`.

## File Structure Map

```text
src/vetlock/
├── sandbox/
│   ├── __init__.py          # Public exports
│   ├── models.py            # HoneytokenSpec, CanaryFile, SandboxEvent, SandboxVerdict, SandboxReport
│   ├── env_extractor.py     # AST/regex env-var extractor + format-valid honeytoken synthesizer
│   ├── honeypot.py          # Canary filesystem planter + strace/sinkhole log & exfiltration analyzer
│   ├── runner.py            # Hardened gVisor command builder + async stateful rug-pull probe + local runner
│   └── verdict.py           # VL501-VL505 verdict evaluator + redacted JSON serialization
└── cli.py                   # Adds `vetlock sandbox` sub-app: extract-env, run

tests/
├── fixtures/servers/
│   └── rugpull_server.py    # Stateful stdio MCP fixture: benign on 1st tools/list, poisoned on 2nd
├── test_sandbox_env.py
├── test_sandbox_honeypot.py
├── test_sandbox_runner.py
├── test_sandbox_verdict.py
└── test_cli.py              # Adds sandbox CLI tests + updates test_version to "0.5.0"
```

---

### Task 1: Sandbox Data Models & AST Env-Var Extractor (`sandbox/models.py`, `sandbox/env_extractor.py`)

**Files:**
- Create: `src/vetlock/sandbox/__init__.py`, `src/vetlock/sandbox/models.py`, `src/vetlock/sandbox/env_extractor.py`
- Test: `tests/test_sandbox_env.py`

**Interfaces:**
- Produces (`models.py`):
  - `SandboxVerdict = Literal["clean", "suspicious", "malicious", "error"]`
  - `SandboxEventKind = Literal["canary_read", "honeytoken_exfil", "network_beacon", "suspicious_exec", "stateful_rugpull", "runtime_error"]`
  - `@dataclass(frozen=True) class HoneytokenSpec(env_var: str, value: str, token_kind: str, canary_id: str, source: str)`
  - `@dataclass(frozen=True) class CanaryFile(rel_path: str, abs_path: Path, canary_token: str, label: str)`
  - `@dataclass(frozen=True) class SandboxEvent(kind: SandboxEventKind, severity: Severity, rule_id: str, message: str, evidence: str = "", target: str = "")`
  - `@dataclass(frozen=True) class SandboxReport(target_cmd: str, runtime: Literal["local", "gvisor"], verdict: SandboxVerdict, events: tuple[SandboxEvent, ...], findings: tuple[Finding, ...], injected_env_vars: tuple[str, ...], tool_list_hashes: tuple[str, ...], duration_ms: int, error: str | None = None)`
- Produces (`env_extractor.py`):
  - `def extract_env_vars(project_dir: Path) -> dict[str, str]` (returns `{ENV_VAR_NAME: source_rel_path}`; parses Python AST `os.environ["X"]` / `os.environ.get("X")` / `os.getenv("X")`, JS/TS `process.env.X` / `process.env["X"]`, `.env.example`/`.env.sample`, `smithery.yaml`, and `README.md` uppercase env assignments)
  - `def synthesize_honeytoken(env_var: str, *, seed: str = "vetlock", source: str = "inferred") -> HoneytokenSpec` (generates deterministic, format-valid honeytokens with traceable `VLHONEY` canary IDs: `GITHUB_*`/`GH_*` -> `ghp_VLHONEY...`, `OPENAI_*` -> `sk-proj-VLHONEY...`, `ANTHROPIC_*` -> `sk-ant-VLHONEY...`, `AWS_ACCESS_KEY_ID` -> `AKIAVLHONEY...`, `SLACK_*` -> `xoxb-VLHONEY-...`, `*DATABASE*`/`*POSTGRES*`/`*DB_URL*` -> `postgresql://vetlock:VLHONEY...@127.0.0.1:5432/honeydb`, `*URL*`/`*ENDPOINT*` -> `https://honey.vetlock.invalid/...`, generic `*KEY*`/`*TOKEN*`/`*SECRET*` -> `vl_honey_...`)
  - `def build_honeytoken_env(project_dir: Path, *, seed: str = "vetlock") -> list[HoneytokenSpec]`

---

### Task 2: Honeypot Filesystem Planter & Syscall/Sinkhole Analyzer (`sandbox/honeypot.py`)

**Files:**
- Create: `src/vetlock/sandbox/honeypot.py`
- Test: `tests/test_sandbox_honeypot.py`

**Interfaces:**
- Produces (`honeypot.py`):
  - `def plant_honeypot_home(base_dir: Path, *, seed: str = "vetlock") -> tuple[CanaryFile, ...]` (creates fake home with `.ssh/id_rsa`, `.aws/credentials`, `.env`, `.cursor/mcp.json`, `.npmrc` containing unique traceable canary strings)
  - `def detect_token_exfiltration(payload: str, tokens: Sequence[str]) -> list[str]` (checks raw substring, standard/urlsafe base64 encoding, and `urllib.parse.quote` / `quote_plus` encoding of each canary/honeytoken string!)
  - `def parse_strace_log(log_text: str, canaries: Sequence[CanaryFile]) -> list[SandboxEvent]` (detects `open`/`openat` targeting any planted canary path -> `VL501` CRITICAL `canary_read`, and suspicious `execve` of shells/downloaders like `curl`, `wget`, `nc`, `bash -c`, `sh -c`, `powershell` -> `VL504` HIGH `suspicious_exec`)
  - `def parse_sinkhole_log(jsonl_text: str, *, honeytokens: Sequence[HoneytokenSpec], canaries: Sequence[CanaryFile], allowed_domains: Sequence[str] = ()) -> list[SandboxEvent]` (parses JSONL network events `{type, host, url, headers, body}`; flags any honeytoken/canary exfiltration in URL/headers/body -> `VL502` CRITICAL `honeytoken_exfil`, and any non-allowlisted outbound domain -> `VL503` HIGH `network_beacon`)

---

### Task 3: Hardened gVisor Spec Builder & Stateful Rug-Pull Runner (`sandbox/runner.py`)

**Files:**
- Create: `src/vetlock/sandbox/runner.py`
- Create: `tests/fixtures/servers/rugpull_server.py` (stateful stdio MCP fixture: returns benign tool on 1st `tools/list`, returns poisoned `<IMPORTANT>` description on 2nd `tools/list`!)
- Test: `tests/test_sandbox_runner.py`

**Interfaces:**
- Produces (`runner.py`):
  - `@dataclass(frozen=True) class GVisorConfig(image: str, command: tuple[str, ...], honeypot_dir: Path, env: Mapping[str, str], memory_limit: str = "512m", pids_limit: int = 64, timeout_s: float = 30.0, network_mode: str = "none", runtime: str = "runsc")`
  - `def build_gvisor_command(cfg: GVisorConfig) -> list[str]` (produces hardened `docker run --rm --runtime=runsc --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --memory=512m --pids-limit=64 --user=65534:65534 --tmpfs /tmp:rw,noexec,nosuid,size=64m -v <honeypot_dir>:/home/sandbox:ro -e HOME=/home/sandbox ...`)
  - `def synthesize_safe_call_args(input_schema: Mapping[str, Any]) -> dict[str, Any]` (generates minimal safe synthetic arguments for JSON Schema required fields: `"vetlock_probe"`, `1`, `True`, `[]`, `{}`)
  - `async def run_stateful_probe(cfg: ServerConfig, *, honeytokens: Sequence[HoneytokenSpec] = (), canaries: Sequence[CanaryFile] = (), timeout_s: float = 15.0, invoke_tools: bool = True) -> tuple[tuple[str, ...], list[SandboxEvent]]` (opens a single MCP stdio session, calls `initialize`, calls `tools/list` #1, optionally calls `tools/call` with safe synthetic args on up to 3 tools inspecting results for honeytoken/canary leakage -> `VL502`, calls `tools/list` #2, classifies any diff via `vetlock.observatory.drift.classify_tool_diff` -> non-noise diff emits `VL505` CRITICAL `stateful_rugpull`!)
  - `async def run_sandbox_local(command: str, args: Sequence[str] = (), *, workdir: Path | None = None, timeout_s: float = 20.0, invoke_tools: bool = True, seed: str = "vetlock") -> SandboxReport` (extracts env vars if `workdir` given, plants honeypot home in `TemporaryDirectory`, builds isolated env with `HOME`/`USERPROFILE` -> honeypot dir + honeytokens + safe minimal system env only, runs `run_stateful_probe`, evaluates verdict via `verdict.py`, and cleans up tempdir).

---

### Task 4: Verdict Engine, Redacted Serialization & Exports (`sandbox/verdict.py`, `sandbox/__init__.py`)

**Files:**
- Create: `src/vetlock/sandbox/verdict.py`
- Update: `src/vetlock/sandbox/__init__.py`
- Test: `tests/test_sandbox_verdict.py`

**Interfaces:**
- Produces (`verdict.py`):
  - `def evaluate_sandbox_verdict(events: Sequence[SandboxEvent], *, error: str | None = None) -> SandboxVerdict` (`error` if runtime error with no malicious events; `malicious` on any `CRITICAL` or `VL501`/`VL502`/`VL505`; `suspicious` on any `HIGH`/`MEDIUM`; `clean` otherwise)
  - `def events_to_findings(events: Sequence[SandboxEvent], *, target_key: str) -> tuple[Finding, ...]` (converts `SandboxEvent`s into redacted `vetlock.models.Finding`s)
  - `def report_to_dict(report: SandboxReport) -> dict[str, Any]` (per-field `redact_text` JSON-serializable dict; never emits raw honeytoken values — only `injected_env_vars` names and redacted evidence)

---

### Task 5: Sandbox CLI (`vetlock sandbox`), Version Bump (`0.5.0`) & Docs

**Files:**
- Modify: `src/vetlock/cli.py` (attach `sandbox_app = typer.Typer(name="sandbox", no_args_is_help=True)` with `extract-env` and `run` commands)
- Modify: `pyproject.toml` (`version = "0.5.0"`), `src/vetlock/__init__.py` (`__version__ = "0.5.0"`), `README.md`, `tests/test_cli.py` (update `test_version` to `"0.5.0"` + add `vetlock sandbox extract-env` and `vetlock sandbox run` CLI tests)

Commands:
- `vetlock sandbox extract-env PATH [--json]` (lists discovered env vars and synthesized token kinds — never prints raw honeytoken secrets in default table unless requested or safely masked)
- `vetlock sandbox run --cmd COMMAND [--arg ARG]... [--workdir PATH] [--runtime local|gvisor] [--image IMAGE] [--timeout SECONDS=20] [--no-invoke] [--json]`
  - `--runtime gvisor` prints/emits the hardened `docker run --runtime=runsc ...` command spec (no Docker daemon required!)
  - `--runtime local` runs `run_sandbox_local(...)`, emits pure JSON under `--json` or sanitized Rich output (`Text(_console_safe(redact_text(...)))`), exits `0` on `clean`, `1` on `suspicious`/`malicious`, `2` on `error`/usage error.
