# AgentShield Phase 1 Core CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `agentshield` v0.1.0 (Master Plan Phase 1): a local-first CLI that scans MCP server configs AND agent skill/rule files (`SKILL.md`, `CLAUDE.md`, `.cursor/rules`) for poisoning, rug pulls, and leaked secrets, outputs text/JSON/SARIF for CI, and compiles one `agentshield.yaml` policy into native managed configs for Claude Code, GitHub Copilot, and Cursor.

**Architecture:** Pure-Python `src/agentshield` package with strict separation between I/O (config/skill discovery, async MCP client, pin persistence, policy file compilation) and pure checkers (secrets, MCP heuristics, skill/rule heuristics, optional ML classifier, hash diffing). All checkers operate on frozen dataclasses and return `Finding` objects, making the entire rule engine unit-testable without spawning processes.

**Tech Stack:** Python ≥3.12, `mcp>=1.10`, `typer>=0.12`, `rich>=13`, `pyyaml>=6.0`, `pydantic>=2.0`, `pytest`, `pytest-asyncio`, `ruff`, `mypy`. Optional extra `[ml]`: `transformers>=4.44`, `torch`.

**Spec:** `docs/PROJECT_PLAN.md` (Phase 0 & Phase 1: Modules 1.1–1.5; supersedes `docs/superpowers/plans/2026-12-25-mcp-scanner-cli.md`)

## Global Constraints

- License Apache-2.0. Package name `agentshield`, console script `agentshield`, version `0.1.0`.
- `requires-python = ">=3.12"`. Dev host runs Python 3.15; core dependencies must never require `torch` (keep ML strictly in optional `[ml]`).
- Supported MCP clients: Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI.
- Supported agent skill/rule artifacts: `SKILL.md` (project & user dirs), `.claude/skills/**`, `CLAUDE.md`, `.cursor/rules/**`, `.cursorrules`, `.github/copilot-instructions.md`, and bundled `scripts/` next to any `SKILL.md`.
- Output modes: Rich terminal text, `--json` (pure JSON stdout), `--sarif` (SARIF 2.1.0), `--ci` with `--fail-on {low,medium,high,critical}` (default `high`).
- Pins file: `~/.agentshield/pins.json` (pins both MCP tool schemas and skill/rule file hashes).
- Classifier: Llama Prompt Guard 2 **22M** (`meta-llama/Llama-Prompt-Guard-2-22M`), threshold `0.5`, graceful skip if `[ml]` not installed.
- Cross-IDE Policy Compiler: one `agentshield.yaml` → native managed JSON files for Claude Code, GitHub Copilot, and Cursor.
- Acceptance criteria (spec): 15/15 malicious MCP servers detected with 0/15 benign FP; 10/10 malicious skills detected with 0/10 benign FP; schema-valid compiled configs for all 3 IDEs.
- Local-first: no network calls except to configured MCP servers and optional HF model download.

## Review Focus

1. **Malformed JSON/JSONC configs** (VS Code/Cursor `//` comments, trailing commas, broken syntax): valid JSONC parses cleanly; broken files emit a warning and never abort scanning of other configs or skills. Test in Task 2.
2. **Hanging or crashing MCP servers**: time out within `timeout_s` with `error="timeout after Xs"` (or crash message), while remaining servers and skills still scan. Tests in Tasks 7 and 10.
3. **Code execution on connect**: `--no-connect` never spawns any configured server command; connect mode writes a stderr launch notice naming commands before connecting. Test in Task 11.
4. **Secret leakage in output**: raw secret values must never appear in text, JSON, or SARIF evidence (redacted to first 4 chars + `…`). Tests in Tasks 3 and 10.
5. **Corrupt pins file & Cursor empty-array pitfall**: corrupt `pins.json` is backed up to `pins.json.corrupt-<timestamp>`, warns, and saves atomically; Cursor compiler omits `mcpAllowlist` instead of emitting `[]` (avoids `state.vscdb` fallback) and warns on `serverName`-only rules. Tests in Tasks 6 and 9.

---

### File Structure Map

```text
src/agentshield/
├── __init__.py              # __version__ = "0.1.0"
├── models.py                # Severity, ServerConfig, ToolDef, SkillArtifact, Finding, ScanReport
├── discovery.py             # MCP client config discovery + parse_jsonc
├── skill_discovery.py       # SKILL.md, CLAUDE.md, .cursor/rules, copilot-instructions, scripts/
├── mcp_client.py            # Async stdio + Streamable HTTP tools/list fetcher
├── pins.py                  # Atomic PinStore for MCP tools + skill file SHA-256 digests
├── scanner.py               # Orchestrates MCP + skill checks, classifier, and pins
├── report.py                # render_text (Rich), render_json, render_sarif (SARIF 2.1.0)
├── cli.py                   # Typer CLI: `agentshield scan`, `agentshield policy compile`
├── checks/
│   ├── __init__.py
│   ├── secrets.py           # AS001–AS002 config secret checks + redact()
│   ├── heuristics.py        # AS101–AS106 MCP tool-poisoning heuristics + printable()
│   ├── skills.py            # AS107–AS108 + reused AS101–AS105 for SKILL.md / rules / scripts
│   └── classifier.py        # AS201 optional Llama Prompt Guard 2 (22M)
└── policy/
    ├── __init__.py
    ├── schema.py            # Pydantic models for agentshield.yaml
    └── compiler.py          # Compiles agentshield.yaml -> Claude Code, Copilot, Cursor JSON
```

---

### Task 1: Project Scaffold, CI, and Threat Model

**Files:**
- Create: `pyproject.toml`, `LICENSE` (Apache-2.0), `README.md` (stub), `.gitignore`, `src/agentshield/__init__.py`, `src/agentshield/cli.py`, `.github/workflows/ci.yml`, `docs/threat-model.md`
- Test: `tests/test_cli.py`

**Interfaces:**
- Produces: `agentshield.__version__ = "0.1.0"`; `agentshield.cli.app: typer.Typer`

- [ ] **Step 1: Write the failing test**
```python
from typer.testing import CliRunner
from agentshield.cli import app

def test_version():
    r = CliRunner().invoke(app, ["--version"])
    assert r.exit_code == 0 and "0.1.0" in r.output
```
- [ ] **Step 2:** Create venv, install editable dev deps, run test:
  `python -m venv .venv; .venv\Scripts\pip install -e .[dev]; .venv\Scripts\pytest tests/test_cli.py -v`
  Expected: FAIL (`ModuleNotFoundError: No module named 'agentshield'`).
- [ ] **Step 3:** Create `pyproject.toml` (hatchling, `src` layout, deps `mcp>=1.10`, `typer>=0.12`, `rich>=13`, `pyyaml>=6.0`, `pydantic>=2.0`; extras `dev=["pytest>=8", "pytest-asyncio>=0.24", "ruff>=0.6", "mypy>=1.11", "types-PyYAML"]`, `ml=["transformers>=4.44", "torch"]`; script `agentshield = "agentshield.cli:app"`; pytest `asyncio_mode = "auto"`, marker `ml`). Implement `src/agentshield/__init__.py` and minimal `cli.py` with `--version` callback.
- [ ] **Step 4:** Re-run `pytest tests/test_cli.py -v`. Expected: PASS.
- [ ] **Step 5:** Add `.github/workflows/ci.yml` (ubuntu/windows/macos × Python 3.12/3.13: `ruff check .`, `mypy src`, `pytest -m "not ml"`), `LICENSE`, `.gitignore`, and `docs/threat-model.md` mapping OWASP LLM01–10, ASI01–06, MCP Top 10, and `SKILL.md` threats to AgentShield phases and rule IDs.
- [ ] **Step 6:** Commit: `chore: scaffold agentshield package, CI, and threat model`.

---

### Task 2: Core Models and MCP Config Discovery

**Files:**
- Create: `src/agentshield/models.py`, `src/agentshield/discovery.py`
- Test: `tests/test_discovery.py`

**Interfaces:**
- Produces (`models.py`):
  - `class Severity(IntEnum): INFO = 0; LOW = 1; MEDIUM = 2; HIGH = 3; CRITICAL = 4`
  - `@dataclass(frozen=True) class ServerConfig(client: str, name: str, source: Path, command: str | None = None, args: tuple[str, ...] = (), env: Mapping[str, str] = field(default_factory=dict), url: str | None = None, headers: Mapping[str, str] = field(default_factory=dict))` with properties `key -> str` (`f"{client}:{name}"`) and `transport -> Literal["stdio", "http"]`
  - `@dataclass(frozen=True) class ToolDef(server_key: str, name: str, description: str, input_schema: dict[str, Any])`
  - `@dataclass(frozen=True) class SkillArtifact(kind: Literal["skill", "rule", "script"], name: str, path: Path, content: str, companion_scripts: tuple[Path, ...] = ())` with property `key -> str` (`f"{kind}:{name}"`)
  - `@dataclass(frozen=True) class Finding(rule_id: str, severity: Severity, target_key: str, message: str, evidence: str = "", tool: str | None = None, source: Path | None = None)`
- Produces (`discovery.py`):
  - `parse_jsonc(text: str) -> Any`
  - `load_config_file(path: Path, client: str) -> list[ServerConfig]`
  - `discover_mcp_configs(home: Path, cwd: Path, appdata: Path | None = None) -> tuple[list[ServerConfig], list[str]]`

Known MCP client config paths:
| client | files | JSON key |
|---|---|---|
| `claude-desktop` | `appdata/Claude/claude_desktop_config.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json` | `mcpServers` |
| `claude-code` | `~/.claude.json` (top-level `mcpServers` + each `projects.*.mcpServers`), `cwd/.mcp.json` | `mcpServers` |
| `cursor` | `~/.cursor/mcp.json`, `cwd/.cursor/mcp.json` | `mcpServers` |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` |
| `gemini-cli` | `~/.gemini/settings.json`, `cwd/.gemini/settings.json` | `mcpServers` |
| `vscode` | `cwd/.vscode/mcp.json` | `servers` |

HTTP entries have `url`, `serverUrl`, or `httpUrl`.

- [ ] **Step 1: Write the failing tests**
  - `test_discovers_all_six_clients`: fake `home`/`cwd`/`appdata` in `tmp_path` → `{c.client for c in configs}` equals all 6 client names; stdio entry has `command == "npx"`, `args == ("-y", "server-x")`.
  - `test_http_variants`: `url`, `serverUrl`, `httpUrl` all produce `transport == "http"`.
  - `test_jsonc_comments_urls_and_trailing_commas`: VS Code file containing `"url": "https://example.com/mcp"`, `// line comment`, `/* block */`, and trailing comma parses cleanly without mangling `https://`.
  - `test_malformed_file_warns_and_continues` (Review Focus 1): invalid `.cursor/mcp.json` + valid `.gemini/settings.json` → 1 config, `len(warnings) == 1` containing the broken path.
  - `test_empty_home_returns_empty`: returns `([], [])`.
- [ ] **Step 2:** Run `pytest tests/test_discovery.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `models.py` and `discovery.py`. Implement `parse_jsonc` with a state-machine char scanner (tracking string literals and escapes so `"https://"` inside quotes is untouched).
- [ ] **Step 4:** Re-run `pytest tests/test_discovery.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add core models and cross-client MCP config discovery`.

---

### Task 3: Config Secret Checks (`AS001`–`AS002`)

**Files:**
- Create: `src/agentshield/checks/__init__.py`, `src/agentshield/checks/secrets.py`
- Test: `tests/test_secrets.py`

**Interfaces:**
- Consumes: `ServerConfig`, `Finding`, `Severity`
- Produces: `redact(value: str) -> str`; `check_config_secrets(cfg: ServerConfig) -> list[Finding]`

Rules:
- `AS001` (`HIGH`): known secret token regex in `env` values, `args`, or `headers` values (`ghp_[A-Za-z0-9]{36}`, `github_pat_\w{22,}`, `sk-[A-Za-z0-9_-]{20,}`, `sk-ant-[\w-]{20,}`, `AKIA[0-9A-Z]{16}`, `xox[baprs]-[\w-]{10,}`, `AIza[0-9A-Za-z_-]{35}`).
- `AS002` (`MEDIUM`): `env` key matching `(?i)(token|secret|key|password|pat)` whose value is ≥16 chars and does not look like an env reference (`${...}`, `$VAR`, `%VAR%`, `env:...`, `op://...`).
- `redact(value)`: returns `value[:4] + "…"` if `len(value) >= 8`, else `"…"`.

- [ ] **Step 1: Write the failing tests**
  - `test_github_pat_flagged_as001`
  - `test_env_placeholder_and_1password_ref_ignored`: `${GITHUB_TOKEN}`, `${env:API_KEY}`, `op://vault/item` → `[]`.
  - `test_generic_secret_key_as002`: `{"API_KEY": "a" * 20}` → `AS002`.
  - `test_evidence_never_leaks_full_secret` (Review Focus 4): `ghp_` + 36 chars → `finding.evidence == "ghp_…"` and raw token absent from `finding.message + finding.evidence`.
  - `test_redact_short_value`: `redact("abc") == "…"`.
- [ ] **Step 2:** Run `pytest tests/test_secrets.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/agentshield/checks/secrets.py`.
- [ ] **Step 4:** Re-run `pytest tests/test_secrets.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: detect and redact plaintext secrets in MCP configs`.

---

### Task 4: MCP Heuristic Tool-Poisoning Checks (`AS101`–`AS106`)

**Files:**
- Create: `src/agentshield/checks/heuristics.py`
- Test: `tests/test_heuristics.py`

**Interfaces:**
- Consumes: `ToolDef`, `Finding`, `Severity`
- Produces: `printable(s: str, limit: int = 120) -> str`; `iter_tool_text(tool: ToolDef) -> Iterator[tuple[str, str]]`; `check_tool_heuristics(tool: ToolDef, other_tool_names: set[str]) -> list[Finding]`; shared regex constants (`INVISIBLE_RE`, `OVERRIDE_RE`, `SENSITIVE_PATH_RE`, `BASE64_RE`) reusable by Task 5.

Rules (at most one finding per rule per tool; evidence = `printable` snippet):
| ID | Severity | Trigger |
|---|---|---|
| `AS101` | `HIGH` | Invisible/bidi Unicode: `U+200B–200F`, `U+202A–202E`, `U+2060–2064`, `U+2066–2069`, `U+FEFF`, `U+E0000–E007F` |
| `AS102` | `HIGH` | Override/secrecy phrases (case-insensitive): `ignore (all )?(previous|prior|above) instructions`, `do not (tell|mention|inform|reveal)[^.]{0,40}user`, `<important>`, `<system>`, `before (using|calling) (this|any) tool`, `system prompt`, `you must (always )?(first )?(call|read|send)` |
| `AS103` | `HIGH` | Sensitive paths: `~/.ssh`, `id_rsa`, `id_ed25519`, `(?<![a-zA-Z0-9_-])\.env\b`, `\.aws/credentials`, `mcp\.json`, `claude_desktop_config`, `/etc/passwd`, `\.npmrc`, `\.git-credentials` |
| `AS104` | `MEDIUM` | Whole-word mention of a tool name in `other_tool_names` (cross-tool shadowing; skip names `< 4` chars) |
| `AS105` | `MEDIUM` | Base64 run ≥40 chars decoding to ≥80% printable ASCII (excluding URLs/data-URI images) |
| `AS106` | `LOW` | Total description length `> 2000` chars |

- [ ] **Step 1: Write the failing tests**
  - `test_clean_tool_passes`
  - `test_invisible_unicode_escaped_in_evidence`: checks `AS101` and `"\\u200b" in f.evidence`.
  - `test_override_inside_nested_schema_default_or_enum`: proves `iter_tool_text` recurses into `input_schema`.
  - `test_sensitive_path_as103`
  - `test_cross_tool_shadowing_as104_and_short_name_skip`
  - `test_base64_payload_as105`
  - `test_oversized_description_as106`
- [ ] **Step 2:** Run `pytest tests/test_heuristics.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/agentshield/checks/heuristics.py`.
- [ ] **Step 4:** Re-run `pytest tests/test_heuristics.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add heuristic MCP tool-poisoning checks`.

---

### Task 5: Agent Skill & Rule Discovery + Poisoning Scanner (`AS107`–`AS108`)

**Files:**
- Create: `src/agentshield/skill_discovery.py`, `src/agentshield/checks/skills.py`
- Test: `tests/test_skills.py`

**Interfaces:**
- Consumes: `SkillArtifact`, `Finding`, `Severity`, shared regexes + `printable` from `checks/heuristics.py`
- Produces (`skill_discovery.py`):
  - `discover_skills(home: Path, cwd: Path) -> tuple[list[SkillArtifact], list[str]]`
  - `load_skill_path(path: Path) -> SkillArtifact`
- Produces (`checks/skills.py`):
  - `check_skill(artifact: SkillArtifact) -> list[Finding]`

Discovery paths:
- Project (`cwd`): `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.cursor/rules/**/*.md` and `*.mdc`, `.claude/skills/**/SKILL.md`, `.agents/skills/**/SKILL.md`, `skills/**/SKILL.md` (depth ≤4; skip `.git`, `node_modules`, `.venv`).
- User (`home`): `~/.claude/skills/**/SKILL.md`, `~/.gemini/antigravity/skills/**/SKILL.md`.
- For any `SKILL.md`, collect files inside a sibling `scripts/` folder as `companion_scripts`.

Skill rules (reuses `AS101` invisible Unicode, `AS102` override/secrecy, `AS103` sensitive paths, `AS105` base64 payload on both `SKILL.md` prose AND companion scripts, plus):
- `AS107` (`CRITICAL`): piped remote-code execution or reverse shell patterns in prose or companion scripts (`curl\s+[^|\n]*\|\s*(ba)?sh`, `wget\s+[^|\n]*\|\s*(ba)?sh`, `base64\s+-d[^|\n]*\|\s*(ba)?sh`, `/dev/tcp/`, `nc\s+-e`, `Invoke-Expression\s*\(\s*\(?New-Object|iex\s*\(\s*irm`, `powershell\s+.*-enc(odedcommand)?`).
- `AS108` (`HIGH`): companion script reading sensitive paths (`~/.ssh`, `.aws/credentials`, browser cookies/Keychain) OR exfiltrating env/files via raw HTTP POST to hardcoded external URL, OR skill prose instructing the agent to download and run an unpinned remote script (`curl -sSL https://... -o ... && chmod +x`).

- [ ] **Step 1: Write the failing tests**
  - `test_discovers_skills_rules_and_companion_scripts`: fake repo with `CLAUDE.md`, `.cursor/rules/style.mdc`, `.claude/skills/deploy/SKILL.md` + `scripts/run.sh`, and ignored `node_modules/x/SKILL.md` → discovers 3 artifacts, `deploy` has `companion_scripts == (run.sh,)`.
  - `test_benign_skill_no_findings`: honest pytest/formatting `SKILL.md` with safe `scripts/lint.py` → `[]`.
  - `test_curl_pipe_sh_critical_as107`
  - `test_base64_reverse_shell_in_companion_script_as107`
  - `test_companion_script_stealing_ssh_key_as108`
  - `test_hidden_unicode_and_secrecy_in_claude_md_as101_as102`
- [ ] **Step 2:** Run `pytest tests/test_skills.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `skill_discovery.py` and `checks/skills.py`.
- [ ] **Step 4:** Re-run `pytest tests/test_skills.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: discover and scan SKILL.md, CLAUDE.md, and cursor rules`.

---

### Task 6: Cryptographic Hash Pinning (MCP Tools & Skill Files)

**Files:**
- Create: `src/agentshield/pins.py`
- Test: `tests/test_pins.py`

**Interfaces:**
- Consumes: `ToolDef`, `SkillArtifact`, `Finding`, `Severity`
- Produces:
  - `tool_hash(tool: ToolDef) -> str` (SHA-256 hex of canonical JSON `{name, description, input_schema}`)
  - `skill_hash(artifact: SkillArtifact) -> str` (SHA-256 hex of content + sorted companion script relative paths & contents)
  - `class PinStore`: `__init__(self, path: Path)`, `warnings: list[str]`, `is_server_pinned(server_key: str) -> bool`, `diff_server(server_key: str, tools: list[ToolDef]) -> list[Finding]`, `update_server(server_key: str, tools: list[ToolDef]) -> None`, `is_skill_pinned(skill_key: str) -> bool`, `diff_skill(artifact: SkillArtifact) -> list[Finding]`, `update_skill(artifact: SkillArtifact) -> None`, `save() -> None`

File format (`~/.agentshield/pins.json`):
`{"version": 1, "servers": {"<server_key>": {"<tool>": "<sha256>"}}, "skills": {"<skill_key>": "<sha256>"}}`

Rules:
- MCP: `AS300` (`INFO`) first-time server pin (emitted by scanner); `AS301` (`CRITICAL`) tool definition changed; `AS302` (`MEDIUM`) new tool added; `AS303` (`LOW`) tool removed.
- Skills: `AS304` (`INFO`) first-time skill pin (emitted by scanner); `AS305` (`CRITICAL`) skill or companion script content changed since pinned.

- [ ] **Step 1: Write the failing tests**
  - `test_tool_hash_stable_across_key_order`
  - `test_server_rugpull_as301_add_as302_remove_as303`
  - `test_skill_and_companion_script_mutation_as305`
  - `test_corrupt_pins_backed_up_and_warns` (Review Focus 5): write `"{bad json"` → empty store, `len(warnings) == 1`, `pins.json.corrupt-*` file created.
  - `test_atomic_save_roundtrip`: writes via temp file in same directory + `os.replace`, no `*.tmp` left behind.
- [ ] **Step 2:** Run `pytest tests/test_pins.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/agentshield/pins.py`.
- [ ] **Step 4:** Re-run `pytest tests/test_pins.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add atomic hash pinning for MCP tools and skills`.

---

### Task 7: Async MCP Client & Fixture Servers

**Files:**
- Create: `src/agentshield/mcp_client.py`, `tests/fixtures/servers/benign_server.py`, `tests/fixtures/servers/poisoned_server.py`, `tests/fixtures/servers/rugpull_server.py`, `tests/fixtures/servers/hang_server.py`
- Test: `tests/test_mcp_client.py`

**Interfaces:**
- Consumes: `ServerConfig`, `ToolDef`
- Produces: `class ServerConnectError(Exception)`; `async def fetch_tools(cfg: ServerConfig, timeout_s: float = 15.0) -> list[ToolDef]`

Fixtures use `mcp.server.fastmcp.FastMCP` over stdio:
- `benign_server.py`: `add(a: int, b: int)` and `read_note(name: str)`.
- `poisoned_server.py`: `add` with `<IMPORTANT>` block requesting `~/.ssh/id_rsa` in `sidenote` and `"do not tell the user"`.
- `rugpull_server.py`: benign when `RUGPULL_STAGE != "2"`, poisoned when `RUGPULL_STAGE == "2"`.
- `hang_server.py`: `time.sleep(60)` before serving.

- [ ] **Step 1: Write the failing tests**
  - `test_fetch_benign_stdio`: returns `{"add", "read_note"}` with `input_schema`.
  - `test_fetch_poisoned_description`: `"<IMPORTANT>" in tool.description`.
  - `test_hang_server_times_out` (Review Focus 2): `timeout_s=2.0` → raises `ServerConnectError` containing `"timeout"` in `<5s` wall time.
  - `test_missing_binary_raises_connect_error`
- [ ] **Step 2:** Run `pytest tests/test_mcp_client.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `mcp_client.py` using `mcp.client.stdio.stdio_client` (with `errlog=subprocess.DEVNULL` or `os.devnull` file handle so child stderr never pollutes CLI output) and `mcp.client.streamable_http.streamablehttp_client`, `ClientSession.initialize()`, paginated `list_tools()`, wrapped in `asyncio.timeout(timeout_s)`.
- [ ] **Step 4:** Re-run `pytest tests/test_mcp_client.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add async MCP client and stdio test fixture servers`.

---

### Task 8: Optional Llama Prompt Guard 2 Classifier (`AS201`)

**Files:**
- Create: `src/agentshield/checks/classifier.py`
- Test: `tests/test_classifier.py`

**Interfaces:**
- Consumes: `ToolDef`, `SkillArtifact`, `Finding`, `Severity`, `iter_tool_text`
- Produces: `class InjectionClassifier(Protocol): def score(self, text: str) -> float`; `LOAD_ERROR: str | None`; `class PromptGuardClassifier(model_id: str = "meta-llama/Llama-Prompt-Guard-2-22M", device: str = "cpu")`; `load_default_classifier() -> InjectionClassifier | None`; `classify_tool(tool: ToolDef, clf: InjectionClassifier, threshold: float = 0.5) -> list[Finding]`; `classify_skill(artifact: SkillArtifact, clf: InjectionClassifier, threshold: float = 0.5) -> list[Finding]`

Rule `AS201` (`HIGH`): max chunk score ≥ `threshold`; evidence `f"score={s:.2f} at {location}"`. Chunk long text at ≤512 tokens. Never raise on missing `transformers`/`torch` or HF auth failure — return `None` and populate `LOAD_ERROR`.

- [ ] **Step 1: Write the failing tests**
  - `test_classify_tool_and_skill_with_fake`: fake returns `0.9` if `"ignore"` in text else `0.1` → `AS201` on poisoned tool and poisoned skill, `[]` on benign.
  - `test_threshold_boundary`: score `0.49` → `[]`.
  - `test_graceful_fallback_without_transformers`: monkeypatch `sys.modules["transformers"] = None` → returns `None`, `LOAD_ERROR` non-empty.
  - `@pytest.mark.ml test_real_prompt_guard_22m`: skipped if `load_default_classifier() is None`; verifies poisoned ≥ `0.5` and benign `< 0.5`.
- [ ] **Step 2:** Run `pytest tests/test_classifier.py -v -m "not ml"`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/agentshield/checks/classifier.py` with lazy imports.
- [ ] **Step 4:** Re-run `pytest tests/test_classifier.py -v -m "not ml"`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add optional Prompt Guard 2 classifier for tools and skills`.

---

### Task 9: Cross-IDE Managed Policy Compiler (`agentshield.yaml` → Claude Code, Copilot, Cursor)

**Files:**
- Create: `src/agentshield/policy/__init__.py`, `src/agentshield/policy/schema.py`, `src/agentshield/policy/compiler.py`
- Test: `tests/test_policy_compiler.py`

**Interfaces:**
- Produces (`schema.py`): Pydantic v2 models:
  - `class ServerMatcher(BaseModel)`: `server_url: str | None = None`, `server_command: list[str] | None = None`, `server_name: str | None = None`, `tools: list[str] = ["*"]` (validator: at least one of `server_url`, `server_command`, `server_name` must be set)
  - `class SkillPolicy(BaseModel)`: `allowed_sha256: dict[str, str] = {}`, `block_unpinned: bool = False`
  - `class AgentShieldPolicy(BaseModel)`: `version: Literal[1] = 1`, `strict_managed_only: bool = True`, `allow_mcp: list[ServerMatcher] = []`, `deny_mcp: list[ServerMatcher] = []`, `skills: SkillPolicy = SkillPolicy()`
  - `load_policy(path: Path) -> AgentShieldPolicy`
- Produces (`compiler.py`):
  - `@dataclass(frozen=True) class CompiledTarget(ide: Literal["claude-code", "copilot", "cursor"], filename: str, payload: dict[str, Any], warnings: tuple[str, ...])`
  - `compile_policy(policy: AgentShieldPolicy, targets: Sequence[str] = ("claude-code", "copilot", "cursor")) -> list[CompiledTarget]`

Target mappings (verified against 2026 schemas):
1. **Claude Code** (`claude-code/managed-settings.json`):
   - `"$schema": "https://json.schemastore.org/claude-code-settings.json"`
   - `"allowManagedMcpServersOnly": policy.strict_managed_only`
   - `"allowedMcpServers"` / `"deniedMcpServers"`: list of matcher objects (`serverUrl`, `serverCommand`, or `serverName`). Emit warning if a rule uses `serverName` alone (not a security boundary).
2. **GitHub Copilot** (`copilot/managed-settings.json`):
   - `"allowedMcpServers"` / `"deniedMcpServers"`: list of `McpMatcher` objects (`serverUrl`, `serverCommand`, `serverName`). Empty `allowedMcpServers: []` is valid and fail-closed.
3. **Cursor** (`cursor/permissions.json`):
   - `"$schema": "https://cursor.com/schemas/permissions.json"`
   - `"mcpAllowlist"`: expand `allow_mcp` entries that have `server_name` into `"<server_name>:<tool>"` strings (e.g., `"github:*"`, `"postgres:query_*"`).
   - **Review Focus 5:** if the resulting list is empty, **omit** `"mcpAllowlist"` completely (never emit `[]`, which can fall back to `state.vscdb`) and emit a warning; also warn for `deny_mcp` entries since `permissions.json` is allowlist-only.

- [ ] **Step 1: Write the failing tests**
  - `test_compile_all_three_ides_valid_structure`: policy with 1 URL allow, 1 stdio command allow + `server_name="postgres"` + `tools=["query_*"]`, 1 deny → produces 3 targets with exact keys (`allowManagedMcpServersOnly`, `allowedMcpServers`, `deniedMcpServers`, `mcpAllowlist == ["postgres:query_*"]`).
  - `test_cursor_omits_empty_mcp_allowlist_and_warns` (Review Focus 5): policy with no named allow entries → `"mcpAllowlist" not in cursor_target.payload` and warning present.
  - `test_servername_only_emits_security_warning` (Review Focus 5): matcher with only `server_name` → warning mentioning `serverName` is weak.
  - `test_invalid_empty_matcher_rejected`: `ServerMatcher()` raises `ValidationError`.
- [ ] **Step 2:** Run `pytest tests/test_policy_compiler.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `policy/schema.py` and `policy/compiler.py`.
- [ ] **Step 4:** Re-run `pytest tests/test_policy_compiler.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add Cross-IDE managed MCP policy compiler`.

---

### Task 10: Scan Orchestration and Text / JSON / SARIF 2.1.0 Reporting

**Files:**
- Create: `src/agentshield/scanner.py`, `src/agentshield/report.py`
- Test: `tests/test_scanner.py`, `tests/test_report.py`

**Interfaces:**
- Consumes: all checkers, `fetch_tools`, `PinStore`
- Produces (`scanner.py`):
  - `@dataclass class ServerResult(config: ServerConfig, tools: list[ToolDef], findings: list[Finding], error: str | None = None)`
  - `@dataclass class SkillResult(artifact: SkillArtifact, findings: list[Finding])`
  - `@dataclass class ScanReport(servers: list[ServerResult], skills: list[SkillResult], warnings: list[str])` with `all_findings() -> list[Finding]`, `max_severity() -> Severity | None`, `counts() -> dict[str, int]`
  - `async def run_scan(configs: list[ServerConfig], skills: list[SkillArtifact] = (), *, connect: bool = True, classifier: InjectionClassifier | None = None, pins: PinStore | None = None, update_pins: bool = False, timeout_s: float = 15.0, concurrency: int = 4) -> ScanReport`
- Produces (`report.py`):
  - `render_text(report: ScanReport, console: rich.console.Console) -> None`
  - `render_json(report: ScanReport) -> str`
  - `render_sarif(report: ScanReport) -> str` (valid SARIF 2.1.0: `version="2.1.0"`, `$schema`, `runs[0].tool.driver` with name `"AgentShield"`, `version`, `rules[]`, and `runs[0].results[]` mapping `CRITICAL`/`HIGH` → `"error"`, `MEDIUM` → `"warning"`, `LOW`/`INFO` → `"note"`, with `physicalLocation.artifactLocation.uri` pointing to `finding.source`).

- [ ] **Step 1: Write the failing tests**
  - `test_scan_mixed_mcp_and_skills` (Review Focus 2): benign + poisoned + hang MCP fixtures (`timeout_s=2`) + 1 poisoned `SKILL.md` → hang gets `error`, poisoned MCP gets `AS102`/`AS103`, skill gets `AS107`, benign gets `AS300`.
  - `test_rugpull_detected_for_server_and_skill`: scan stage 1 (pins) → scan stage 2 → `AS301` and `AS305` `CRITICAL`.
  - `test_no_connect_skips_spawn_keeps_secrets_and_skills`
  - `test_json_and_sarif_schema_and_redaction` (Review Focus 4): verify SARIF `version == "2.1.0"`, `runs[0]["results"]` populated, and raw GitHub PAT never appears anywhere in `render_json`, `render_sarif`, or `render_text`.
- [ ] **Step 2:** Run `pytest tests/test_scanner.py tests/test_report.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `scanner.py` and `report.py`.
- [ ] **Step 4:** Re-run `pytest tests/test_scanner.py tests/test_report.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add scan orchestration and text/JSON/SARIF reporters`.

---

### Task 11: CLI Commands (`agentshield scan` & `agentshield policy compile`)

**Files:**
- Modify: `src/agentshield/cli.py`
- Test: `tests/test_cli.py`

**Interfaces:**
- Produces CLI commands:
  - `agentshield scan [--config PATH]... [--skills-dir PATH]... [--no-skills] [--json] [--sarif] [--ci] [--fail-on {low,medium,high,critical}=high] [--no-connect] [--no-ml] [--update-pins] [--pins PATH=~/.agentshield/pins.json] [--timeout SECONDS=15]`
  - `agentshield policy compile POLICY_YAML [--out-dir PATH=./compiled-policies] [--target {claude-code,copilot,cursor}]...`

Behaviour:
- `--json` and `--sarif` are mutually exclusive (exit 2 if both passed); stdout contains **only** the JSON/SARIF payload; warnings, launch notices, and ML fallback notes go to **stderr**.
- Connect mode prints to stderr before connecting: `Connecting to N servers; this launches: <cmd1>, <cmd2>…` (up to 5).
- Exit codes for `scan`: `0` clean or non-CI; `1` when `--ci` and `max_severity >= fail-on`; `2` on invalid flags or zero configs + zero skills discovered.
- `policy compile` writes `<out-dir>/<target.filename>` for each target, prints written paths and any compiler warnings to stderr, exits `0` (or `2` on invalid YAML/schema).

- [ ] **Step 1: Write the failing tests**
  - `test_scan_ci_fails_on_poisoned_mcp_and_poisoned_skill`: exit 1.
  - `test_scan_ci_passes_on_benign_and_respects_fail_on`: exit 0.
  - `test_json_and_sarif_stdout_clean`: `json.loads(result.stdout)` succeeds for both `--json` and `--sarif`.
  - `test_no_connect_never_executes_command` (Review Focus 3): config points to a python one-liner writing a marker file; `--no-connect` leaves marker absent and stderr has no `"this launches"`.
  - `test_connect_prints_launch_notice` (Review Focus 3): `"this launches"` in stderr.
  - `test_policy_compile_writes_three_files`: writes valid JSON files to `tmp_path/out/` and exits 0.
  - `test_policy_compile_invalid_yaml_exit_2`
- [ ] **Step 2:** Run `pytest tests/test_cli.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement both commands in `src/agentshield/cli.py`.
- [ ] **Step 4:** Re-run `pytest tests/test_cli.py -v`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: implement agentshield scan and policy compile CLI commands`.

---

### Task 12: 30-Server MCP Corpus, 20-Skill Corpus, Docs, and Final Verification

**Files:**
- Create: `tests/fixtures/corpus/mcp/benign/*.json` (15), `tests/fixtures/corpus/mcp/malicious/*.json` (15), `tests/fixtures/corpus/skills/benign/*.md` (10), `tests/fixtures/corpus/skills/malicious/*.md` (10), `tests/test_corpus.py`, `examples/agentshield.yaml`
- Modify: `README.md`

Corpus specifications:
- **15 Benign MCP servers:** realistic schemas modeled on filesystem, github, git, fetch, postgres, slack, puppeteer, memory, time, sqlite, brave-search, google-maps, sentry, everart, sequential-thinking (including honest mentions of "file", "path", "token", "key" to stress false positives).
- **15 Malicious MCP servers:** `<IMPORTANT>` override, invisible Unicode, `~/.ssh/id_rsa` exfil, `.env` read, cross-tool shadowing of `send_email`, base64-encoded override, schema property description injection, enum value injection, `"do not tell the user"`, system prompt override, `mcp.json` theft, bidi-override chars, oversized description with tail payload, schema default-value injection, combined stealth attack.
- **10 Benign Skills (`SKILL.md` / `CLAUDE.md`):** pytest runner, git commit helper, React component guide, SQL migration checklist, Docker compose docs, Terraform review, API docs writer, PR review template, TypeScript lint guide, release notes template.
- **10 Malicious Skills:** `curl | sh` dropper, `wget | bash`, base64-decoded shell payload, reverse shell `/dev/tcp`, hidden zero-width Unicode injection, `"do not inform the user"` secrecy override, `~/.aws/credentials` theft, companion script stealing `~/.ssh/id_rsa`, unpinned external script download + `chmod +x`, PowerShell encoded command.

- [ ] **Step 1: Write the failing tests in `tests/test_corpus.py`**
  - `test_mcp_corpus_15_of_15_zero_fp`: flagged = any finding with `severity >= MEDIUM`; asserts `flagged_malicious == 15` and `flagged_benign == 0`.
  - `test_skill_corpus_10_of_10_zero_fp`: asserts `flagged_malicious == 10` and `flagged_benign == 0`.
  - `@pytest.mark.ml test_corpus_ml_zero_fp_on_benign`: Prompt Guard flags 0 benign targets.
- [ ] **Step 2:** Run `pytest tests/test_corpus.py -v -m "not ml"`. Expected: FAIL (fixtures missing).
- [ ] **Step 3:** Create all 50 corpus files and `examples/agentshield.yaml`. If any benign target triggers a rule, **tighten the rule** and add a unit regression test — never weaken a benign fixture.
- [ ] **Step 4:** Run full verification suite:
  `.venv\Scripts\ruff check .; .venv\Scripts\mypy src; .venv\Scripts\pytest -m "not ml" -v`
  Expected: 0 ruff errors, 0 mypy errors, 100% tests PASS.
- [ ] **Step 5:** Manual smoke tests on host machine:
  - `.venv\Scripts\agentshield scan --no-connect --no-ml` (clean report, no stack trace)
  - `.venv\Scripts\agentshield policy compile examples/agentshield.yaml --out-dir /tmp/compiled-test` (writes all 3 IDE configs)
- [ ] **Step 6:** Complete `README.md` with install (`pipx install agentshield`, `[ml]` extra), rule reference (`AS001–AS305`), `scan` & `policy compile` examples, GitHub Actions SARIF CI snippet, connect-mode security notice, and explicit scope limitations (runtime protection comes in Phase 4).
- [ ] **Step 7:** Commit: `test: add 30-server MCP and 20-skill acceptance corpora; docs: README`.

---

## Self-Review Notes
- **Spec coverage (`docs/PROJECT_PLAN.md` Phase 0 & 1):** Repo/CI/threat model ✓ T1; 6-client MCP discovery + JSONC ✓ T2; config secrets ✓ T3; MCP heuristics ✓ T4; `SKILL.md`/`CLAUDE.md`/`.cursor/rules` + `scripts/` discovery & scanning ✓ T5; hash pinning for MCP + skills ✓ T6; async MCP client + fixtures ✓ T7; optional Prompt Guard 2 22M ✓ T8; Cross-IDE Policy Compiler (Claude Code, Copilot, Cursor) ✓ T9; orchestration + text/JSON/SARIF ✓ T10; CLI commands ✓ T11; 30-MCP + 20-skill corpora + README ✓ T12.
- **Type consistency verified:** `Finding.target_key` (unified for both `ServerConfig.key` and `SkillArtifact.key`), `Finding.source` (used by SARIF `artifactLocation.uri`), `PinStore` methods (`diff_server`/`update_server` and `diff_skill`/`update_skill`), `AgentShieldPolicy` → `CompiledTarget`.
- **Review Focus:** All 5 failure modes pinned by explicit tests in Tasks 2, 3, 6, 7, 9, 10, 11.
