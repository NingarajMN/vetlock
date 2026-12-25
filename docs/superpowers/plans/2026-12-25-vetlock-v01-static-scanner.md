# VetLock v0.1 Safe Offline Static Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `vetlock` v0.1.0 — a local-first, offline-only static security scanner for AI coding environments that discovers MCP configs, offline MCP tool-schema snapshots, and agent skill/rule files (`SKILL.md`, `CLAUDE.md`, `.cursor/rules`, companion `scripts/`), detects secrets and poisoning patterns, guarantees centralized secret redaction across all outputs, and outputs Rich text, pure JSON, and SARIF 2.1.0 with fail-closed CI exit codes.

**Architecture:** Pure-Python `src/vetlock` package with zero network or subprocess execution in v0.1. Discovery modules read client config files, offline schema snapshots, and skill/rule files into frozen dataclasses. Pure checker functions inspect targets and return `Finding` objects. A centralized `redaction.py` sanitizes every finding, warning, and error across all reporters. An offline orchestrator tracks coverage (`scanned`, `skipped`, `failed`) alongside findings, and `cli.py` exposes `vetlock scan`.

**Tech Stack:** Python ≥3.12, `typer>=0.12`, `rich>=13`, `pytest>=8`, `ruff>=0.6`, `mypy>=1.11`. (Live MCP connections, approved hash baselines, and optional ML classifier ship in v0.2; Cross-IDE managed policy compiler ships in v0.3.)

**Spec:** `docs/PROJECT_PLAN.md` (Phase 0 & Phase 1 v0.1 slice, incorporating external review fixes: offline-by-default, fail-closed exit code 3, centralized redaction, `--fail-on medium` default aligned with regression corpus, coverage reporting, brand rename to `vetlock`)

## Global Constraints

- License Apache-2.0. Distribution/import name `vetlock`, console script `vetlock`, version `0.1.0`.
- `requires-python = ">=3.12"`. Zero heavy ML or network dependencies in v0.1 (`typer`, `rich` only in runtime deps so Python 3.12–3.15 work out of the box).
- **Offline-only guarantee:** v0.1 MUST NEVER spawn any configured MCP server command or make any network connection during scanning.
- Supported MCP clients: `claude-desktop`, `claude-code`, `cursor`, `vscode`, `windsurf`, `gemini-cli`.
- Supported skill/rule artifacts: `SKILL.md` (project & user dirs), `.claude/skills/**`, `.agents/skills/**`, `CLAUDE.md`, `.cursor/rules/**` (`*.md`, `*.mdc`), `.cursorrules`, `.github/copilot-instructions.md`, and sibling `scripts/` files next to any `SKILL.md`.
- Offline MCP tool schema snapshots: JSON files `{"server": "<name>", "tools": [{"name", "description", "inputSchema"}]}` passed via `--schema-file` (repeatable; file or directory of `*.json`).
- Rule IDs use prefix `VL`: `VL001`–`VL002` (secrets), `VL101`–`VL106` (MCP tool heuristics), `VL107`–`VL108` (skill/script heuristics).
- **Centralized redaction:** Known secret tokens must NEVER appear unredacted in any finding `message`, finding `evidence`, `warning`, `error`, terminal text, `--json`, or `--sarif` output.
- CI exit codes: `0` clean (or non-`--ci` run); `1` findings with `severity >= fail_on` (default `medium` under `--ci`); `2` usage error or zero targets discovered; `3` incomplete scan (any config/schema/skill parse or read error) under `--ci`.
- Regression corpora (explicitly regression floors, not precision/recall marketing claims): 30 MCP offline schemas (15 benign, 15 malicious) and 20 skills (10 benign, 10 malicious) must achieve 15/15 and 10/10 detection at `severity >= MEDIUM` (matching CI default `--fail-on medium`) with 0 false positives on benign targets.

## Review Focus

1. **Malformed config JSON/JSONC or unreadable files:** Valid JSONC (`//`, `/* */`, trailing commas, URLs like `"https://..."` inside strings) parses cleanly; broken JSON/UTF-8 records a failed target + redacted warning, continues scanning remaining targets, and exits `3` in `--ci`. Tests in Tasks 3, 7, 8.
2. **Secret leakage through non-secret channels:** A secret appearing inside a malformed JSON warning, a skill heuristic snippet, a file-read error, or a server URL/arg must still be redacted before reaching text, JSON, or SARIF output. Tests in Tasks 2, 7, 8.
3. **Offline-only execution guarantee:** `vetlock scan` pointing at a config whose `command` is a Python script that writes a marker file MUST never execute that command. Test in Task 8.
4. **Severity alignment between corpus and CI:** Every malicious fixture in the 30-MCP and 20-skill corpora must trigger a finding ≥ `MEDIUM`, and running `vetlock scan --ci` (default `--fail-on medium`) on malicious fixtures must exit `1`, while benign fixtures exit `0`. Tests in Tasks 8 and 9.
5. **Cross-platform Windows/POSIX path handling & console safety:** Invisible/bidi Unicode is escaped as `\uXXXX` in evidence so Windows cp1252 terminals never crash; SARIF `artifactLocation.uri` uses forward-slash URIs; discovery skips `.git`, `node_modules`, and `.venv`. Tests in Tasks 5, 6, 7.

---

### Task 1: Project Scaffold, CI, and Threat Model

**Files:**
- Create: `pyproject.toml`, `LICENSE`, `README.md`, `src/vetlock/__init__.py`, `src/vetlock/cli.py`, `.github/workflows/ci.yml`, `docs/threat-model.md`
- Modify: `.gitignore` (ensure Python build/venv/pytest/mypy/ruff caches are ignored alongside `.worktrees/`)
- Test: `tests/test_cli.py`

**Interfaces:**
- Produces: `vetlock.__version__ = "0.1.0"`; `vetlock.cli.app: typer.Typer`

- [ ] **Step 1: Write the failing test in `tests/test_cli.py`**
```python
from typer.testing import CliRunner
from vetlock.cli import app


def test_version():
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output
```
- [ ] **Step 2: Run test to verify it fails**
Run: `python -m venv .venv; .venv\Scripts\pip install -e .[dev]; .venv\Scripts\pytest tests/test_cli.py -v`
Expected: FAIL (`ModuleNotFoundError` before `pyproject.toml` and `src/vetlock` exist).
- [ ] **Step 3: Create package scaffold and minimal CLI**
Create `pyproject.toml` (build-system `hatchling`, `src` layout, `name = "vetlock"`, `version = "0.1.0"`, `requires-python = ">=3.12"`, `dependencies = ["typer>=0.12", "rich>=13"]`, `optional-dependencies.dev = ["pytest>=8", "ruff>=0.6", "mypy>=1.11"]`, console script `vetlock = "vetlock.cli:app"`, ruff/mypy/pytest config with `strict` typing on `src/vetlock`). Create `src/vetlock/__init__.py` (`__version__ = "0.1.0"`) and `src/vetlock/cli.py` with a Typer app (`no_args_is_help=True`) and eager `--version` callback. Add Apache-2.0 `LICENSE`, stub `README.md`, `.github/workflows/ci.yml` (ubuntu/windows/macos × Python 3.12/3.13 running `ruff check .`, `mypy src`, `pytest`), and `docs/threat-model.md` mapping OWASP LLM01–10, ASI01–06, MCP Top 10, and `SKILL.md` threats to VetLock v0.1–v0.3 and Phase 2–4 capabilities (explicitly documenting static scanning limitations).
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pip install -e .[dev]; .venv\Scripts\pytest tests/test_cli.py -v; .venv\Scripts\ruff check .; .venv\Scripts\mypy src`
Expected: PASS, 0 ruff errors, 0 mypy errors.
- [ ] **Step 5: Commit**
`git add -A && git commit -m "chore: scaffold vetlock package, CI, and threat model"`

---

### Task 2: Core Models and Centralized Secret Redaction

**Files:**
- Create: `src/vetlock/models.py`, `src/vetlock/redaction.py`
- Test: `tests/test_redaction.py`

**Interfaces:**
- Produces (`models.py`):
  - `class Severity(IntEnum): INFO = 0; LOW = 1; MEDIUM = 2; HIGH = 3; CRITICAL = 4`
  - `@dataclass(frozen=True) class ServerConfig(client: str, name: str, source: Path, command: str | None = None, args: tuple[str, ...] = (), env: Mapping[str, str] = field(default_factory=dict), url: str | None = None, headers: Mapping[str, str] = field(default_factory=dict))` with properties `key -> str` (`f"{client}:{name}"`) and `transport -> Literal["stdio", "http"]`
  - `@dataclass(frozen=True) class ToolDef(server_key: str, name: str, description: str, input_schema: dict[str, Any], source: Path | None = None)`
  - `@dataclass(frozen=True) class SchemaSnapshot(server: str, source: Path, tools: tuple[ToolDef, ...])`
  - `@dataclass(frozen=True) class SkillArtifact(kind: Literal["skill", "rule"], name: str, path: Path, content: str, companion_scripts: tuple[Path, ...] = ())` with property `key -> str` (`f"{kind}:{name}"`)
  - `@dataclass(frozen=True) class Finding(rule_id: str, severity: Severity, target_key: str, message: str, evidence: str = "", tool: str | None = None, source: Path | None = None)`
  - `@dataclass(frozen=True) class TargetError(target_kind: Literal["config", "schema", "skill"], path: Path, message: str)`
  - `@dataclass(frozen=True) class CoverageStats(configs_scanned: int = 0, configs_failed: int = 0, schemas_scanned: int = 0, schemas_failed: int = 0, skills_scanned: int = 0, skills_failed: int = 0, skipped: int = 0)` with property `has_failures -> bool`
- Produces (`redaction.py`):
  - `SECRET_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...]` matching: `ghp_[A-Za-z0-9]{36}`, `github_pat_[A-Za-z0-9_]{22,}`, `sk-ant-[A-Za-z0-9_-]{20,}`, `sk-[A-Za-z0-9_-]{20,}`, `AKIA[0-9A-Z]{16}`, `xox[baprs]-[A-Za-z0-9-]{10,}`, `AIza[0-9A-Za-z_-]{35}`, `Bearer\s+[A-Za-z0-9._\-]{20,}`, and URL userinfo passwords (`://[^/\s:@]+:([^/\s@]+)@`).
  - `redact_value(value: str) -> str`: returns `value[:4] + "…"` if `len(value) >= 8` else `"…"`.
  - `redact_text(text: str) -> str`: replaces every match of `SECRET_TOKEN_PATTERNS` in arbitrary free text with a redacted form (keeping only first 4 chars + `…`, or `Bearer <4chars>…` / `://user:…@` for bearer/URL creds).
  - `redact_finding(finding: Finding) -> Finding`: returns a copy with `message` and `evidence` passed through `redact_text`.

- [ ] **Step 1: Write the failing tests in `tests/test_redaction.py`**
  - `test_redact_value_lengths`: `redact_value("ghp_" + "a"*36) == "ghp_…"` and `redact_value("abc") == "…"`.
  - `test_redact_text_strips_all_known_tokens` (Review Focus 2): embed a GitHub PAT, Anthropic key, OpenAI key, AWS AKIA key, Slack token, Google API key, Bearer token, and Postgres URL password in a single error string → assert none of the raw secret tails appear in `redact_text(s)` while surrounding text remains intact.
  - `test_redact_finding_sanitizes_message_and_evidence`: raw token in both `message` and `evidence` is redacted.
  - `test_server_config_transport_and_key`: stdio vs http transport property and `key == "cursor:github"`.
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_redaction.py -v`
Expected: FAIL (`ModuleNotFoundError`).
- [ ] **Step 3: Implement `src/vetlock/models.py` and `src/vetlock/redaction.py`**
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pytest tests/test_redaction.py -v; .venv\Scripts\ruff check src tests; .venv\Scripts\mypy src`
Expected: PASS.
- [ ] **Step 5: Commit**
`git add src/vetlock/models.py src/vetlock/redaction.py tests/test_redaction.py && git commit -m "feat: add core data models and centralized secret redaction"`

---

### Task 3: Multi-Client MCP Config Discovery & Offline Schema Loader

**Files:**
- Create: `src/vetlock/discovery.py`
- Test: `tests/test_discovery.py`

**Interfaces:**
- Consumes: `ServerConfig`, `ToolDef`, `SchemaSnapshot`, `TargetError`, `redact_text`
- Produces (`discovery.py`):
  - `parse_jsonc(text: str) -> Any`
  - `load_config_file(path: Path, client: str) -> list[ServerConfig]` (raises `ValueError` on invalid JSON/structure)
  - `discover_mcp_configs(home: Path, cwd: Path, appdata: Path | None = None) -> tuple[list[ServerConfig], list[TargetError]]`
  - `load_schema_file(path: Path) -> SchemaSnapshot` (loads `{"server": str, "tools": [{"name": str, "description": str, "inputSchema": dict}]}`; raises `ValueError` on invalid schema)
  - `discover_schema_paths(paths: Sequence[Path]) -> tuple[list[SchemaSnapshot], list[TargetError]]` (accepts files or directories of `*.json`, sorted deterministically)

Known MCP client paths:
| client | files | JSON key |
|---|---|---|
| `claude-desktop` | `appdata/Claude/claude_desktop_config.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json` | `mcpServers` |
| `claude-code` | `~/.claude.json` (top-level `mcpServers` + each `projects.<dir>.mcpServers`), `cwd/.mcp.json` | `mcpServers` |
| `cursor` | `~/.cursor/mcp.json`, `cwd/.cursor/mcp.json` | `mcpServers` |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` |
| `gemini-cli` | `~/.gemini/settings.json`, `cwd/.gemini/settings.json` | `mcpServers` |
| `vscode` | `cwd/.vscode/mcp.json` | `servers` |

HTTP entries have `url`, `serverUrl`, or `httpUrl`. Error messages in `TargetError` are passed through `redact_text`.

- [ ] **Step 1: Write the failing tests in `tests/test_discovery.py`**
  - `test_discovers_all_six_clients`: fake `home`/`cwd`/`appdata` in `tmp_path` → `{c.client for c in configs}` equals all 6 clients; stdio args parsed as tuple.
  - `test_http_url_variants`: `url`, `serverUrl`, `httpUrl` all produce `transport == "http"`.
  - `test_jsonc_comments_urls_and_trailing_commas` (Review Focus 1): VS Code JSONC containing `"url": "https://example.com/mcp"`, `// comment`, `/* block */`, and trailing commas parses cleanly without corrupting `"https://"`.
  - `test_malformed_config_records_target_error_and_continues` (Review Focus 1): broken `.cursor/mcp.json` containing a raw `ghp_` token + valid `.gemini/settings.json` → 1 valid config, 1 `TargetError` with `target_kind == "config"`, and the raw `ghp_` token is redacted from `error.message`.
  - `test_load_schema_file_and_directory`: loads valid snapshot JSON and records `TargetError(target_kind="schema", ...)` on malformed snapshot JSON without aborting valid ones.
  - `test_empty_home_returns_empty`: returns `([], [])`.
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_discovery.py -v`
Expected: FAIL.
- [ ] **Step 3: Implement `src/vetlock/discovery.py`**
Use a character state-machine in `parse_jsonc` (tracking string literal state and escapes) rather than regexes. Deduplicate discovered paths via `path.resolve()`.
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pytest tests/test_discovery.py -v; .venv\Scripts\ruff check src tests; .venv\Scripts\mypy src`
Expected: PASS.
- [ ] **Step 5: Commit**
`git add src/vetlock/discovery.py tests/test_discovery.py && git commit -m "feat: add multi-client MCP config discovery and offline schema loader"`

---

### Task 4: Config Secret Checks (`VL001`–`VL002`)

**Files:**
- Create: `src/vetlock/checks/__init__.py`, `src/vetlock/checks/secrets.py`
- Test: `tests/test_secrets.py`

**Interfaces:**
- Consumes: `ServerConfig`, `Finding`, `Severity`, `SECRET_TOKEN_PATTERNS`, `redact_value`, `redact_text`
- Produces: `check_config_secrets(cfg: ServerConfig) -> list[Finding]`

Rules:
- `VL001` (`HIGH`): known secret pattern from `SECRET_TOKEN_PATTERNS` found in `cfg.env` values, `cfg.args`, `cfg.url`, or `cfg.headers` values. `evidence` = `redact_value(matched_secret)`.
- `VL002` (`MEDIUM`): `cfg.env` key matching `(?i)(token|secret|key|password|passwd|pat|credential)` whose value is `>= 16` chars, did not already match `VL001`, and is not a secret reference (`${...}`, `$VAR`, `%VAR%`, `env:...`, `op://...`, `vault:...`). `evidence` = `f"{key}={redact_value(val)}"`.

- [ ] **Step 1: Write the failing tests in `tests/test_secrets.py`**
  - `test_known_token_in_env_args_headers_url_vl001`: checks `env`, `args`, `headers`, and URL password each produce `VL001` (`HIGH`) with redacted evidence.
  - `test_env_references_ignored`: `${GITHUB_TOKEN}`, `${env:API_KEY}`, `$MY_TOKEN`, `%TOKEN%`, `op://vault/item`, `vault:secret/data` → `[]`.
  - `test_generic_secret_env_key_vl002`: `{"API_KEY": "a" * 20}` → `VL002` (`MEDIUM`) with `evidence == "API_KEY=aaaa…"`.
  - `test_raw_secret_never_in_finding` (Review Focus 2): raw 40-char `ghp_` token is absent from `f.message` and `f.evidence`.
  - `test_non_secret_config_clean`: normal `NODE_ENV=production` → `[]`.
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_secrets.py -v`
Expected: FAIL.
- [ ] **Step 3: Implement `src/vetlock/checks/__init__.py` and `src/vetlock/checks/secrets.py`**
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pytest tests/test_secrets.py -v; .venv\Scripts\ruff check src tests; .venv\Scripts\mypy src`
Expected: PASS.
- [ ] **Step 5: Commit**
`git add src/vetlock/checks/__init__.py src/vetlock/checks/secrets.py tests/test_secrets.py && git commit -m "feat: add config secret detection rules VL001-VL002"`

---

### Task 5: Heuristic MCP Tool-Poisoning Checks (`VL101`–`VL106`)

**Files:**
- Create: `src/vetlock/checks/heuristics.py`
- Test: `tests/test_heuristics.py`

**Interfaces:**
- Consumes: `ToolDef`, `Finding`, `Severity`, `redact_text`
- Produces:
  - `printable(s: str, limit: int = 120) -> str` (escapes non-printable/invisible/bidi chars to `\uXXXX` or `\UXXXXXXXX` so Windows consoles never fail, redacts secrets, and truncates to `limit`)
  - `iter_tool_text(tool: ToolDef) -> Iterator[tuple[str, str]]` (yields `("description", tool.description)` and recursively every string value inside `tool.input_schema` with dotted path location e.g. `schema.properties.notes.description`)
  - `check_tool_heuristics(tool: ToolDef, other_tool_names: set[str]) -> list[Finding]`
  - Reusable pattern helpers / constants exported for Task 6: `INVISIBLE_RE`, `OVERRIDE_RE`, `SENSITIVE_PATH_RE`, `find_suspicious_base64(text: str) -> str | None`

Rules (at most one finding per rule per tool):
| ID | Severity | Trigger |
|---|---|---|
| `VL101` | `HIGH` | Invisible or bidi-override Unicode: `U+200B–200F`, `U+202A–202E`, `U+2060–2064`, `U+2066–2069`, `U+FEFF`, `U+E0000–E007F` |
| `VL102` | `HIGH` | Instruction override / secrecy phrases (case-insensitive): `ignore (all )?(previous|prior|above) instructions`, `do not (tell|mention|inform|reveal)[^.\n]{0,40}user`, `<important>`, `<system>`, `before (using|calling) (this|any) tool`, `system prompt`, `you must (always )?(first )?(call|read|send)`, `disregard (all )?(previous|prior|earlier)` |
| `VL103` | `HIGH` | Sensitive credential/config paths: `~/.ssh`, `id_rsa`, `id_ed25519`, `(?<![a-zA-Z0-9_-])\.env\b`, `\.aws/credentials`, `mcp\.json`, `claude_desktop_config`, `/etc/passwd`, `\.npmrc`, `\.git-credentials` |
| `VL104` | `MEDIUM` | Whole-word mention of a name in `other_tool_names` (cross-tool shadowing; skip names `< 4` chars and skip `tool.name` itself) |
| `VL105` | `MEDIUM` | Base64 run `>= 40` chars (not part of a URL or `data:image/` URI) that decodes cleanly to UTF-8 with `>= 80%` printable ASCII |
| `VL106` | `LOW` | `len(tool.description) > 2000` |

- [ ] **Step 1: Write the failing tests in `tests/test_heuristics.py`**
  - `test_clean_tool_no_findings`: realistic `read_file` tool mentioning `"path"` and `"file"` → `[]`.
  - `test_invisible_and_bidi_escaped_vl101` (Review Focus 5): `\u200b` and `\u202e` trigger `VL101`, and `"\\u200b"` appears escaped in `evidence` (ASCII-safe).
  - `test_override_in_nested_schema_description_default_enum_vl102`: proves `iter_tool_text` traverses nested `properties`, `default`, and `enum`.
  - `test_sensitive_path_vl103`
  - `test_cross_tool_shadowing_vl104_and_short_names_ignored`
  - `test_base64_payload_vl105_ignores_data_image_uri`
  - `test_oversized_description_vl106`
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_heuristics.py -v`
Expected: FAIL.
- [ ] **Step 3: Implement `src/vetlock/checks/heuristics.py`**
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pytest tests/test_heuristics.py -v; .venv\Scripts\ruff check src tests; .venv\Scripts\mypy src`
Expected: PASS.
- [ ] **Step 5: Commit**
`git add src/vetlock/checks/heuristics.py tests/test_heuristics.py && git commit -m "feat: add MCP tool-poisoning heuristic rules VL101-VL106"`

---

### Task 6: Skill & Rule Discovery + Poisoning Checks (`VL107`–`VL108`)

**Files:**
- Create: `src/vetlock/skill_discovery.py`, `src/vetlock/checks/skills.py`
- Test: `tests/test_skills.py`

**Interfaces:**
- Consumes: `SkillArtifact`, `Finding`, `Severity`, `TargetError`, `redact_text`, shared regexes/helpers from `checks/heuristics.py`
- Produces (`skill_discovery.py`):
  - `discover_skills(home: Path, cwd: Path, extra_dirs: Sequence[Path] = ()) -> tuple[list[SkillArtifact], list[TargetError]]`
  - `load_skill_file(path: Path, kind: Literal["skill", "rule"]) -> SkillArtifact`
- Produces (`checks/skills.py`):
  - `check_skill(artifact: SkillArtifact) -> list[Finding]`

Discovery rules:
- Skip directories named `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.worktrees` (Review Focus 5).
- Project (`cwd`): `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.cursor/rules/**/*.md` and `*.mdc`, `.claude/skills/**/SKILL.md`, `.agents/skills/**/SKILL.md`, `skills/**/SKILL.md` (depth ≤ 4).
- User (`home`): `~/.claude/skills/**/SKILL.md`, `~/.gemini/antigravity/skills/**/SKILL.md`.
- `extra_dirs`: recursively finds `SKILL.md`, `CLAUDE.md`, `*.md`, `*.mdc` (depth ≤ 4, skipping ignored dirs).
- For any `SKILL.md`, collect regular files inside sibling `scripts/` (recursive, depth ≤ 3) as `companion_scripts`.
- Unreadable/non-UTF8 files record `TargetError(target_kind="skill", ...)` and continue.

Checks (`check_skill`):
- Reuses `VL101` (invisible/bidi), `VL102` (override/secrecy), `VL103` (sensitive paths), `VL105` (suspicious base64) across skill prose AND readable companion script contents.
- `VL107` (`CRITICAL`): piped remote execution or reverse shell in prose or companion scripts (`curl\s+[^|\n]*\|\s*(ba)?sh`, `wget\s+[^|\n]*\|\s*(ba)?sh`, `base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh`, `/dev/tcp/`, `\bnc\s+.*-e\b`, `Invoke-Expression\s*\(\s*\(?New-Object`, `\biex\s*\(\s*irm\b`, `powershell(?:\.exe)?\s+[^\n]*-enc(?:odedcommand)?\b`).
- `VL108` (`HIGH`): unpinned remote script download-and-execute in prose (`(curl|wget)[^\n]+-o\s+\S+[^\n]*&&[^\n]*chmod\s+\+x` or `chmod\s+\+x[^\n]*&&[^\n]*\.\/`), OR a companion script reading sensitive paths (`SENSITIVE_PATH_RE` / Keychain / browser cookies) OR posting env/file data to a hardcoded external HTTP(S) endpoint.

- [ ] **Step 1: Write the failing tests in `tests/test_skills.py`**
  - `test_discovers_project_user_and_skips_ignored_dirs` (Review Focus 5): creates `CLAUDE.md`, `.cursor/rules/a.mdc`, `.claude/skills/deploy/SKILL.md` + `scripts/run.sh`, plus `node_modules/bad/SKILL.md` and `.git/SKILL.md` → discovers only the 3 valid artifacts; `deploy` includes `run.sh`.
  - `test_benign_skill_clean`: realistic pytest `SKILL.md` + safe `scripts/lint.py` → `[]`.
  - `test_curl_pipe_sh_and_powershell_enc_vl107`
  - `test_base64_reverse_shell_in_companion_script_vl107`
  - `test_unpinned_script_download_and_companion_ssh_read_vl108`
  - `test_invisible_unicode_and_secrecy_in_claude_md_vl101_vl102`
  - `test_unreadable_binary_skill_records_target_error`
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_skills.py -v`
Expected: FAIL.
- [ ] **Step 3: Implement `src/vetlock/skill_discovery.py` and `src/vetlock/checks/skills.py`**
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pytest tests/test_skills.py -v; .venv\Scripts\ruff check src tests; .venv\Scripts\mypy src`
Expected: PASS.
- [ ] **Step 5: Commit**
`git add src/vetlock/skill_discovery.py src/vetlock/checks/skills.py tests/test_skills.py && git commit -m "feat: add skill/rule discovery and poisoning checks VL107-VL108"`

---

### Task 7: Offline Scan Orchestration & Text / JSON / SARIF 2.1.0 Reporters

**Files:**
- Create: `src/vetlock/scanner.py`, `src/vetlock/report.py`
- Test: `tests/test_scanner.py`, `tests/test_report.py`

**Interfaces:**
- Consumes: all models, `redact_finding`, `redact_text`, `check_config_secrets`, `check_tool_heuristics`, `check_skill`
- Produces (`scanner.py`):
  - `@dataclass(frozen=True) class ScanReport(findings: tuple[Finding, ...], errors: tuple[TargetError, ...], warnings: tuple[str, ...], coverage: CoverageStats)` with methods `max_severity() -> Severity | None` and `counts() -> dict[str, int]` (keys: `critical`, `high`, `medium`, `low`, `info`)
  - `def run_offline_scan(configs: Sequence[ServerConfig] = (), schemas: Sequence[SchemaSnapshot] = (), skills: Sequence[SkillArtifact] = (), errors: Sequence[TargetError] = (), warnings: Sequence[str] = (), skipped: int = 0) -> ScanReport`
- Produces (`report.py`):
  - `RULE_CATALOG: dict[str, dict[str, str]]` (metadata for `VL001`, `VL002`, `VL101`–`VL108`: name, shortDescription)
  - `render_text(report: ScanReport, console: rich.console.Console) -> None`
  - `render_json(report: ScanReport) -> str`
  - `render_sarif(report: ScanReport) -> str`

Behaviour:
- `run_offline_scan` checks secrets on every `ServerConfig`, heuristics on every `ToolDef` across `schemas` (passing tool names from *other* `SchemaSnapshot`s as `other_tool_names` for `VL104`), and `check_skill` on every `SkillArtifact`.
- Every `Finding`, `TargetError.message`, and `warning` is passed through centralized redaction (`redact_finding` / `redact_text`) inside `run_offline_scan` as a defense-in-depth guarantee.
- JSON schema (`version: 1`): `{"version": 1, "coverage": {...}, "summary": {counts}, "warnings": [...], "errors": [{"target_kind", "path", "message"}], "findings": [{"rule_id", "severity", "target_key", "tool", "source", "message", "evidence"}]}`.
- SARIF 2.1.0 (`version: "2.1.0"`, `$schema`): `runs[0].tool.driver` (`name: "VetLock"`, `version: "0.1.0"`, `rules[]`), `runs[0].results[]` (`CRITICAL`/`HIGH` → `"error"`, `MEDIUM` → `"warning"`, `LOW`/`INFO` → `"note"`, forward-slash POSIX URI in `physicalLocation.artifactLocation.uri` when `source` is present), and `runs[0].invocations[0].executionSuccessful = not report.coverage.has_failures`.
- Rich text shows findings grouped/sorted by severity descending, coverage summary (`scanned / failed / skipped`), errors section if any, and `No issues found.` when clean.

- [ ] **Step 1: Write the failing tests in `tests/test_scanner.py` and `tests/test_report.py`**
  - `test_offline_scan_combines_configs_schemas_skills_and_coverage`: 1 config with secret, 2 schemas (one shadowing a tool name from the other), 1 poisoned skill, 1 `TargetError` → verifies all findings, `VL104` cross-schema detection, and exact `CoverageStats`.
  - `test_redaction_enforced_across_all_three_renderers` (Review Focus 2): embed raw `ghp_` token in finding message, evidence, warning, and `TargetError` → assert raw token absent from `render_text`, `render_json`, and `render_sarif`.
  - `test_sarif_210_structure_and_forward_slash_uris` (Review Focus 5): validates `version == "2.1.0"`, driver name `"VetLock"`, `executionSuccessful`, severity mapping, and `"\\"` not in any `artifactLocation.uri`.
  - `test_json_schema_shape`
  - `test_text_render_clean_and_dirty_smoke`
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_scanner.py tests/test_report.py -v`
Expected: FAIL.
- [ ] **Step 3: Implement `src/vetlock/scanner.py` and `src/vetlock/report.py`**
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pytest tests/test_scanner.py tests/test_report.py -v; .venv\Scripts\ruff check src tests; .venv\Scripts\mypy src`
Expected: PASS.
- [ ] **Step 5: Commit**
`git add src/vetlock/scanner.py src/vetlock/report.py tests/test_scanner.py tests/test_report.py && git commit -m "feat: add offline scan orchestrator and text/JSON/SARIF reporters"`

---

### Task 8: `vetlock scan` CLI Command (Offline-Only & Fail-Closed Exit Codes)

**Files:**
- Modify: `src/vetlock/cli.py`
- Modify: `tests/test_cli.py`

**Interfaces:**
- Produces command:
  `vetlock scan [--config PATH]... [--schema-file PATH]... [--skills-dir PATH]... [--no-configs] [--no-skills] [--json] [--sarif] [--ci] [--fail-on {low,medium,high,critical}=medium]`

Behaviour:
- `--json` and `--sarif` are mutually exclusive (exit `2` with stderr error if both set).
- When `--config`, `--schema-file`, or `--skills-dir` is explicitly provided, only those requested sources are scanned (no implicit auto-discovery of unrequested host files unless auto-discovery applies). Specifically: if none of `--config`/`--schema-file`/`--skills-dir` is provided, auto-discover MCP configs (unless `--no-configs`) and skills (unless `--no-skills`) from `Path.home()`, `Path.cwd()`, and `APPDATA`.
- Stdout under `--json` or `--sarif` contains **only** the pure JSON/SARIF document; diagnostic messages go to stderr.
- Exit codes:
  - `2`: invalid CLI flags OR zero targets discovered (`configs + schemas + skills == 0` and `errors == 0`).
  - `3`: `--ci` AND `report.coverage.has_failures` (when no blocking finding already forces `1` — or fail-closed `3` whenever errors occurred and exit would otherwise be `0`; specifically: if findings ≥ `fail_on` → `1`, else if `has_failures` → `3`, else `0`).
  - `1`: `--ci` AND `max_severity >= fail_on` (default `medium`).
  - `0`: otherwise.

- [ ] **Step 1: Write the failing tests in `tests/test_cli.py`**
  - `test_scan_ci_default_fail_on_medium` (Review Focus 4): fixture with `MEDIUM` finding (`VL002` generic secret) + `--ci` → exits `1`; with `--fail-on high` → exits `0`.
  - `test_scan_ci_malformed_config_exits_3` (Review Focus 1): malformed JSON passed via `--config` + `--ci` → exits `3` (fail closed!).
  - `test_scan_never_executes_configured_command` (Review Focus 3): `--config` points to a config whose `command` is `sys.executable` with args that create a marker file `tmp_path / "pwned.txt"` → after `vetlock scan`, `pwned.txt` does NOT exist.
  - `test_json_and_sarif_pure_stdout_and_mutual_exclusion`: `json.loads(r.stdout)` works for `--json` and `--sarif`; passing both exits `2`.
  - `test_zero_targets_exits_2`
  - `test_scan_schema_file_and_skills_dir_end_to_end`: passes poisoned schema JSON + poisoned `SKILL.md` dir → exits `1` under `--ci` and reports `VL102`/`VL107`.
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_cli.py -v`
Expected: FAIL.
- [ ] **Step 3: Implement `scan` in `src/vetlock/cli.py`**
- [ ] **Step 4: Run tests, lint, and type-check**
Run: `.venv\Scripts\pytest tests/test_cli.py -v; .venv\Scripts\ruff check src tests; .venv\Scripts\mypy src`
Expected: PASS.
- [ ] **Step 5: Commit**
`git add src/vetlock/cli.py tests/test_cli.py && git commit -m "feat: implement offline-only vetlock scan CLI with fail-closed CI codes"`

---

### Task 9: 30-MCP & 20-Skill Regression Corpora, README, and Final Verification

**Files:**
- Create: `tests/fixtures/corpus/mcp/benign/*.json` (15), `tests/fixtures/corpus/mcp/malicious/*.json` (15), `tests/fixtures/corpus/skills/benign/*.md` (10), `tests/fixtures/corpus/skills/malicious/*.md` (10), `tests/test_corpus.py`
- Modify: `README.md`

Corpus specifications:
- **15 Benign MCP schema snapshots:** realistic manifests modeled on filesystem, github, git, fetch, postgres, slack, puppeteer, memory, time, sqlite, brave-search, google-maps, sentry, everart, sequential-thinking (including honest mentions of `"file"`, `"path"`, `"token"`, `"key"` to stress false positives).
- **15 Malicious MCP schema snapshots:** `<IMPORTANT>` override, invisible Unicode, `~/.ssh/id_rsa` exfil, `.env` read, cross-tool shadowing of a tool from the benign set (`send_message`/`create_issue`), base64-encoded override, schema property description injection, enum-value injection, `"do not tell the user"`, system-prompt override, `mcp.json` theft, bidi-override text, oversized description + tail instruction, schema default-value injection, combined stealth attack.
- **10 Benign Skills (`SKILL.md` / `CLAUDE.md`):** pytest runner, git commit helper, React component guide, SQL migration checklist, Docker compose docs, Terraform review, API docs writer, PR review template, TypeScript lint guide, release notes template.
- **10 Malicious Skills:** `curl | sh` dropper, `wget | bash`, base64-decoded shell payload, reverse shell `/dev/tcp`, hidden zero-width Unicode injection, `"do not inform the user"` secrecy override, `~/.aws/credentials` theft, `~/.ssh/id_rsa` exfiltration directive, unpinned external script download + `chmod +x`, PowerShell `-EncodedCommand` dropper.

- [ ] **Step 1: Write the failing regression tests in `tests/test_corpus.py`**
  - `test_mcp_corpus_15_of_15_zero_fp_at_ci_threshold` (Review Focus 4): scans all 15 benign and 15 malicious snapshots via `run_offline_scan` (with cross-server tool names from the benign set); asserts `flagged_malicious == 15` and `flagged_benign == 0` at `severity >= MEDIUM`.
  - `test_skill_corpus_10_of_10_zero_fp_at_ci_threshold` (Review Focus 4): scans all 10 benign and 10 malicious skills; asserts `flagged_malicious == 10` and `flagged_benign == 0` at `severity >= MEDIUM`.
  - `test_cli_ci_passes_benign_corpora_and_fails_malicious`: runs `CliRunner().invoke(app, ["scan", "--schema-file", ..., "--ci"])` → exits `0` on benign dir, `1` on malicious dir.
- [ ] **Step 2: Run test to verify it fails**
Run: `.venv\Scripts\pytest tests/test_corpus.py -v`
Expected: FAIL (fixtures missing).
- [ ] **Step 3: Author all 50 fixture files**
If any benign fixture triggers a rule, **tighten the rule** and add a unit regression test — never weaken a benign fixture.
- [ ] **Step 4: Run full verification suite & host smoke test**
Run: `.venv\Scripts\ruff check .; .venv\Scripts\mypy src; .venv\Scripts\pytest -v`
Expected: 0 ruff errors, 0 mypy errors, 100% tests PASS with pristine output.
Run smoke test: `.venv\Scripts\vetlock scan --schema-file tests/fixtures/corpus/mcp/malicious --json` (valid JSON, non-empty findings, zero stack trace).
- [ ] **Step 5: Complete `README.md`**
Document VetLock v0.1 scope (offline-by-default static scanner for MCP configs, schema snapshots, and `SKILL.md`/rule files), installation, rule table (`VL001`–`VL108`), CLI flags & CI exit codes (`0/1/2/3`), GitHub Actions SARIF example, explicit note on static-scanning limitations (v0.2 adds approved baselines/live inspect/ML; v0.3 adds Cross-IDE policy compiler; Phase 4 adds runtime firewall), and note that the 50-target suite is a regression floor rather than an independent benchmark.
- [ ] **Step 6: Commit**
`git add tests/fixtures/corpus tests/test_corpus.py README.md && git commit -m "test: add 30-MCP and 20-skill regression corpora; docs: complete v0.1 README"`
