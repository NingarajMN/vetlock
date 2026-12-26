# VetLock v0.3.0 Cross-IDE Managed Policy Compiler Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `vetlock` v0.3.0 — a Cross-IDE Managed Policy Compiler (`vetlock policy compile`) and local policy checker (`vetlock policy check`) that translates one `vetlock.yaml` allow/deny policy into validated native managed configs for Claude Code, GitHub Copilot, and Cursor, with a structured Policy Compatibility Report and fail-closed `--strict` mode.

**Architecture:** Adds a pure-Python `src/vetlock/policy/` subpackage (`schema.py`, `compiler.py`, `validator.py`, `evaluator.py`) cleanly decoupled from `cli.py`. `schema.py` validates `vetlock.yaml` with Pydantic v2 (enforcing exactly one transport matcher key per rule). `compiler.py` emits target-specific payloads alongside a `CompatibilityReport` classifying every control as `supported`, `partial`, `unsupported`, or `requires_admin_deployment`. `validator.py` verifies every compiled JSON payload against native IDE invariants before atomic file writes. `evaluator.py` checks local MCP configs and skills directly against `vetlock.yaml` so teams can verify policy enforcement in CI without waiting for MDM rollout.

**Tech Stack:** Python ≥3.12, `typer>=0.12`, `rich>=13`, `pyyaml>=6.0`, `pydantic>=2.0`. Dev: `pytest>=8`, `pytest-asyncio>=0.24`, `ruff>=0.6`, `mypy>=1.11`, `types-PyYAML>=6.0`.

**Spec:** `docs/PROJECT_PLAN.md` (Phase 1 v0.3 slice + external review resolutions: single matcher per native entry, Policy Compatibility Report, fail-closed `--strict` mode rejecting silent omissions, native config validation, enterprise deployment docs)

## Global Constraints

- License Apache-2.0. Package `vetlock`, version `0.3.0`, `requires-python = ">=3.12"` (strictly Python 3.12-compatible stdlib APIs; `mypy --strict` with `python_version = "3.12"`).
- **Offline-only guarantee:** `vetlock policy compile` and `vetlock policy check` NEVER spawn MCP servers or make network calls.
- **Single-matcher invariant (Claude Code & Copilot):** Every `ServerRule` in `vetlock.yaml` MUST specify **exactly one** transport matcher: `server_url` XOR `server_command` XOR `server_name`. Optional `cursor_name` and `tools` are stored separately so native Claude Code and Copilot matchers NEVER contain multiple keys.
- **No silent security omission in `--strict` mode:** When `--strict` is set on `vetlock policy compile`, any `unsupported` compatibility item (e.g., `deny_mcp` targeting Cursor `permissions.json`, per-tool globs on Claude Code/Copilot, or `skills` rules with no native IDE equivalent) MUST fail closed with exit code `1` and write **zero** output files.
- **Cursor empty-array guard:** Never emit `"mcpAllowlist": []` in `cursor/permissions.json` (can trigger fallback to cached `state.vscdb`); omit `"mcpAllowlist"` when empty and emit an `unsupported` compatibility item.
- **Centralized redaction:** All error messages, warnings, compatibility notes, and compiled policy diagnostics must pass through `redact_text`.
- **Atomic file writes:** Compiled JSON files write via same-directory temp file + `os.replace`.

## Review Focus

1. **Multi-selector or empty `ServerRule` in `vetlock.yaml`:** A rule specifying both `server_url` and `server_command` (or none of the three) MUST be rejected at schema load time with a clear validation error (exit `2`). Test in Task 1.
2. **Claude Code `serverName` precedence trap:** Mixing `serverUrl`/`serverCommand` with `serverName` in `allowedMcpServers` causes Claude Code to ignore `serverName` fallback for that transport; the compiler MUST detect this and emit a `partial` compatibility warning (and `serverName`-only matchers always emit a weak-boundary warning). Test in Task 2.
3. **Silent omission under `--strict`:** Compiling a policy containing `deny_mcp` for `--target cursor --strict` MUST exit `1`, print the compatibility report explaining why, and leave `--out-dir` untouched (no partial files written). Tests in Tasks 2 and 5.
4. **Cursor empty `mcpAllowlist: []` pitfall:** Compiling a policy with no Cursor-named allow rules MUST omit `"mcpAllowlist"` (never emit `[]`), pass native validation, and record an `unsupported` compatibility item. Tests in Tasks 2 and 3.
5. **Local policy check (`vetlock policy check`) accuracy:** Wildcard `server_url` matching (`https://*.company.com/*`), exact `server_command` array matching, `deny_mcp` overriding `allow_mcp`, and `strict_managed_only` blocking unlisted servers must all be verified with fail-closed CI exit code `1`. Test in Task 4.

---

### File Structure Map

```text
src/vetlock/
├── policy/
│   ├── __init__.py          # Public exports
│   ├── schema.py            # Pydantic v2 models for vetlock.yaml + load_policy()
│   ├── compiler.py          # Compiles to Claude Code, Copilot, Cursor + CompatibilityReport
│   ├── validator.py         # Native schema validator for compiled IDE JSON payloads
│   └── evaluator.py         # Evaluates local ServerConfigs & SkillArtifacts against vetlock.yaml
└── cli.py                   # Adds `vetlock policy` sub-app: `compile` & `check`

examples/
└── vetlock.yaml             # Complete annotated starter policy

docs/
└── enterprise-deployment.md # MDM/admin deployment paths & enforcement verification guide

tests/
├── test_policy_schema.py
├── test_policy_compiler.py
├── test_policy_validator.py
└── test_policy_evaluator.py
```

---

### Task 1: Policy YAML Schema & Loader (`policy/schema.py`)

**Files:**
- Modify: `pyproject.toml` (add `pyyaml>=6.0`, `pydantic>=2.0` to `dependencies`; add `types-PyYAML>=6.0` to `dev`)
- Create: `src/vetlock/policy/__init__.py`, `src/vetlock/policy/schema.py`
- Test: `tests/test_policy_schema.py`

**Interfaces:**
- Consumes: `redact_text`
- Produces (`schema.py`):
  - `class PolicyLoadError(ValueError)` (message always redacted)
  - `class ServerRule(BaseModel)`: `model_config = ConfigDict(extra="forbid")`
    - `server_url: str | None = None` (non-empty, must start with `http://` or `https://` when set)
    - `server_command: list[str] | None = None` (non-empty list of non-empty strings when set)
    - `server_name: str | None = None` (non-empty string matching `^[a-zA-Z0-9._-]+$` when set)
    - `cursor_name: str | None = None` (optional Cursor server label for `permissions.json`)
    - `tools: list[str] = Field(default_factory=lambda: ["*"])` (non-empty list of non-empty tool names/globs)
    - `@model_validator(mode="after")` enforcing **exactly one** of `server_url`, `server_command`, `server_name` is set (Review Focus 1)
    - property `matcher_kind -> Literal["server_url", "server_command", "server_name"]`
  - `class SkillPolicy(BaseModel)`: `model_config = ConfigDict(extra="forbid")`
    - `allowed_sha256: dict[str, str] = Field(default_factory=dict)` (64-char lowercase hex SHA-256 values)
    - `block_unpinned: bool = False`
  - `class VetLockPolicy(BaseModel)`: `model_config = ConfigDict(extra="forbid")`
    - `version: Literal[1] = 1`
    - `strict_managed_only: bool = True`
    - `allow_mcp: list[ServerRule] = Field(default_factory=list)`
    - `deny_mcp: list[ServerRule] = Field(default_factory=list)`
    - `skills: SkillPolicy = Field(default_factory=SkillPolicy)`
  - `def load_policy(path: Path) -> VetLockPolicy` (uses `yaml.safe_load`, wraps `OSError`, `yaml.YAMLError`, `ValidationError` into redacted `PolicyLoadError`)

- [ ] **Step 1: Write the failing tests in `tests/test_policy_schema.py`**
  - `test_load_valid_policy_yaml`: loads URL allow, stdio command allow with `cursor_name` + `tools`, deny rule, and `skills` policy cleanly.
  - `test_rejects_zero_or_multiple_transport_matchers` (Review Focus 1): `ServerRule()` and `ServerRule(server_url="https://x", server_command=["npx", "a"])` raise `ValidationError`.
  - `test_rejects_invalid_url_scheme_empty_command_unknown_fields_bad_sha256`: `file://...`, `server_command=[]`, extra YAML keys, and non-64-hex SHA-256 raise `PolicyLoadError`/`ValidationError`.
  - `test_load_policy_redacts_secrets_in_errors`: malformed YAML containing a `ghp_` token raises `PolicyLoadError` with raw token redacted.
- [ ] **Step 2:** Run `pytest tests/test_policy_schema.py -v`. Expected: FAIL.
- [ ] **Step 3:** Update `pyproject.toml` and implement `src/vetlock/policy/__init__.py` and `src/vetlock/policy/schema.py`.
- [ ] **Step 4:** Run `pytest -m "not ml" -v`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add VetLockPolicy YAML schema and loader`.

---

### Task 2: Cross-IDE Policy Compiler & Compatibility Report (`policy/compiler.py`)

**Files:**
- Create: `src/vetlock/policy/compiler.py`
- Test: `tests/test_policy_compiler.py`

**Interfaces:**
- Consumes: `VetLockPolicy`, `ServerRule`, `redact_text`
- Produces (`compiler.py`):
  - `TargetIDE = Literal["claude-code", "copilot", "cursor"]`
  - `ALL_TARGETS: tuple[TargetIDE, ...] = ("claude-code", "copilot", "cursor")`
  - `SupportLevel = Literal["supported", "partial", "unsupported", "requires_admin_deployment"]`
  - `@dataclass(frozen=True) class CompatibilityItem(ide: TargetIDE, control: str, status: SupportLevel, detail: str)`
  - `@dataclass(frozen=True) class CompiledTarget(ide: TargetIDE, filename: str, payload: dict[str, Any], compatibility: tuple[CompatibilityItem, ...])`
  - `@dataclass(frozen=True) class CompileResult(targets: tuple[CompiledTarget, ...])` with properties `has_unsupported -> bool` and `unsupported_items -> tuple[CompatibilityItem, ...]`
  - `def compile_policy(policy: VetLockPolicy, targets: Sequence[TargetIDE] = ALL_TARGETS) -> CompileResult`

Target compilation rules:
1. **`claude-code` (`claude-code/managed-settings.json`):**
   - `"$schema": "https://json.schemastore.org/claude-code-settings.json"`
   - `"allowManagedMcpServersOnly": policy.strict_managed_only` → `CompatibilityItem(..., "strict_managed_only", "requires_admin_deployment", ...)`
   - `"allowedMcpServers"` / `"deniedMcpServers"`: each entry has **exactly one** key (`"serverUrl"`, `"serverCommand"`, or `"serverName"`).
   - If any entry uses `server_name` alone: record `partial` warning (`serverName` is a user-chosen label, not a security boundary).
   - If `allow_mcp` mixes `server_name` with `server_url` or `server_command` (Review Focus 2): record `partial` warning explaining Claude Code ignores `serverName` fallback for transports that have structural matchers.
   - If any rule specifies `tools != ["*"]`: record `unsupported` (`managed-settings.json` governs servers, not per-tool globs).
   - If `policy.skills.allowed_sha256` or `policy.skills.block_unpinned`: record `unsupported` (enforced by `vetlock policy check` / `vetlock pin`, not native IDE MCP settings).
2. **`copilot` (`copilot/managed-settings.json`):**
   - `"allowedMcpServers"` / `"deniedMcpServers"`: each entry has **exactly one** key (`"serverUrl"`, `"serverCommand"`, or `"serverName"`). Empty `"allowedMcpServers": []` is valid and fail-closed.
   - Record `requires_admin_deployment` for enterprise managed settings delivery, `partial` noting built-in GitHub MCP server exemption, `partial` for any `server_name` rule, `unsupported` for `tools != ["*"]` and `skills` policy, and `partial` if `strict_managed_only=False` (Copilot managed settings are always fail-closed when `allowedMcpServers` is set).
3. **`cursor` (`cursor/permissions.json`):**
   - `"$schema": "https://cursor.com/schemas/permissions.json"`
   - Expand `allow_mcp` rules that have `cursor_name` or `server_name` into `"<name>:<tool>"` strings (deduplicated, order-preserving).
   - **Review Focus 4:** If the expanded list is empty, **omit** `"mcpAllowlist"` (never emit `[]`) and record `unsupported` (`"No Cursor-named allow rules; omitted mcpAllowlist to avoid state.vscdb fallback"`).
   - For `allow_mcp` rules with `server_url`/`server_command` and no `cursor_name`: record `unsupported` (requires Cursor Enterprise admin policy / MDM `mcp.json`).
   - For any `deny_mcp` rule: record `unsupported` (`permissions.json` is allowlist-only; deny requires Cursor Enterprise admin controls).
   - For `strict_managed_only` and `skills`: record `requires_admin_deployment` / `unsupported`.

- [ ] **Step 1: Write the failing tests in `tests/test_policy_compiler.py`**
  - `test_compile_all_three_ides_single_key_matchers`: verifies exact schemas, single key per matcher in Claude Code & Copilot, and `"postgres:query_*"` in Cursor `mcpAllowlist`.
  - `test_claude_code_mixed_servername_and_structural_matcher_warns_partial` (Review Focus 2)
  - `test_cursor_omits_empty_mcp_allowlist_and_marks_unsupported` (Review Focus 4)
  - `test_deny_mcp_and_tool_globs_flagged_unsupported_for_strict_mode` (Review Focus 3)
  - `test_skills_policy_flagged_unsupported_across_native_ide_targets`
- [ ] **Step 2:** Run `pytest tests/test_policy_compiler.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/policy/compiler.py`.
- [ ] **Step 4:** Run `pytest -m "not ml" -v`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add Cross-IDE policy compiler and compatibility report`.

---

### Task 3: Native Compiled-Config Validator (`policy/validator.py`)

**Files:**
- Create: `src/vetlock/policy/validator.py`
- Test: `tests/test_policy_validator.py`

**Interfaces:**
- Consumes: `CompiledTarget`, `TargetIDE`
- Produces (`validator.py`):
  - `class CompiledPolicyValidationError(ValueError)`
  - `def validate_compiled_target(target: CompiledTarget) -> list[str]` (returns list of validation error strings; empty list = valid)
  - `def assert_valid_compiled_target(target: CompiledTarget) -> None` (raises `CompiledPolicyValidationError` if non-empty)

Checks per IDE:
- `claude-code`: `$schema` string, `allowManagedMcpServersOnly` is `bool`, `allowedMcpServers`/`deniedMcpServers` are lists of dicts where **each dict has `len(entry) == 1`** and key in `{"serverUrl", "serverCommand", "serverName"}`, `serverCommand` is non-empty `list[str]`, `serverUrl`/`serverName` is non-empty `str`.
- `copilot`: `allowedMcpServers`/`deniedMcpServers` are lists of single-key dicts (`serverUrl`, `serverCommand`, `serverName`) with valid value types.
- `cursor`: `$schema` string; if `"mcpAllowlist"` is present, it MUST be a **non-empty** `list[str]` where every element contains `":"` (`<server>:<tool>`).

- [ ] **Step 1: Write the failing tests in `tests/test_policy_validator.py`**
  - `test_validates_compiler_outputs_cleanly`: every target produced by `compile_policy` passes with `[]`.
  - `test_rejects_multi_key_claude_and_copilot_matchers`
  - `test_rejects_cursor_empty_mcp_allowlist` (Review Focus 4)
  - `test_rejects_invalid_cursor_allowlist_entry_without_colon`
- [ ] **Step 2:** Run `pytest tests/test_policy_validator.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/policy/validator.py`.
- [ ] **Step 4:** Run `pytest -m "not ml" -v`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add native compiled IDE config validator`.

---

### Task 4: Local Policy Evaluator (`policy/evaluator.py`, Rules `VL401`–`VL404`)

**Files:**
- Create: `src/vetlock/policy/evaluator.py`
- Modify: `src/vetlock/report.py` (add `VL401`–`VL404` to `RULE_CATALOG`)
- Test: `tests/test_policy_evaluator.py`

**Interfaces:**
- Consumes: `VetLockPolicy`, `ServerRule`, `ServerConfig`, `SkillArtifact`, `Finding`, `Severity`, `skill_hash`, `redact_text`
- Produces (`evaluator.py`):
  - `def matches_server_rule(cfg: ServerConfig, rule: ServerRule) -> bool`
    - `server_url`: `cfg.url is not None` and `fnmatch.fnmatchcase(cfg.url, rule.server_url)`
    - `server_command`: `cfg.command is not None` and `[cfg.command, *cfg.args] == rule.server_command`
    - `server_name`: `cfg.name == rule.server_name`
  - `def evaluate_policy(policy: VetLockPolicy, configs: Sequence[ServerConfig] = (), skills: Sequence[SkillArtifact] = ()) -> list[Finding]`

Policy evaluation rules (all `target_key`/`evidence` redacted):
- `VL401` (`HIGH`): MCP server matches a `deny_mcp` rule (`deny_mcp` always overrides `allow_mcp`).
- `VL402` (`HIGH`): `policy.strict_managed_only` is `True` and MCP server does not match any `allow_mcp` rule.
- `VL403` (`CRITICAL`): Skill/rule matches a key in `policy.skills.allowed_sha256` (by `artifact.name` or `artifact.key`), but `skill_hash(artifact)` does NOT match the pinned SHA-256.
- `VL404` (`MEDIUM`): `policy.skills.block_unpinned` is `True` and skill/rule is not listed in `policy.skills.allowed_sha256`.

- [ ] **Step 1: Write the failing tests in `tests/test_policy_evaluator.py`**
  - `test_url_wildcard_and_exact_command_allow_pass` (Review Focus 5)
  - `test_deny_overrides_allow_vl401` (Review Focus 5)
  - `test_unlisted_server_blocked_under_strict_managed_only_vl402_and_allowed_when_false` (Review Focus 5)
  - `test_skill_sha256_mismatch_vl403_and_unpinned_skill_vl404`
- [ ] **Step 2:** Run `pytest tests/test_policy_evaluator.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/policy/evaluator.py` and add `VL401`–`VL404` to `RULE_CATALOG` in `src/vetlock/report.py`.
- [ ] **Step 4:** Run `pytest -m "not ml" -v`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add local policy evaluator (VL401-VL404)`.

---

### Task 5: CLI Integration (`vetlock policy compile` & `vetlock policy check`)

**Files:**
- Modify: `src/vetlock/cli.py`
- Modify: `tests/test_cli.py`

**Interfaces:**
- Produces Typer sub-app `policy_app = typer.Typer(name="policy", no_args_is_help=True)` attached via `app.add_typer(policy_app, name="policy")`:
  - `vetlock policy compile POLICY_YAML [--out-dir PATH=./compiled-policies] [--target {claude-code,copilot,cursor}]... [--strict] [--json]`:
    - Loads `POLICY_YAML` via `load_policy` (invalid YAML/schema → redacted stderr error, exit `2`).
    - Validates `--target` values (invalid target → stderr error, exit `2`).
    - Compiles targets via `compile_policy`, runs `assert_valid_compiled_target` on every target.
    - Under `--strict` with `result.has_unsupported`: renders Compatibility Report (Rich table or pure JSON stdout), writes **zero** files to `--out-dir`, exits `1` (Review Focus 3).
    - Otherwise writes each `<out-dir>/<target.filename>` atomically (temp file + `os.replace`), renders Compatibility Report + written paths (pure JSON stdout under `--json`), exits `0`.
  - `vetlock policy check POLICY_YAML [--config PATH]... [--skills-dir PATH]... [--no-configs] [--no-skills] [--json] [--sarif] [--ci] [--fail-on {low,medium,high,critical}=medium]`:
    - Loads `POLICY_YAML` (exit `2` on invalid policy), discovers MCP configs and skills (explicit vs auto-discovery matching `vetlock scan`), runs `evaluate_policy`, wraps results in a `ScanReport`, renders via `render_text`/`render_json`/`render_sarif`, and applies the same fail-closed CI exit codes (`0/1/2/3`).

- [ ] **Step 1: Write the failing tests in `tests/test_cli.py`**
  - `test_policy_compile_writes_three_valid_json_files_and_json_report`
  - `test_policy_compile_strict_fails_closed_without_writing_files` (Review Focus 3)
  - `test_policy_compile_invalid_yaml_exits_2`
  - `test_policy_check_ci_blocks_denied_and_unlisted_servers_and_passes_approved` (Review Focus 5)
  - `test_policy_check_sarif_and_json_pure_stdout`
- [ ] **Step 2:** Run `pytest tests/test_cli.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `policy_app` (`compile` and `check`) in `src/vetlock/cli.py`.
- [ ] **Step 4:** Run `pytest -m "not ml" -v`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add vetlock policy compile and policy check CLI commands`.

---

### Task 6: Examples, Enterprise Deployment Guide, Version Bump (`0.3.0`) & Docs

**Files:**
- Create: `examples/vetlock.yaml`, `docs/enterprise-deployment.md`
- Modify: `pyproject.toml` (`version = "0.3.0"`), `src/vetlock/__init__.py` (`__version__ = "0.3.0"`), `README.md`, `docs/threat-model.md`, `tests/test_cli.py` (update `test_version` to `"0.3.0"`)

- [ ] **Step 1:** Author `examples/vetlock.yaml` (realistic multi-IDE policy using `server_url`, `server_command`, `cursor_name`, `tools`, `deny_mcp`, and `skills`) and verify `vetlock policy compile examples/vetlock.yaml` succeeds in a test.
- [ ] **Step 2:** Author `docs/enterprise-deployment.md` covering macOS/Windows/Linux MDM paths for Claude Code (`managed-settings.json`), GitHub Copilot (`copilot/managed-settings.json`), and Cursor (`permissions.json` + Enterprise Admin MCP controls), plus a concrete post-deployment enforcement verification checklist.
- [ ] **Step 3:** Bump version to `0.3.0` in `pyproject.toml` and `src/vetlock/__init__.py`, update `README.md` and `docs/threat-model.md` with `vetlock policy compile`, `vetlock policy check`, `VL401`–`VL404`, and Compatibility Report usage.
- [ ] **Step 4:** Run full verification suite:
  `.venv\Scripts\python.exe -m pytest -m "not ml" -v; .venv\Scripts\python.exe -m ruff check .; .venv\Scripts\python.exe -m mypy src`
  Expected: 100% PASS, 0 ruff errors, 0 mypy errors.
- [ ] **Step 5:** Commit: `chore: bump to v0.3.0, add example policy and enterprise deployment docs`.

---

## Self-Review Notes
- **Spec coverage (v0.3):** Canonical `vetlock.yaml` with single-matcher enforcement ✓ T1; Cross-IDE compiler (Claude Code, Copilot, Cursor) + Policy Compatibility Report (`supported`/`partial`/`unsupported`/`requires_admin_deployment`) + `--strict` fail-closed ✓ T2, T5; native compiled-config validator ✓ T3; local policy evaluator (`VL401`–`VL404`) + `vetlock policy check` ✓ T4, T5; `examples/vetlock.yaml`, `docs/enterprise-deployment.md`, `0.3.0` bump ✓ T6.
- **Type consistency verified:** `VetLockPolicy`, `ServerRule`, `SkillPolicy`, `CompiledTarget`, `CompileResult`, `CompatibilityItem`, `validate_compiled_target`, `evaluate_policy` align across Tasks 1–5.
- **Review Focus:** All 5 failure modes pinned by explicit tests in Tasks 1–5.
