# VetLock v0.2.0 Integrity Baselines, Explicit Live MCP & Optional ML Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `vetlock` v0.2.0 — adding project-scoped SHA-256 integrity baselines (`vetlock pin`, detecting MCP rug pulls `VL301`–`VL303` and skill/script mutations `VL305`), explicit opt-in live MCP `tools/list` inspection (`vetlock scan --connect` over stdio and Streamable HTTP), optional Llama Prompt Guard 2 (`[ml]` extra, `VL201`), and the SARIF URI redaction-order fix parked from v0.1.

**Architecture:** Extends the v0.1 `src/vetlock` package while preserving the **offline-only default** of `vetlock scan`. Live MCP protocol transport (`mcp>=1.10`) lives in an optional `[live]` extra (`mcp_client.py` with lazy import) and ML classification (`transformers>=4.44`, `torch`) lives in `[ml]` (`checks/classifier.py` with lazy import), keeping base `vetlock` zero-network and Python 3.12–3.15 compatible. `PinStore` (`pins.py`) uses atomic temp-file replacement and project-scoped keys (`sha256(resolved_source)[:12]:<target_key>`), and `scan` is strictly read-only on `pins.json` — baseline approval requires explicit `vetlock pin`, which refuses to approve targets with unresolved `HIGH`/`CRITICAL` findings unless `--force` is passed.

**Tech Stack:** Python ≥3.12, `typer>=0.12`, `rich>=13`. Optional `[live]`: `mcp>=1.10`. Optional `[ml]`: `transformers>=4.44`, `torch`. Dev: `pytest>=8`, `pytest-asyncio>=0.24`, `ruff>=0.6`, `mypy>=1.11`.

**Spec:** `docs/PROJECT_PLAN.md` (Phase 1 v0.2 slice + v0.1 external review resolutions: offline-by-default, project-scoped pin keys, no silent TOFU auto-pinning, fail-closed exit code 3 on connect/timeout errors)

## Global Constraints

- License Apache-2.0. Package `vetlock`, version `0.2.0`, `requires-python = ">=3.12"` (strictly Python 3.12-compatible stdlib APIs; `mypy --strict` with `python_version = "3.12"`).
- **Offline-by-default guarantee preserved:** `vetlock scan` NEVER launches MCP server commands or loads ML models unless explicitly opted in via `--connect` / `--ml`.
- **No silent TOFU auto-pinning:** `vetlock scan` is strictly read-only on `pins.json`. Unpinned targets emit `VL300`/`VL304` (`INFO`). Baselines are written ONLY by `vetlock pin` (which refuses targets with unresolved `HIGH`/`CRITICAL` findings unless `--force` is set).
- **Project-scoped pin keys:** Pin keys include canonicalized resolved source-path identity (`sha256(resolved_source_posix)[:12]:<target_key>`) alongside human-readable `source` metadata so two projects sharing server name `github` or file `CLAUDE.md` never collide.
- **Pins file default:** `~/.vetlock/pins.json`. Atomic writes via same-directory temp file + `os.replace`. Corrupt files are backed up to `pins.json.corrupt-<timestamp>`, emit a warning, and load empty.
- **Centralized redaction across all channels:** All live connection errors, classifier evidence, pin warnings, and SARIF URIs (redacted *before* `as_uri()`/`quote()`) must never leak raw secrets.
- **Fail-closed CI exit codes:** `0` clean / non-CI; `1` finding `>= fail_on` (default `medium` under `--ci`); `2` invalid flags, missing optional `[live]` extra when `--connect` is passed, or zero targets; `3` incomplete scan (including live MCP connect/timeout errors) under `--ci`.
- **Rule IDs added in v0.2:** `VL201` (`HIGH`, Prompt Guard 2 injection score), `VL300` (`INFO`, unpinned MCP server), `VL301` (`CRITICAL`, MCP tool definition changed — rug pull), `VL302` (`MEDIUM`, new MCP tool added since pinned), `VL303` (`LOW`, pinned MCP tool removed), `VL304` (`INFO`, unpinned skill/rule), `VL305` (`CRITICAL`, skill or companion script changed since pinned).

## Review Focus

1. **Cross-project pin collisions:** Two separate repos both defining `.mcp.json` server `github` or `CLAUDE.md` must produce distinct pin keys and never trigger false `VL301`/`VL305` rug-pull alerts on each other. Test in Task 1.
2. **TOFU poisoning refusal on `vetlock pin`:** Running `vetlock pin` on a poisoned server or skill (`HIGH`/`CRITICAL` finding) must refuse to write its baseline and exit `1`, while benign targets in the same run (or `--force`) behave explicitly as specified. Tests in Tasks 1 and 5.
3. **Hanging/crashing live MCP servers:** A server that hangs past `--timeout` or exits with non-zero code must raise `ServerConnectError`, become a redacted `TargetError`, allow sibling servers to finish scanning, and exit `3` under `--ci`. Tests in Tasks 2 and 6.
4. **Pure stdout under `--connect` + `--json`/`--sarif`:** Launch notices (`Connecting to N servers; this launches: ...`) and child server stderr MUST NEVER pollute stdout; `json.loads(result.stdout)` must always succeed. Tests in Tasks 2, 5, and 6.
5. **SARIF URI redaction for space-delimited tokens (`Bearer <token>`):** Redacting the path string *before* `as_uri()`/`quote()` ensures `Bearer eyJ...` inside a path is redacted before space→`%20` encoding, and `…` is cleanly percent-encoded. Test in Task 4.

---

### File Structure Map

```text
src/vetlock/
├── pins.py                  # Project-scoped atomic PinStore (VL300–VL305)
├── mcp_client.py            # Explicit async stdio / Streamable HTTP tools/list fetcher ([live])
├── checks/
│   └── classifier.py        # Optional Llama Prompt Guard 2 22M classifier ([ml], VL201)
├── scanner.py               # Extend with pins, classifier, and async run_live_scan()
├── report.py                # Fix SARIF URI redaction order + add VL201, VL300–VL305 to RULE_CATALOG
└── cli.py                   # Extend `scan` (--connect, --pins, --no-pins, --ml, --timeout) + add `vetlock pin`

tests/
├── fixtures/servers/        # benign_server.py, poisoned_server.py, rugpull_server.py, hang_server.py
├── test_pins.py
├── test_mcp_client.py
├── test_classifier.py
└── test_live_e2e.py
```

---

### Task 1: Project-Scoped Atomic Hash Baselines (`pins.py`)

**Files:**
- Create: `src/vetlock/pins.py`
- Test: `tests/test_pins.py`

**Interfaces:**
- Consumes: `ToolDef`, `SkillArtifact`, `Finding`, `Severity`, `redact_text`
- Produces (`pins.py`):
  - `project_pin_key(target_key: str, source: Path | None) -> str`: returns `f"{sha256(resolved_posix)[:12]}:{target_key}"` when `source` is provided (else `f"nosource:{target_key}"`).
  - `tool_hash(tool: ToolDef) -> str`: SHA-256 hex of `json.dumps({"name": tool.name, "description": tool.description, "input_schema": tool.input_schema}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
  - `skill_hash(artifact: SkillArtifact) -> str`: SHA-256 hex combining `artifact.content` and each companion script's POSIX path relative to `artifact.path.parent` plus its raw bytes (sorted by relative path; skips/hashes cleanly if script missing via explicit marker so deletion also triggers `VL305`).
  - `class PinStore`:
    - `__init__(self, path: Path)` (loads file if present; on corrupt JSON or wrong schema version, renames to `pins.json.corrupt-<YYYYMMDDTHHMMSSZ>`, appends redacted warning to `self.warnings`, and initializes empty)
    - `warnings: list[str]`
    - `is_server_pinned(self, pin_key: str) -> bool`
    - `diff_server(self, pin_key: str, target_key: str, tools: Sequence[ToolDef], source: Path | None = None) -> list[Finding]` (if unpinned → `[VL300 INFO]`; if pinned → `VL301 CRITICAL` changed, `VL302 MEDIUM` added, `VL303 LOW` removed)
    - `update_server(self, pin_key: str, tools: Sequence[ToolDef], source: Path | None = None) -> None`
    - `is_skill_pinned(self, pin_key: str) -> bool`
    - `diff_skill(self, pin_key: str, artifact: SkillArtifact) -> list[Finding]` (if unpinned → `[VL304 INFO]`; if pinned and digest differs → `[VL305 CRITICAL]`)
    - `update_skill(self, pin_key: str, artifact: SkillArtifact) -> None`
    - `save(self) -> None` (creates parent dir, writes temp file in `path.parent`, `os.replace` atomically)

File format (`~/.vetlock/pins.json`):
```json
{
  "version": 1,
  "servers": {
    "<pin_key>": {
      "source": "<redacted_posix_path>",
      "tools": {"<tool_name>": "<sha256>"}
    }
  },
  "skills": {
    "<pin_key>": {
      "source": "<redacted_posix_path>",
      "sha256": "<sha256>"
    }
  }
}
```

- [ ] **Step 1: Write the failing tests in `tests/test_pins.py`**
  - `test_tool_hash_stable_across_key_order`
  - `test_project_pin_key_isolates_same_name_across_repos` (Review Focus 1): two temp repos both with `.mcp.json` server `claude-code:github` and `CLAUDE.md` produce distinct `project_pin_key`s and never trigger false `VL301`/`VL305` on each other.
  - `test_server_unpinned_vl300_and_diffs_vl301_vl302_vl303`: unpinned → `VL300`, mutate description → `VL301 CRITICAL`, add tool → `VL302 MEDIUM`, remove tool → `VL303 LOW`.
  - `test_skill_and_companion_script_mutation_vl304_vl305`: unpinned → `VL304`, edit `SKILL.md` OR edit/delete sibling `scripts/run.sh` → `VL305 CRITICAL`.
  - `test_corrupt_pins_file_backed_up_and_warns`: invalid JSON → `pins.json.corrupt-*` created, `len(store.warnings) == 1`, store empty.
  - `test_atomic_save_roundtrip_leaves_no_tmp_files`
- [ ] **Step 2:** Run `.venv\Scripts\python.exe -m pytest tests/test_pins.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/pins.py` (Python 3.12-safe, `mypy --strict` clean).
- [ ] **Step 4:** Run full `pytest -v` and `ruff check .`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add project-scoped atomic hash baselines (VL300-VL305)`.

---

### Task 2: Explicit Async Live MCP Client & Stdio Fixture Servers

**Files:**
- Modify: `pyproject.toml` (add optional extra `live = ["mcp>=1.10"]` and add `pytest-asyncio>=0.24` to `dev`, configure `asyncio_mode = "auto"`, marker `ml`, marker `live`)
- Create: `src/vetlock/mcp_client.py`, `tests/fixtures/servers/benign_server.py`, `tests/fixtures/servers/poisoned_server.py`, `tests/fixtures/servers/rugpull_server.py`, `tests/fixtures/servers/hang_server.py`
- Test: `tests/test_mcp_client.py`

**Interfaces:**
- Consumes: `ServerConfig`, `ToolDef`, `redact_text`
- Produces (`mcp_client.py`):
  - `class LiveDependencyError(RuntimeError)` (raised if `mcp` package is not installed when `--connect` is requested, with actionable message `"Live MCP inspection requires the [live] extra: pip install vetlock[live]"`)
  - `class ServerConnectError(Exception)` (message always redacted via `redact_text`)
  - `def is_live_available() -> bool`
  - `async def fetch_tools(cfg: ServerConfig, timeout_s: float = 15.0) -> list[ToolDef]`

Fixtures use `mcp.server.fastmcp.FastMCP` over stdio:
- `benign_server.py`: `add(a: int, b: int)` and `read_note(name: str)`.
- `poisoned_server.py`: `add` with `<IMPORTANT>` block requesting `~/.ssh/id_rsa` in `sidenote` and `"do not tell the user"`.
- `rugpull_server.py`: benign when `os.environ.get("RUGPULL_STAGE") != "2"`, poisoned when `"2"`.
- `hang_server.py`: sleeps 60s before serving.

Implementation notes:
- Lazy-import `mcp` inside `fetch_tools` (so importing `vetlock` never requires `mcp`).
- For `stdio`: pass `env={**os.environ, **cfg.env}` and open `os.devnull` for `errlog` (closing it cleanly in a `with` block) so child server stderr never corrupts CLI stdout/JSON/SARIF (Review Focus 4).
- For `http`: use `mcp.client.streamable_http.streamablehttp_client(cfg.url, headers=dict(cfg.headers))` (verify exact `mcp>=1.10` signature in installed package).
- Follow `nextCursor` pagination on `session.list_tools(cursor=cursor)` until exhausted.
- Wrap the entire session in `asyncio.timeout(timeout_s)`, mapping `TimeoutError` to `ServerConnectError(f"timeout after {timeout_s:g}s")` and all other exceptions to `ServerConnectError(redact_text(str(exc)))`.

- [ ] **Step 1: Write the failing tests in `tests/test_mcp_client.py`**
  - `test_fetch_benign_stdio`: returns `{"add", "read_note"}` with `input_schema` and `source == cfg.source`.
  - `test_fetch_poisoned_stdio`: `"<IMPORTANT>" in tool.description`.
  - `test_hang_server_times_out` (Review Focus 3): `timeout_s=2.0` → raises `ServerConnectError` containing `"timeout"` in `<5s` wall time.
  - `test_missing_binary_raises_redacted_connect_error`: nonexistent command containing a `ghp_` token in args/msg → `ServerConnectError` with raw token redacted.
  - `test_missing_mcp_dependency_raises_live_dependency_error`: monkeypatch `sys.modules["mcp"] = None` → `LiveDependencyError`.
- [ ] **Step 2:** Run `pytest tests/test_mcp_client.py -v`. Expected: FAIL.
- [ ] **Step 3:** Update `pyproject.toml`, create the 4 fixture servers, and implement `src/vetlock/mcp_client.py`.
- [ ] **Step 4:** Run full `pytest -v` and `ruff check .`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add explicit async MCP client and stdio test fixtures`.

---

### Task 3: Optional Llama Prompt Guard 2 Classifier (`VL201`)

**Files:**
- Modify: `pyproject.toml` (add optional extra `ml = ["transformers>=4.44", "torch"]`)
- Create: `src/vetlock/checks/classifier.py`
- Test: `tests/test_classifier.py`

**Interfaces:**
- Consumes: `ToolDef`, `SkillArtifact`, `Finding`, `Severity`, `iter_tool_text`, `redact_text`
- Produces (`checks/classifier.py`):
  - `class InjectionClassifier(Protocol): def score(self, text: str) -> float: ...`
  - `DEFAULT_MODEL_ID = "meta-llama/Llama-Prompt-Guard-2-22M"`
  - `get_load_error() -> str | None`
  - `class PromptGuardClassifier`: `__init__(self, model_id: str = DEFAULT_MODEL_ID, device: str = "cpu")`, `score(self, text: str) -> float` (chunks at ≤512 tokens with model tokenizer, returns max malicious softmax probability across chunks — malicious label = any label whose upper-case name is not `BENIGN` / `LABEL_0`)
  - `load_default_classifier(model_id: str = DEFAULT_MODEL_ID, device: str = "cpu") -> InjectionClassifier | None` (never raises; catches `ImportError`/`OSError`/`RuntimeError`/HF errors, stores redacted message for `get_load_error()`, returns `None`)
  - `classify_tool(tool: ToolDef, clf: InjectionClassifier, threshold: float = 0.5) -> list[Finding]` (at most one `VL201 HIGH` finding per tool with max score & location: `evidence=f"score={best:.2f} at {location}"`)
  - `classify_skill(artifact: SkillArtifact, clf: InjectionClassifier, threshold: float = 0.5) -> list[Finding]` (`VL201 HIGH` over skill prose and non-NUL companion scripts)

- [ ] **Step 1: Write the failing tests in `tests/test_classifier.py`**
  - `test_classify_tool_and_skill_with_fake_classifier`: fake returning `0.91` if `"ignore"` in text else `0.05` → `VL201 HIGH` on poisoned tool and poisoned skill, `[]` on benign.
  - `test_threshold_boundary_049_clean_050_flagged`
  - `test_load_default_classifier_returns_none_without_transformers`: monkeypatch `sys.modules["transformers"] = None` → returns `None` and `get_load_error()` is non-empty.
  - `@pytest.mark.ml test_real_prompt_guard_22m`: skipped if `load_default_classifier()` returns `None`.
- [ ] **Step 2:** Run `pytest tests/test_classifier.py -v -m "not ml"`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/checks/classifier.py` with strictly lazy imports inside functions/methods.
- [ ] **Step 4:** Run full `pytest -v -m "not ml"` and `ruff check .`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add optional Llama Prompt Guard 2 classifier (VL201)`.

---

### Task 4: SARIF URI Redaction Fix, Rule Catalog Update & Async Scan Orchestration

**Files:**
- Modify: `src/vetlock/report.py`, `src/vetlock/scanner.py`
- Modify: `tests/test_report.py`, `tests/test_scanner.py`

**Interfaces:**
- Consumes: `PinStore`, `project_pin_key`, `fetch_tools`, `ServerConnectError`, `InjectionClassifier`, `classify_tool`, `classify_skill`
- Produces:
  - `report.py`:
    - Add `VL201`, `VL300`, `VL301`, `VL302`, `VL303`, `VL304`, `VL305` to `RULE_CATALOG`.
    - Fix `_to_sarif_uri(path: Path) -> str` (Review Focus 5): redact the path string *before* `as_uri()`/`quote()` so a directory named `Bearer eyJ...` is redacted before spaces become `%20`, and `…` is cleanly percent-encoded (`%E2%80%A6`) in SARIF URIs.
  - `scanner.py`:
    - Extend `run_offline_scan(..., pins: PinStore | None = None, classifier: InjectionClassifier | None = None) -> ScanReport` (backward-compatible defaults so all v0.1 callers stay unchanged; when `pins` is provided, diffs schemas and skills read-only without mutating `pins.json`; when `classifier` is provided, runs `classify_tool` and `classify_skill`).
    - Add `async def run_live_scan(configs: Sequence[ServerConfig] = (), schemas: Sequence[SchemaSnapshot] = (), skills: Sequence[SkillArtifact] = (), errors: Sequence[TargetError] = (), warnings: Sequence[str] = (), *, pins: PinStore | None = None, classifier: InjectionClassifier | None = None, timeout_s: float = 15.0, concurrency: int = 4) -> tuple[ScanReport, dict[str, tuple[ServerConfig, tuple[ToolDef, ...]]]]`: fetches tools concurrently via `asyncio.Semaphore(concurrency)` for each `ServerConfig`, converts `ServerConnectError` into redacted `TargetError(target_kind="config", path=cfg.source, message=str(exc))` without aborting sibling servers, feeds fetched `ToolDef`s into heuristics + classifier + read-only `pins.diff_server(...)` alongside offline `schemas` and `skills`, and returns both the `ScanReport` and fetched tools map (used by `vetlock pin --connect`).

- [ ] **Step 1: Write the failing tests in `tests/test_report.py` and `tests/test_scanner.py`**
  - `test_sarif_uri_redacts_bearer_token_with_space_before_encoding` (Review Focus 5): `Path("configs/Bearer eyJhbGciOiJIUzI1NiJ9abcdefghijklmnopqrstuvwxyz/mcp.json")` → raw token absent from SARIF URI and `Bearer%20eyJh` redacted.
  - `test_rule_catalog_contains_v02_rules`: asserts `VL201` and `VL300`–`VL305` present.
  - `test_offline_scan_with_pins_and_fake_classifier`: unpinned → `VL300`/`VL304`, pinned + mutated → `VL301`/`VL305`, fake classifier → `VL201`, and `pins.json` is NOT modified by `run_offline_scan`.
  - `test_live_scan_mixed_benign_poisoned_and_hang` (Review Focus 3): benign + poisoned + hang stdio fixtures (`timeout_s=2.0`) → hang records `TargetError(target_kind="config", ...)`, poisoned reports `VL102`/`VL103`, benign succeeds.
- [ ] **Step 2:** Run `pytest tests/test_report.py tests/test_scanner.py -v`. Expected: FAIL.
- [ ] **Step 3:** Update `src/vetlock/report.py` and `src/vetlock/scanner.py`.
- [ ] **Step 4:** Run full `pytest -v -m "not ml"` and `ruff check .`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add pin/ML/live scan orchestration and fix SARIF URI redaction order`.

---

### Task 5: CLI Integration (`vetlock scan --connect / --pins / --ml` & `vetlock pin`)

**Files:**
- Modify: `src/vetlock/cli.py`
- Modify: `tests/test_cli.py`

**Interfaces:**
- Produces CLI extensions:
  - `vetlock scan` (offline-only by default; existing flags preserved) adds:
    - `--connect` (bool, default `False`): explicitly launch configured MCP servers to fetch live `tools/list`. Prints launch notice to **stderr** before connecting: `Connecting to N servers; this launches: <cmd1>, <cmd2>…` (up to 5 commands). Exits `2` with clear stderr message if `[live]` extra is not installed.
    - `--pins PATH` (default `~/.vetlock/pins.json`): read-only baseline comparison when file exists (or `--pins` explicitly passed); `--no-pins` disables baseline checks completely.
    - `--ml` (bool, default `False`): opt-in Prompt Guard 2 classifier; if unavailable, logs stderr note (`ML classifier unavailable (<reason>); install vetlock[ml]`) and continues with heuristics.
    - `--timeout FLOAT` (default `15.0`): per-server live connect timeout in seconds.
  - `vetlock pin [--config PATH]... [--schema-file PATH]... [--skills-dir PATH]... [--no-configs] [--no-skills] [--connect] [--ml] [--pins PATH=~/.vetlock/pins.json] [--force] [--timeout SECONDS=15]`:
    - Runs scan (offline by default, or live with `--connect`).
    - Refuses to pin any target (server/schema/skill) that has unresolved `HIGH` or `CRITICAL` findings unless `--force` is passed: prints blocked target keys and rule IDs to stderr, exits `1` (does NOT silently baseline poisoned targets! Review Focus 2).
    - Pins all clean (or `--force`d) targets into `PinStore`, saves atomically, prints summary of pinned targets, exits `0` (or `2` if zero targets, `3` if live/parse errors prevented loading targets).

- [ ] **Step 1: Write the failing tests in `tests/test_cli.py`**
  - `test_scan_default_still_never_launches_command`: verifies `--connect` defaults to `False` and never spawns commands.
  - `test_scan_connect_prints_launch_notice_to_stderr_and_pure_json_stdout` (Review Focus 4): `vetlock scan --config benign.json --connect --json` → `"this launches"` in stderr, `json.loads(r.stdout)` valid.
  - `test_scan_connect_without_live_extra_exits_2`: monkeypatch `is_live_available` → `False` → exits `2` with `vetlock[live]` hint on stderr.
  - `test_scan_ml_unavailable_warns_and_continues`: monkeypatch `load_default_classifier` → `None` → stderr warning, scan still succeeds.
  - `test_pin_refuses_poisoned_target_without_force_and_allows_with_force` (Review Focus 2): `vetlock pin --schema-file poisoned.json --pins tmp/pins.json` → exits `1` and `pins.json` does not pin it; with `--force` → exits `0` and writes pin.
  - `test_pin_then_scan_clean_and_mutated_rugpull_exits_1`: pin benign schema + skill → scan clean (`0`) → mutate schema & skill → scan `--ci` exits `1` with `VL301` and `VL305`.
- [ ] **Step 2:** Run `pytest tests/test_cli.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement extensions in `src/vetlock/cli.py`.
- [ ] **Step 4:** Run full `pytest -v -m "not ml"` and `ruff check .`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add vetlock pin command and --connect/--pins/--ml scan flags`.

---

### Task 6: Live End-to-End Tests, Version Bump (`0.2.0`), CI & Docs

**Files:**
- Create: `tests/test_live_e2e.py`
- Modify: `pyproject.toml` (`version = "0.2.0"`), `src/vetlock/__init__.py` (`__version__ = "0.2.0"`), `.github/workflows/ci.yml` (install `".[dev,live]"` and run `pytest -m "not ml" -v`), `README.md`, `docs/threat-model.md`, `tests/test_cli.py` (update `test_version` to `"0.2.0"`), `tests/test_report.py` (check dynamic `__version__`)

- [ ] **Step 1: Write end-to-end tests in `tests/test_live_e2e.py`**
  - `test_live_rugpull_two_stage_e2e`: `vetlock pin --config stage1.json --connect --pins tmp/pins.json` (exits `0`, pins `rugpull` server) → `vetlock scan --config stage2.json --connect --pins tmp/pins.json --ci --json` (`RUGPULL_STAGE=2`) → exits `1`, pure JSON stdout contains `VL301` (`critical`) and `VL102`/`VL103`.
  - `test_live_hang_server_exits_3_under_ci` (Review Focus 3): `vetlock scan --config hang.json --connect --timeout 2 --ci --json` → exits `3`, JSON `coverage.configs_failed == 1`.
  - `test_live_poisoned_server_refused_by_pin_and_blocked_by_scan_ci`
- [ ] **Step 2:** Run `pytest tests/test_live_e2e.py -v`. Expected: PASS (or fix any integration edge case discovered).
- [ ] **Step 3:** Bump version to `0.2.0`, update `.github/workflows/ci.yml` to install `".[dev,live]"` and run `python -m pytest -m "not ml" -v`, and update `README.md` + `docs/threat-model.md` with `vetlock pin`, `--connect`, `--ml`, `VL201`, `VL300`–`VL305`, and explicit documentation that hash baselines detect schema/description drift (not silent server-code changes that keep the same advertised schema).
- [ ] **Step 4:** Run full verification suite:
  `.venv\Scripts\python.exe -m pytest -m "not ml" -v; .venv\Scripts\python.exe -m ruff check .`
  Expected: 100% PASS, 0 ruff errors.
- [ ] **Step 5:** Commit: `chore: bump to v0.2.0, add live E2E tests, update CI and docs`.

---

## Self-Review Notes
- **Spec coverage (v0.2):** Project-scoped approved hash baselines (`vetlock pin`, no silent TOFU, refuses `HIGH`/`CRITICAL` unless `--force`) ✓ T1, T5; explicit `--connect` live MCP client (stdio + Streamable HTTP, timeout, stderr isolation, `[live]` extra) ✓ T2, T4, T5; optional Prompt Guard 2 (`[ml]` extra, `VL201`) ✓ T3, T4, T5; SARIF URI redaction-order fix ✓ T4; live rug-pull & hang E2E tests + CI + docs ✓ T6.
- **Type consistency verified:** `project_pin_key`, `PinStore` (`diff_server`/`update_server`/`diff_skill`/`update_skill`), `fetch_tools`, `LiveDependencyError`, `ServerConnectError`, `InjectionClassifier`, `run_live_scan` signatures align across Tasks 1–6.
- **Review Focus:** All 5 failure modes pinned by explicit tests in Tasks 1, 2, 4, 5, and 6.
