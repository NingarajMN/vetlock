# VetLock v0.4.0 Longitudinal Rug-Pull & Schema-Drift Observatory Plan (Phase 2A)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `vetlock` v0.4.0 (Phase 2A) — a local-first, SQLite-backed **Longitudinal Rug-Pull & Schema-Drift Observatory** (`vetlock observatory`) that normalizes and deduplicates MCP server & `SKILL.md` registry entries, polls live remote MCP endpoints (strictly read-only `initialize` + `tools/list`) and package/repo metadata on a schedule, classifies schema/description diffs with a 3-tier diff-only semantic drift engine, computes Behavioral Trust Scores (`A–F`), and exports static JSON feeds for the public Trust Registry.

*(Phase 2B — the air-gapped gVisor Honeytoken Behavioral Sandbox — gets its own plan next so Phase 2A can begin collecting longitudinal rug-pull data immediately.)*

**Architecture:** Pure-Python `src/vetlock/observatory/` subpackage backed by stdlib `sqlite3` (WAL mode, zero external DB server required for solo/VPS operation). `store.py` owns schema migrations and append-only snapshot/diff tables. `registry.py` normalizes and deduplicates raw catalog entries from Official MCP Registry, Smithery, Glama, npm, PyPI, and `SKILL.md` repos. `drift.py` implements the 3-tier diff-only classifier (reusing VetLock's `VL101`–`VL108` heuristics on *newly added diff tokens only*, plus a pluggable Tier-3 LLM intent-delta protocol). `poller.py` runs bounded-concurrency read-only polling with strict `User-Agent`, opt-out respect, and fail-safe error recording. `scoring.py` computes deterministic `A–F` trust grades and exports static JSON. `cli.py` adds `vetlock observatory {import,poll,diffs,export}`.

**Tech Stack:** Python ≥3.12, stdlib `sqlite3`, `urllib`/`httpx` (already installed via `[live]`/`mcp`, or stdlib `urllib.request` so base install stays dependency-light!), `typer`, `rich`, `pydantic`. Dev: `pytest`, `pytest-asyncio`, `ruff`, `mypy`.

**Spec:** `docs/PROJECT_PLAN.md` (Phase 2 Modules 2.1, 2.2, 2.4 + `docs/research/2026-12-25-breakthrough-deep-dive.md` §4.2 Constraints 3–5)

## Global Constraints

- License Apache-2.0. Package `vetlock`, version `0.4.0`, `requires-python = ">=3.12"` (strictly Python 3.12-compatible stdlib APIs; `mypy --strict` with `python_version = "3.12"`).
- **Ethical / read-only remote polling guarantee:** Remote MCP polling MUST ONLY perform spec-compliant read-only `initialize` + `tools/list` (NEVER invoke `tools/call` on third-party remote servers), MUST send a clear identifying `User-Agent` (`VetLock-Observatory/0.4.0 (+https://vetlock.dev/observatory-optout)`), and MUST skip any domain/URL present in a local opt-out list (`--opt-out-file`).
- **Offline tests:** All unit and integration tests MUST run 100% offline using local fixture servers / mocked transports / SQLite `tmp_path` DBs (zero real internet calls in `pytest`).
- **Centralized redaction:** All stored error messages, diff snippets, and exported JSON feeds MUST pass through `vetlock.redaction.redact_text`.
- **Append-only history:** Snapshots and drift events are never silently overwritten; every poll appends an immutable timestamped observation.
- **No false-alarm noise on typos:** Tier 1 of the drift classifier MUST filter whitespace-only, punctuation/typo-only, and neutral additive optional parameters before escalating to Tier 2/3.

## Review Focus

1. **Deduplication across noisy registries:** The same MCP server listed in Official Registry, Smithery, and Glama with trailing slashes, uppercase hostnames, `.git` suffixes, or query params MUST collapse to one canonical target record. Test in Task 2.
2. **Diff-only lexical scanning (Tier 2):** If an existing benign description already contained a long paragraph and an update appends a hidden `<IMPORTANT>` instruction or `curl | sh`, Tier 2 MUST scan *only the newly added diff tokens* and flag it — while fixing a typo in an existing sentence produces `noise` (not a rug pull). Test in Task 3.
3. **Unversioned remote mutation escalation:** A remote MCP server changing its tool description *without* changing its advertised `server_version` MUST be elevated to `CRITICAL` (`unversioned_mutation=True`), even if the added text is only `MEDIUM` severity. Test in Task 3.
4. **Opt-out & read-only enforcement in poller:** Any target matching `--opt-out-file` (exact URL or domain suffix) MUST be skipped before opening a connection, and the poller MUST never call `tools/call`. Test in Task 4.
5. **Deterministic Trust Score (`A–F`) & static JSON export:** Scores must be reproducible from SQLite history, never leak raw secrets, and export valid static JSON index + per-target detail files ready for `registry.vetlock.dev`. Test in Task 5.

---

### File Structure Map

```text
src/vetlock/
├── observatory/
│   ├── __init__.py          # Public exports
│   ├── models.py            # TargetRecord, ToolSnapshot, DriftEvent, TrustScore
│   ├── store.py             # SQLite WAL store (targets, snapshots, drift_events, polls)
│   ├── registry.py          # Canonical URL/repo/package normalizer & multi-source importer
│   ├── drift.py             # 3-tier diff-only semantic drift classifier + Tier3Reviewer Protocol
│   ├── poller.py            # Bounded-concurrency read-only poller + opt-out enforcement
│   └── scoring.py           # A–F Behavioral Trust Score calculator & static JSON exporter
└── cli.py                   # Adds `vetlock observatory` sub-app: import, poll, diffs, export

tests/
├── test_observatory_store.py
├── test_observatory_registry.py
├── test_observatory_drift.py
├── test_observatory_poller.py
└── test_observatory_scoring.py
```

---

### Task 1: Observatory Models & SQLite WAL Store (`observatory/models.py`, `observatory/store.py`)

**Files:**
- Create: `src/vetlock/observatory/__init__.py`, `src/vetlock/observatory/models.py`, `src/vetlock/observatory/store.py`
- Test: `tests/test_observatory_store.py`

**Interfaces:**
- Consumes: `Severity`, `ToolDef`, `redact_text`
- Produces (`models.py`):
  - `TargetKind = Literal["remote_mcp", "npm_mcp", "pypi_mcp", "skill_repo"]`
  - `DriftTier = Literal["noise", "suspicious", "malicious"]`
  - `@dataclass(frozen=True) class TargetRecord(canonical_id: str, kind: TargetKind, display_name: str, endpoint_or_pkg: str, sources: tuple[str, ...], repo_url: str | None = None, active: bool = True)`
  - `@dataclass(frozen=True) class SnapshotRecord(id: int, canonical_id: str, captured_at: str, server_version: str | None, tools_sha256: str, tools_json: str, error: str | None = None)`
  - `@dataclass(frozen=True) class DriftEvent(id: int, canonical_id: str, detected_at: str, old_snapshot_id: int, new_snapshot_id: int, tool_name: str, tier: DriftTier, severity: Severity, unversioned_mutation: bool, added_text: str, rule_ids: tuple[str, ...], summary: str)`
- Produces (`store.py`):
  - `class ObservatoryStore`: `__init__(self, db_path: Path)`, `close()`, context manager, `upsert_target(record: TargetRecord) -> bool`, `list_targets(kind: TargetKind | None = None, active_only: bool = True) -> list[TargetRecord]`, `record_snapshot(canonical_id: str, *, server_version: str | None, tools_sha256: str, tools_json: str, error: str | None = None, captured_at: str | None = None) -> SnapshotRecord`, `latest_successful_snapshot(canonical_id: str) -> SnapshotRecord | None`, `record_drift(event: DriftEvent) -> int`, `list_drifts(canonical_id: str | None = None, min_severity: Severity | None = None, limit: int = 100) -> list[DriftEvent]`

- [ ] **Step 1: Write failing tests in `tests/test_observatory_store.py`**
  - `test_upsert_target_merges_sources_and_lists_by_kind`
  - `test_snapshots_append_only_and_latest_successful_skips_errors`
  - `test_record_and_filter_drift_events_redacts_secrets`
- [ ] **Step 2:** Run `pytest tests/test_observatory_store.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `models.py` and `store.py` (SQLite WAL mode, `PRAGMA foreign_keys = ON`, indexed by `canonical_id` and `detected_at`).
- [ ] **Step 4:** Run `pytest`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add observatory data models and SQLite WAL store`.

---

### Task 2: Registry Harvester, Normalizer & Deduplicator (`observatory/registry.py`)

**Files:**
- Create: `src/vetlock/observatory/registry.py`
- Test: `tests/test_observatory_registry.py`

**Interfaces:**
- Consumes: `TargetRecord`, `TargetKind`, `ObservatoryStore`
- Produces (`registry.py`):
  - `def normalize_remote_url(url: str) -> str` (lowercases scheme+host, strips default port `:443`/`:80`, strips trailing `/` except root, drops fragment)
  - `def normalize_repo_url(url: str) -> str` (lowercases host/owner/repo, strips `.git` and trailing `/`)
  - `def canonical_target_id(kind: TargetKind, identifier: str) -> str` (e.g., `remote:https://mcp.example.com/sse`, `npm:@modelcontextprotocol/server-github`, `pypi:mcp-server-git`, `skill:github.com/org/repo`)
  - `def parse_catalog_entries(raw_entries: Sequence[Mapping[str, Any]], source_name: str) -> list[TargetRecord]` (handles Official MCP Registry, Smithery, Glama, and generic JSON list formats; drops obvious placeholders/invalid entries lacking a valid URL, package name, or repo)
  - `def import_catalog_file(path: Path, source_name: str, store: ObservatoryStore) -> tuple[int, int]` (returns `(imported_or_updated, skipped_invalid)`)

- [ ] **Step 1: Write failing tests in `tests/test_observatory_registry.py`**
  - `test_deduplicates_remote_urls_across_sources` (Review Focus 1): `HTTPS://MCP.Example.com:443/sse/` (Official) and `https://mcp.example.com/sse` (Smithery) collapse to one `TargetRecord` with both sources merged.
  - `test_deduplicates_git_repos_and_npm_pypi_packages`
  - `test_filters_placeholder_and_broken_entries`
- [ ] **Step 2:** Run `pytest tests/test_observatory_registry.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/observatory/registry.py`.
- [ ] **Step 4:** Run `pytest`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add registry normalizer and multi-source deduplicator`.

---

### Task 3: 3-Tier Diff-Only Semantic Drift Classifier (`observatory/drift.py`)

**Files:**
- Create: `src/vetlock/observatory/drift.py`
- Test: `tests/test_observatory_drift.py`

**Interfaces:**
- Consumes: `ToolDef`, `Severity`, `DriftEvent`, `DriftTier`, `check_tool_heuristics`, `redact_text`
- Produces (`drift.py`):
  - `class Tier3Reviewer(Protocol): def review_diff(self, tool_name: str, old_desc: str, new_desc: str, added_text: str) -> tuple[DriftTier, str]: ...`
  - `@dataclass(frozen=True) class DiffFinding(tool_name: str, tier: DriftTier, severity: Severity, unversioned_mutation: bool, added_text: str, rule_ids: tuple[str, ...], summary: str)`
  - `def extract_added_text(old_text: str, new_text: str) -> str` (uses `difflib.SequenceMatcher` to return only newly inserted/replaced segments)
  - `def is_benign_typo_or_whitespace(old_text: str, new_text: str) -> bool` (Tier 1 noise filter: identical after whitespace collapse, or small single-word edit distance / capitalization fix with no new sentences, URLs, paths, or markup)
  - `def classify_tool_diff(old_tools: Sequence[ToolDef], new_tools: Sequence[ToolDef], *, old_version: str | None, new_version: str | None, reviewer: Tier3Reviewer | None = None) -> list[DiffFinding]`

Logic:
- **Tier 1 (Noise filter):** Unchanged SHA-256 → skip. Whitespace/typo-only edit or purely additive optional JSON Schema property with neutral description → `tier="noise"`, `severity=Severity.INFO`.
- **Tier 2 (Diff-only lexical/heuristic scan):** Run `check_tool_heuristics` on a synthetic `ToolDef` containing *only* the newly added description/schema strings (plus check for newly added external URLs or imperative verbs). Any hit → `tier="suspicious"` (or `"malicious"` on `HIGH`/`CRITICAL` rules).
- **Tier 3 (Optional LLM intent-delta review):** When `reviewer` is provided and Tier 2 flags a diff, invoke `reviewer.review_diff(...)` to refine `tier` and `summary`.
- **Unversioned remote mutation escalation (Review Focus 3):** If `old_version == new_version` (both `None` or identical string) and a non-noise diff hits Tier 2 (`severity >= Severity.MEDIUM`), set `unversioned_mutation=True` and elevate `severity = Severity.CRITICAL`.

- [ ] **Step 1: Write failing tests in `tests/test_observatory_drift.py`**
  - `test_whitespace_and_typo_edits_classified_as_noise` (Review Focus 2)
  - `test_diff_only_scan_catches_injected_tail_and_ignores_unchanged_text` (Review Focus 2)
  - `test_unversioned_mutation_escalates_medium_diff_to_critical` (Review Focus 3)
  - `test_tier3_reviewer_protocol_refines_suspicious_diff`
- [ ] **Step 2:** Run `pytest tests/test_observatory_drift.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/observatory/drift.py`.
- [ ] **Step 4:** Run `pytest`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add 3-tier diff-only semantic drift classifier`.

---

### Task 4: Read-Only Longitudinal Poller & Opt-Out Enforcement (`observatory/poller.py`)

**Files:**
- Create: `src/vetlock/observatory/poller.py`
- Test: `tests/test_observatory_poller.py`

**Interfaces:**
- Consumes: `ObservatoryStore`, `TargetRecord`, `classify_tool_diff`, `Tier3Reviewer`, `fetch_tools`, `ServerConnectError`, `ServerConfig`, `redact_text`
- Produces (`poller.py`):
  - `RESEARCH_USER_AGENT = "VetLock-Observatory/0.4.0 (+https://vetlock.dev/observatory-optout)"`
  - `def load_opt_out_patterns(path: Path) -> tuple[str, ...]` (ignores blank lines and `#` comments)
  - `def is_opted_out(target: TargetRecord, opt_out_patterns: Sequence[str]) -> bool` (exact URL or domain/suffix match)
  - `ToolFetcher = Callable[[ServerConfig, float], Awaitable[list[ToolDef]]]` (defaults to `fetch_tools`; injectable for offline tests)
  - `@dataclass(frozen=True) class PollSummary(polled: int, succeeded: int, failed: int, skipped_opt_out: int, drifts_detected: int)`
  - `async def poll_targets(store: ObservatoryStore, *, targets: Sequence[TargetRecord] | None = None, opt_out_patterns: Sequence[str] = (), fetcher: ToolFetcher | None = None, reviewer: Tier3Reviewer | None = None, timeout_s: float = 15.0, concurrency: int = 8) -> PollSummary`

Behaviour:
- Strictly passes `headers={"User-Agent": RESEARCH_USER_AGENT}` to `ServerConfig` for `remote_mcp` targets (read-only `initialize` + `tools/list` ONLY).
- Skips opted-out targets before opening any connection (Review Focus 4).
- Compares newly fetched tools against `store.latest_successful_snapshot(target.canonical_id)`; records append-only `SnapshotRecord` and any non-noise `DriftEvent`s.
- Records redacted `error` snapshot on `ServerConnectError` without aborting sibling targets.

- [ ] **Step 1: Write failing tests in `tests/test_observatory_poller.py`**
  - `test_poller_respects_opt_out_domains_and_urls` (Review Focus 4): opted-out target never invokes `fetcher`; `skipped_opt_out == 1`.
  - `test_poller_sends_research_user_agent_and_detects_rugpull_across_two_polls`: poll #1 stores benign snapshot; poll #2 returns poisoned description → records `DriftEvent` with `severity == Severity.CRITICAL` and `unversioned_mutation is True`.
  - `test_poller_records_redacted_error_snapshot_and_continues`
- [ ] **Step 2:** Run `pytest tests/test_observatory_poller.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/observatory/poller.py`.
- [ ] **Step 4:** Run `pytest`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add read-only longitudinal poller with opt-out enforcement`.

---

### Task 5: Behavioral Trust Score (`A–F`) & Static Registry JSON Export (`observatory/scoring.py`)

**Files:**
- Create: `src/vetlock/observatory/scoring.py`
- Test: `tests/test_observatory_scoring.py`

**Interfaces:**
- Consumes: `ObservatoryStore`, `TargetRecord`, `DriftEvent`, `Severity`, `check_tool_heuristics`, `redact_text`
- Produces (`scoring.py`):
  - `Grade = Literal["A", "B", "C", "D", "F"]`
  - `@dataclass(frozen=True) class TrustScore(canonical_id: str, grade: Grade, score: int, reasons: tuple[str, ...], latest_snapshot_at: str | None, drift_count: int)`
  - `def compute_trust_score(target: TargetRecord, store: ObservatoryStore) -> TrustScore` (starts at 100; deducts points for `CRITICAL`/`HIGH`/`MEDIUM` static tool findings on latest snapshot, unversioned mutations `-45`, malicious drifts `-50`, suspicious drifts `-20`, repeated poll failures `-10`; maps `>=90 -> A`, `>=75 -> B`, `>=60 -> C`, `>=40 -> D`, `<40 -> F`)
  - `def export_registry_json(store: ObservatoryStore, out_dir: Path) -> Path` (writes atomic `index.json` + per-target `targets/<sha256_prefix>.json` with redacted summaries, scores, and drift timeline; returns `index.json` path)

- [ ] **Step 1: Write failing tests in `tests/test_observatory_scoring.py`**
  - `test_clean_target_scores_a_and_rugpulled_target_scores_f` (Review Focus 5)
  - `test_export_registry_json_creates_valid_index_and_target_files_with_redaction` (Review Focus 5)
- [ ] **Step 2:** Run `pytest tests/test_observatory_scoring.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `src/vetlock/observatory/scoring.py`.
- [ ] **Step 4:** Run `pytest`, `ruff check .`, `mypy src`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat: add Behavioral Trust Score calculator and static registry exporter`.

---

### Task 6: Observatory CLI (`vetlock observatory`), Version Bump (`0.4.0`) & Docs

**Files:**
- Modify: `src/vetlock/cli.py` (attach `observatory_app = typer.Typer(name="observatory", no_args_is_help=True)` with `import`, `poll`, `diffs`, `export` commands)
- Modify: `pyproject.toml` (`version = "0.4.0"`), `src/vetlock/__init__.py` (`__version__ = "0.4.0"`), `README.md`, `tests/test_cli.py` (add observatory CLI tests + update `test_version` to `"0.4.0"`)

Commands:
- `vetlock observatory import CATALOG_JSON --source NAME [--db PATH=~/.vetlock/observatory.db]`
- `vetlock observatory poll [--db PATH] [--opt-out-file PATH] [--timeout SECONDS=15] [--concurrency N=8] [--json]`
- `vetlock observatory diffs [--db PATH] [--min-severity {info,low,medium,high,critical}=medium] [--json]`
- `vetlock observatory export [--db PATH] [--out-dir PATH=./registry-export]`

- [ ] **Step 1:** Add CLI tests in `tests/test_cli.py` covering `observatory import`, `observatory diffs --json`, `observatory export`, and `test_version` (`0.4.0`).
- [ ] **Step 2:** Implement `observatory_app` in `src/vetlock/cli.py`, bump version to `0.4.0`, and document `vetlock observatory` in `README.md`.
- [ ] **Step 3:** Run full verification:
  `.venv\Scripts\python.exe -m pytest -m "not ml" -v; .venv\Scripts\python.exe -m ruff check .; .venv\Scripts\python.exe -m mypy src`
  Expected: 100% PASS, 0 ruff errors, 0 mypy errors.
- [ ] **Step 4:** Commit: `feat: add vetlock observatory CLI commands and bump to v0.4.0`.

---

## Self-Review Notes
- **Spec coverage (Phase 2A):** Registry deduplication & 3-stage funnel ✓ T2; append-only SQLite longitudinal history ✓ T1; 3-tier diff-only semantic drift classifier with unversioned mutation escalation ✓ T3; ethical read-only poller with `User-Agent` and opt-out enforcement ✓ T4; `A–F` trust grades & static JSON export for `registry.vetlock.dev` ✓ T5; CLI + docs + `0.4.0` bump ✓ T6.
- **Type consistency verified:** `TargetRecord`, `SnapshotRecord`, `DriftEvent`, `DiffFinding`, `Tier3Reviewer`, `PollSummary`, `TrustScore`, `ObservatoryStore` align across Tasks 1–6.
- **Review Focus:** All 5 failure modes pinned by explicit offline tests in Tasks 2, 3, 4, and 5.
