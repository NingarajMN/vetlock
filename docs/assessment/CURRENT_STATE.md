# VetLock — Current State Assessment (Phase 0 Baseline)

**Assessment Date:** 2026-12-31  
**Repository:** `https://github.com/NingarajMN/vetlock`  
**Baseline Branch / Commit:** `main` @ `19132ee` (last release tag `v1.0.0` @ `195bca5`)  
**Assessment Branch:** `fix/v1.0.1-production-stabilization`  
**Host Environment:** Windows 11 (`Windows-11-10.0.26300-SP0`), Python `3.15.0` (AMD64, MSC v.1951), `LongPathsEnabled=0`, no WSL2 distro, no Docker/`runsc`, Windows Application Control (WDAC) active.

---

## 1. Repository Overview

VetLock is a Python 3.12+ offline-first AI coding environment security and governance CLI (`Apache-2.0`). Across `v0.1.0` through `v1.0.0`, the project implemented 10 feature milestones totaling **52 source modules (22,214 LOC)** and **47 test modules (23,401 LOC)** plus a zero-dependency static web dashboard (`apps/registry-web/`, 4 files).

### Directory Layout & Responsibilities

| Path | Role | Size / Count |
|---|---|---|
| `src/vetlock/` | Core CLI, scanner, discovery, MCP client, pinning, redaction, network security, consent, reporting | 13 top-level modules (`cli.py`: 2,923 LOC) |
| `src/vetlock/agents/` | Pluggable `AgentDiscoverer` registry, 9 IDE clients, plugin manifests, static VS Code extension scanner | 4 modules |
| `src/vetlock/checks/` | Secret checks (`VL001`–`VL002`), heuristics (`VL101`–`VL108`), skill scanner, optional ML (`VL201`) | 5 modules |
| `src/vetlock/policy/` | `vetlock.yaml` Pydantic schema, cross-IDE compiler, native validators, offline evaluator (`VL401`–`VL404`) | 5 modules |
| `src/vetlock/observatory/` | SQLite WAL store, catalog registry/harvesters, remote poller, drift classifier, trust scoring, client (`VL601`–`VL603`) | 8 modules |
| `src/vetlock/sandbox/` | Env extractor, honeypot, local runner, verdict engine (`VL501`–`VL505`), sinkhole parser, gVisor executor | 8 modules |
| `src/vetlock/guard/` | Byte-preserving Codex TOML editor, 4-IDE hook installer/uninstaller/status, offline hook evaluator | 4 modules |
| `src/vetlock/inventory/` | Multi-user env-isolated fleet collector, canonical HMAC-SHA256 bundle writer, MDM templates & perm checker | 4 modules |
| `apps/registry-web/` | Zero-dependency static HTML/CSS/JS viewer for exported Observatory `index.json` feeds | 4 files |
| `tests/` | Unit, fixture, corpus (50 items), live local stdio MCP, and mocked gVisor/OS tests | 47 test files + fixtures |
| `docs/` | Threat model, v0.7 migration guide, enterprise deployment guide (stale v0.3.0), historical plans/research | 14 existing docs |

---

## 2. Capability Verification Status Matrix (Baseline `19132ee`)

| Capability | Implementation | Baseline Verification Status | Evidence / Notes |
|---|---|---|---|
| Offline MCP config & schema scanning (`VL001`–`VL106`) | Implemented | **PASS** | Verified in `tests/test_discovery.py`, `test_secrets.py`, `test_heuristics.py`, `test_scanner.py`, `test_corpus.py` |
| Skill, rule & companion script scanning (`VL107`–`VL108`) | Implemented | **PASS** | Verified incl. UTF-16LE BOM decoding, symlink root rejection, 10 MiB cap (`test_skills.py`, `test_skill_policy_hardening.py`) |
| Pluggable 9-client discovery & static extension scan | Implemented | **PASS** | Verified in `test_agent_discoverers.py`, `test_vscode_extensions.py` |
| Project-scoped hash pinning (`vetlock pin`, `VL300`–`VL305`) | Implemented | **FAIL** (long Windows paths) | Fails on Windows paths >= ~247 chars during `.corrupt-*` rename and atomic `.tmp` writes |
| Live MCP inspection (`--connect`, `[live]` extra) | Implemented | **PARTIALLY VERIFIED** | Local stdio fixtures pass (`test_mcp_client.py`, `test_live_e2e.py`, `test_mcp_protocol.py`); live third-party servers not continuously tested |
| Optional ML classifier (`--ml`, `[ml]` extra) | Implemented | **PARTIALLY VERIFIED** | Mocked unit tests pass (`test_classifier.py`); 1 live HuggingFace model test deselected (`-m "not ml"`) |
| Cross-IDE policy compiler & local policy check (`VL401`–`VL404`) | Implemented | **PARTIALLY VERIFIED** | Unit/validator tests pass; real IDE binary enforcement not automated in CI; atomic write vulnerable to Windows `MAX_PATH` |
| Observatory store, harvesters, poller, drift, scoring, client | Implemented | **FAIL** (long Windows paths) | Core logic passes; `export_registry_json` / `client.py` atomic `.tmp` writes fail on long Windows paths (`>= 247` chars) |
| Honeytoken sandbox (`--runtime local`) | Implemented | **PASS** (scoped to `process_only`) | `VL502`/`VL505` verified locally; `VL501`/`VL503`/`VL504` honestly unmeasured |
| Rootless Docker + gVisor sandbox (`--runtime gvisor`) | Implemented | **PARTIALLY VERIFIED** / **BLOCKED** (live) | Mocked subprocess tests pass (13 passed); live `@pytest.mark.gvisor` skipped (`BLOCKED` — no Linux/Docker/`runsc` on host) |
| Offline managed agent hooks (`vetlock guard`) | Implemented | **FAIL** (long Windows paths) | Core logic passes under short temp dirs; backup + atomic `.tmp` writes fail on Windows `MAX_PATH`; live proprietary IDE binaries `NOT TESTED` |
| Fleet inventory (`vetlock inventory collect`) | Implemented | **PARTIALLY VERIFIED** | Unit tests pass; macOS `codesign` & Windows Authenticode verified via mocks; multi-user OS permissions tested via fixtures |
| MDM templates & `--verify-mdm-perms` | Implemented | **PARTIALLY VERIFIED** | Templates render cleanly, but generated `PolicyPath` / `FailMode` are **NOT INGESTED** by `vetlock guard` or `vetlock cli` (`F-004`) |
| Packaging & fresh-venv installation | Incomplete | **NOT TESTED** (at baseline) | Local `.venv` has stale `vetlock 0.2.0` dist-info; `hatchling`/`build` absent locally; missing `src/vetlock/__main__.py` |
| Strict type checking (`mypy src`) | Configured | **BLOCKED** (local) / **BLOCKED** (CI) | Local Windows WDAC blocks `mypy` compiled DLL; GitHub Actions paused due to billing spending limit since `v0.8.0` |
| Remote GitHub Actions CI | Configured | **BLOCKED** | Runs `52977203382` and `52491590497` failed pre-job due to GitHub billing spending limit; last green run was `v0.7.1` (`52245091987`) |

---

## 3. Baseline Quantitative Summary

- **Source code:** 52 Python files, 22,214 LOC (`src/vetlock/`), 0 `TODO`/`FIXME` comments, 1 `# type: ignore` (`src/vetlock/guard/installer.py:141`).
- **Tests:** 47 test files, 23,401 LOC (`tests/`), 50 corpus fixtures (30 MCP, 20 skills).
- **Default `%TEMP%` (`len=33`) pytest run:** `800 passed, 2 skipped, 1 deselected` in `105.29s`.
- **Long Windows `--basetemp` (`len=164`, destinations `247–259` chars):** `10 failed` in targeted atomic-write suites (`test_guard_installer.py`: 2, `test_pins.py`: 8); synthetic path reproducer confirmed failures starting at **247 characters** (85 OK, 234 OK, 247 FAIL, 252 FAIL, 257 FAIL, 265 FAIL, 300 FAIL).
- **Lint (`ruff check .`):** `All checks passed!` (`ruff 0.17.8`).
- **CLI cold startup (`vetlock --version` via `python -c`):** `2,201.7 ms` (heavy eager imports in `cli.py`).
- **Git state:** `main` @ `19132ee`, 12 release tags (`v0.1.0`..`v1.0.0`), clean working tree.
