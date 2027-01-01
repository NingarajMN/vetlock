# VetLock — Test & Quality Baseline (Phase 0)

**Baseline Commit:** `19132ee` (`main`, v1.0.0)  
**Recorded:** 2026-12-31

---

## 1. Environment Specification

| Parameter | Observed Value |
|---|---|
| Operating System | `Windows-11-10.0.26300-SP0` |
| Python Interpreter | `3.15.0 (tags/v3.15.0:d220409, Oct 9 2026, 11:55:56) [MSC v.1951 64 bit (AMD64)]` |
| Virtual Environment | `C:\Users\nnyam\.gemini\antigravity\scratch\vetlock\.venv` |
| Windows `LongPathsEnabled` | `0` (`HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled`) |
| Default `%TEMP%` | `C:\Users\nnyam\AppData\Local\Temp` (33 chars) |
| WSL2 | Not installed (`wsl.exe` present; no Linux distribution installed) |
| Docker / gVisor (`runsc`) | Not installed |
| Windows Application Control (WDAC) | Active (blocks unsigned/untrusted `.exe` venv shims and `mypy` compiled C-extension DLLs) |

### Key Installed Dependency Versions (`.venv`)

| Package | Version | Notes |
|---|---|---|
| `typer` | `0.29.5` | Core runtime |
| `rich` | `15.0.0` | Core runtime |
| `PyYAML` | `6.0.5` | Core runtime |
| `pydantic` | `2.14.4` | Core runtime |
| `mcp` | `2.4.1` | Optional `[live]` extra |
| `pytest` | `9.2.0` | Dev |
| `pytest-asyncio` | `1.5.0` | Dev |
| `ruff` | `0.17.8` | Dev |
| `mypy` | `2.5.0` | Dev (**blocked locally by WDAC**) |
| `types-PyYAML` | `6.0.12.20261226` | Dev |
| `vetlock` (editable dist-info) | **`0.2.0`** | **Stale editable metadata** (`pyproject.toml` is `1.0.0`) |
| `hatchling` / `build` / `pytest-cov` | Not installed | Missing locally |

---

## 2. Exact Baseline Command Results

### 2.1 Unit & Integration Tests — Default `%TEMP%` (33 chars)
- **Command:** `.\.venv\Scripts\python.exe -m pytest tests -m "not ml" -q --tb=short`
- **Result:** **`800 passed, 2 skipped, 1 deselected in 105.29s`** (exit code `0`)
- **Skipped tests (2):**
  1. `tests/test_gvisor_exec.py` — symlink refusal test skipped on Windows without developer-mode symlink privilege (`SeCreateSymbolicLinkPrivilege`).
  2. `tests/test_gvisor_exec.py` — `@pytest.mark.gvisor` live rootless Docker + `runsc` integration test skipped because Docker/`runsc` is absent.
- **Deselected tests (1):**
  1. `tests/test_classifier.py` — `@pytest.mark.ml` test requiring `transformers`, `torch`, and HuggingFace model download.

### 2.2 Windows Long-Path Reproduction — 164-char `--basetemp`
- **Command:** `.\.venv\Scripts\python.exe -m pytest tests/test_guard_installer.py tests/test_observatory_scoring.py tests/test_observatory_client.py tests/test_pins.py tests/test_inventory.py tests/test_v10_cli.py -q --tb=line --basetemp <164-char-dir>`
- **Result:** **`10 failed, 160 passed in 6.06s`**
- **Exact Failing Tests:**
  - `tests/test_guard_installer.py::test_idempotent_reinstall_and_in_place_update[copilot-user]` — `FileNotFoundError: [Errno 2]` on `.vetlock-guard.json.vetlock.bak.<8rand>.tmp`
  - `tests/test_guard_installer.py::test_idempotent_reinstall_and_in_place_update[copilot-managed]` — `FileNotFoundError: [Errno 2]` on `.vetlock-guard.json.vetlock.bak.<8rand>.tmp`
  - `tests/test_pins.py::test_pin_store_corrupt_or_invalid_schema_backs_up_and_warns[...]` (**8 parametrized cases**) — `os.replace(self.path, pins.json.corrupt-<ts>)` failed due to `MAX_PATH=260` and left `pins.json` unmoved.

### 2.3 Controlled Path-Length Matrix Reproduction (`LongPathsEnabled=0`)

| Destination Length | `mkdir` (normal) | `open()` (normal) | `NamedTemporaryFile(prefix=f".{name}.")` | Extended-Length `\\?\` + Short Temp |
|---|---|---|---|---|
| 85 chars | OK | OK | OK (tmp=99) | OK |
| 234 chars | OK | OK | OK (tmp=248) | OK |
| 247 chars | OK | OK | **FAIL** (`Errno 2`, tmp=261) | **OK** |
| 252 chars | OK | OK | **FAIL** (`Errno 2`, tmp=266) | **OK** |
| 257 chars | OK | OK | **FAIL** (`Errno 2`, tmp=271) | **OK** |
| 265 chars | **FAIL** (`WinError 206`) | **FAIL** | **FAIL** | **OK** |
| 300 chars | **FAIL** (`WinError 206`) | **FAIL** | **FAIL** | **OK** |

### 2.4 Lint (`ruff`)
- **Command:** `.\.venv\Scripts\python.exe -m ruff check .`
- **Result:** **`All checks passed!`** (exit code `0`)

### 2.5 Type Checking (`mypy`)
- **Command:** `.\.venv\Scripts\python.exe -m mypy src`
- **Result:** **`BLOCKED`** (exit code `1`)
- **Verbatim Error:** `ImportError: DLL load failed while importing mypy: An Application Control policy has blocked this file.`

### 2.6 Remote GitHub Actions CI History
- **Run `52977203382`** (`main` @ `19132ee`, `2026-12-31T13:56:57Z`): `failure`, **0 steps executed** (`ubuntu-latest` 3.12 & 3.13 failed pre-job; `cross-platform` skipped as configured).
- **Run `52491590497`** (`main` @ `195bca5`, `2026-12-29T09:30:20Z`): `failure`, **0 steps executed** (all 6 jobs failed pre-job).
- **Verbatim GitHub Check-Run Annotation (both runs):**
  `"The job was not started because recent account payments have failed or your spending limit needs to be increased. Please check the 'Billing & plans' section in your settings"`
- **Last Green Remote CI Run:** `52245091987` (`main` @ `240981c`, `v0.7.1`, `2026-12-28T07:07:27Z`).
- **Conclusion:** Remote CI failures since `v0.8.0` are caused **100% by GitHub account billing/spending limit**, not by code, test, or workflow errors. Because remote runners have not executed since `v0.7.1`, Linux/macOS tests and `mypy --strict` on `v0.8.0`–`v1.0.0` are currently `BLOCKED` remotely and require verification once Actions minutes resume or on an authorized Linux host.

---

## 3. Test Suite Organization & Coverage Gaps

- **47 test files (23,401 LOC)** provide strong unit/integration coverage across core logic, security hardening, and CLI flags.
- **Identified Test Gaps (Finding `TB-001`, Priority `P1`):**
  - No statement/branch coverage metrics collected yet (`pytest-cov` not installed locally or wired into CI).
  - No dedicated Windows long-path / Unicode / spaces / deep-nesting / failed-write cleanup regression test module.
  - No fresh-venv wheel/sdist installation verification test.
  - Live gVisor (`@pytest.mark.gvisor`), live ML (`@pytest.mark.ml`), and real IDE binary integrations remain unverified in CI (`BLOCKED` / `NOT TESTED`).
