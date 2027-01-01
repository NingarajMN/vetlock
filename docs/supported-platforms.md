# VetLock Supported Platforms & Verification Status

**Version:** `1.2.0` (Release Candidate)  
**Updated:** 2027-01-01

This document records the operating systems, Python versions, optional runtimes, and CI verification status supported by VetLock.

---

## 1. Python Compatibility

- **Supported Python versions:** Python `3.12` and `3.13` (CI targets), `requires-python = ">=3.12"`.
- **Observed local development runtime:** Python `3.15.0` (Windows 11 AMD64) passes the core + `[live]` test suite locally, though Python `3.15` is not yet an official CI target.

---

## 2. Operating System Support Matrix

| Platform | Core CLI, Scanner, Pin, Policy, Guard, Inventory | `--runtime local` Sandbox | `--runtime gvisor` Sandbox | OS Binary Signature Check (`--verify-signatures`) | Latest Verified CI Status (`v1.1.0`; `v1.2.0` RC pending PR #15 CI) |
|---|---|---|---|---|---|
| **Linux (Ubuntu / x86_64)** | Supported | Supported (`process_only`) | Supported (requires rootless Docker + `runsc`) | SHA-256 only (`unverified` for ELF) | **`PASS` on `v1.1.0`** (`53123018959` & `53119544118`: Python `3.12` & `3.13`, `ruff`, `mypy --strict`, `872 passed`, `91.98%` stmts / `90%` combined `--cov-branch`, `package-verify`; live `runsc` `BLOCKED`; `v1.2.0` RC pending PR #15 CI) |
| **Windows 10 / 11 (x64)** | Supported (including paths `>260` chars via `atomic_io.py` without OS registry changes) | Supported (`process_only`) | Unsupported (`runtime_unavailable` fail-closed) | Supported (Windows Authenticode via PowerShell) | **`PASS` on `v1.1.0`** (`53123018959`: Python `3.12` & `3.13` `ruff`, `mypy --strict`, pytest; local Python `3.15` `870+` passed, `92.10%` stmts / `85.16%` branches; local `mypy` blocked by host WDAC) |
| **macOS (Apple Silicon / Intel)** | Supported | Supported (`process_only`) | Unsupported (`runtime_unavailable` fail-closed) | Supported (`/usr/bin/codesign --verify --strict`) | **`PASS` on `v1.1.0`** (`53123018959`: Python `3.12` & `3.13`, `ruff`, `mypy --strict`, pytest; 7/7 3-OS matrix green) |

---

## 3. CI Execution Matrix (`.github/workflows/ci.yml`)

| Trigger | Jobs Executed | Purpose |
|---|---|---|
| Push to `main` / Pull Request | `ubuntu-latest` (Python `3.12`, `3.13`) + `package-verify` | Fast, cost-efficient `1x` runner verification (`ruff`, `mypy --strict`, `pytest` + coverage + JUnit XML, wheel/sdist build, fresh-venv install & CLI smoke tests) |
| Release tag (`v*`) / Manual `workflow_dispatch` (`full_matrix=true`) | `ubuntu-latest`, `windows-latest`, `macos-latest` (Python `3.12`, `3.13`) + `package-verify` | Full 3-OS release verification while staying within private-repo Actions minutes |

### Remote CI Failure Audit (`52977203382` & `52491590497`) & Jan 2027 Recovery (`53113797641`)
Both December 2026 CI failures (`52977203382` on `19132ee` and `52491590497` on `195bca5`) completed in `2–6s` with **zero steps executed** due to the GitHub account billing/spending limit (`"The job was not started because recent account payments have failed or your spending limit needs to be increased"`). After the monthly allowance reset on 2027-01-01, live CI run `53113144117` surfaced 1 real `mypy --strict` error (`src/vetlock/inventory/collector.py:496`), which was fixed in `f6317a5`. Subsequent PR run `53113469944` (**3/3** Linux + `package-verify`) and full cross-platform `workflow_dispatch` run `53113797641` (**7/7** Ubuntu, Windows, macOS × Python 3.12 & 3.13 + `package-verify`) passed **100%**.

---

## 4. Platform-Specific Notes & Limitations

- **Windows Long Paths (`LongPathsEnabled=0`):** VetLock's shared `atomic_io.py` uses compact sibling temp filenames (`.vl_<12hex>.tmp`) and Win32 extended-length paths (`\\?\...`) so atomic file writes succeed for destination paths exceeding 247–300+ characters without modifying the Windows Registry. Standard filesystem limits (255-byte single path component limit, invalid Windows filename characters) remain enforced with actionable `OSError` messages.
- **Windows Application Control (WDAC):** On endpoints where `.venv\Scripts\vetlock.exe` shims are blocked by WDAC, invoke VetLock via `python -m vetlock ...` (enabled by `src/vetlock/__main__.py`).
- **gVisor Sandbox (`--runtime gvisor`):** Requires Linux with rootless Docker and `runsc`; see [docs/gvisor-validation-runbook.md](gvisor-validation-runbook.md).
