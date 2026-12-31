# VetLock Supported Platforms & Verification Status

**Version:** `1.0.1` (Release Candidate)  
**Updated:** 2026-12-31

This document records the operating systems, Python versions, optional runtimes, and CI verification status supported by VetLock.

---

## 1. Python Compatibility

- **Supported Python versions:** Python `3.12` and `3.13` (CI targets), `requires-python = ">=3.12"`.
- **Observed local development runtime:** Python `3.15.0` (Windows 11 AMD64) passes the core + `[live]` test suite locally, though Python `3.15` is not yet an official CI target.

---

## 2. Operating System Support Matrix

| Platform | Core CLI, Scanner, Pin, Policy, Guard, Inventory | `--runtime local` Sandbox | `--runtime gvisor` Sandbox | OS Binary Signature Check (`--verify-signatures`) | Current Verification Status (`v1.0.1` RC) |
|---|---|---|---|---|---|
| **Linux (Ubuntu / x86_64)** | Supported | Supported (`process_only`) | Supported (requires rootless Docker + `runsc`) | SHA-256 only (`unverified` for ELF) | `BLOCKED` remotely since `v0.8.0` (GitHub billing limit); last green remote CI `v0.7.1` (`52245091987`) |
| **Windows 10 / 11 (x64)** | Supported (including paths `>260` chars via `atomic_io.py` without OS registry changes) | Supported (`process_only`) | Unsupported (`runtime_unavailable` fail-closed) | Supported (Windows Authenticode via PowerShell) | `PARTIALLY VERIFIED` locally (`pytest` & `ruff` green; `mypy` blocked by host WDAC; symlink tests require `SeCreateSymbolicLinkPrivilege`) |
| **macOS (Apple Silicon / Intel)** | Supported | Supported (`process_only`) | Unsupported (`runtime_unavailable` fail-closed) | Supported (`/usr/bin/codesign --verify --strict`) | `BLOCKED` remotely since `v0.8.0` (GitHub billing limit); last green remote CI `v0.7.1` |

---

## 3. CI Execution Matrix (`.github/workflows/ci.yml`)

| Trigger | Jobs Executed | Purpose |
|---|---|---|
| Push to `main` / Pull Request | `ubuntu-latest` (Python `3.12`, `3.13`) + `package-verify` | Fast, cost-efficient `1x` runner verification (`ruff`, `mypy --strict`, `pytest` + coverage + JUnit XML, wheel/sdist build, fresh-venv install & CLI smoke tests) |
| Release tag (`v*`) / Manual `workflow_dispatch` (`full_matrix=true`) | `ubuntu-latest`, `windows-latest`, `macos-latest` (Python `3.12`, `3.13`) + `package-verify` | Full 3-OS release verification while staying within private-repo Actions minutes |

### Remote CI Failure Audit (`52977203382` & `52491590497`)
Both recorded CI workflow failures (`52977203382` on `19132ee` and `52491590497` on `195bca5`) completed in `2–6s` with **zero steps executed** due to the GitHub account billing/spending limit (`"The job was not started because recent account payments have failed or your spending limit needs to be increased"`). They were **not** caused by workflow syntax, dependency, type-checking, or test failures. Remote CI validation of `ci.yml` remains `BLOCKED` until account billing/monthly allowance resets or a self-hosted runner is attached.

---

## 4. Platform-Specific Notes & Limitations

- **Windows Long Paths (`LongPathsEnabled=0`):** VetLock's shared `atomic_io.py` uses compact sibling temp filenames (`.vl_<12hex>.tmp`) and Win32 extended-length paths (`\\?\...`) so atomic file writes succeed for destination paths exceeding 247–300+ characters without modifying the Windows Registry. Standard filesystem limits (255-byte single path component limit, invalid Windows filename characters) remain enforced with actionable `OSError` messages.
- **Windows Application Control (WDAC):** On endpoints where `.venv\Scripts\vetlock.exe` shims are blocked by WDAC, invoke VetLock via `python -m vetlock ...` (enabled by `src/vetlock/__main__.py`).
- **gVisor Sandbox (`--runtime gvisor`):** Requires Linux with rootless Docker and `runsc`; see [docs/gvisor-validation-runbook.md](gvisor-validation-runbook.md).
