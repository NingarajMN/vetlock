# Installation Guide

VetLock supports **Python 3.12+** on **Linux**, **macOS**, and **Windows** (see [Supported Platforms](supported-platforms.md)).

> **Distribution status:** VetLock is currently distributed from source, Git tags, and built wheel/sdist artifacts (`dist/vetlock-1.2.0-py3-none-any.whl`). PyPI publication is not yet enabled — do not run `pip install vetlock` from public PyPI until an official PyPI release is announced.

---

## 1. Prerequisites

- **Python:** `3.12` or `3.13` (recommended; CI verified)
- **pip:** `24.0+`
- **Optional (for `--runtime gvisor` only):** Linux host with rootless Docker and gVisor (`runsc`) — see [gVisor Validation Runbook](gvisor-validation-runbook.md)

Verify your Python version:

```bash
python --version
```

---

## 2. Installation Options

Always prefer an isolated virtual environment (`python -m venv .venv`) so VetLock's dependencies do not conflict with system packages.

### Option A: Core Offline Scanner (Recommended Default)

Installs only 4 lightweight runtime dependencies (`typer`, `rich`, `pyyaml`, `pydantic`). Supports all offline scanning, pinning, policy compilation/checking, guard hooks, fleet inventory, MDM templates, and reporting.

```bash
git clone https://github.com/NingarajMN/vetlock.git
cd vetlock
python -m venv .venv
# Activate .venv, then:
python -m pip install --upgrade pip
python -m pip install .
```

### Option B: With Live MCP Protocol Inspection (`[live]`)

Adds the `mcp>=1.10` SDK required only for opt-in `vetlock scan --connect`, `vetlock pin --connect`, `vetlock observatory poll`, and `vetlock sandbox run --runtime local`.

```bash
python -m pip install ".[live]"
```

### Option C: With Optional Local ML Prompt-Injection Classifier (`[ml]`)

Adds `transformers>=4.44` and `torch` required only when passing `--ml` (runs Llama Prompt Guard 2 locally; large download ~1–3 GB depending on platform PyTorch wheel).

```bash
python -m pip install ".[ml]"
```

> **Note:** `[ml]` is optional and excluded from default CI runs (`-m "not ml"`). Core offline heuristics, secret checks, pinning, and policy enforcement work without `[ml]`.

### Option D: Install from a Locally Built Wheel (Air-Gapped / Enterprise)

Build reproducible wheel and sdist artifacts on a build host:

```bash
python -m pip install build
python -m build --outdir dist
```

Transfer `dist/vetlock-1.2.0-py3-none-any.whl` (plus its SHA-256 checksum) and install:

```bash
python -m pip install dist/vetlock-1.2.0-py3-none-any.whl
```

### Option E: Contributor / Development Install (`[dev,live]`)

```bash
python -m pip install -e ".[dev,live]"
```

---

## 3. Verifying Installation

```bash
vetlock --version
python -m vetlock --version
vetlock --help
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins --ci
```

Expected output: `vetlock 1.2.0` and exit code `0` on the starter sample config.

---

## 4. Windows Application Control (WDAC) Environments

On enterprise Windows endpoints with Application Control policies that block unsigned `.exe` console-script wrappers inside `.venv\Scripts\`, run VetLock via Python's module entry point:

```powershell
.\.venv\Scripts\python.exe -m vetlock --version
.\.venv\Scripts\python.exe -m vetlock scan --config examples/mcp-sample.json --no-skills --no-pins
```

`src/vetlock/__main__.py` invokes the exact same CLI with identical flags, exit codes, and output.

---

## 5. Upgrading

```bash
git fetch --tags
git checkout v1.2.0
python -m pip install --upgrade .
```

See [Migration Guide](migration-guide.md) before upgrading across major/minor security milestones (especially `v0.6 -> v0.7` and `v1.0 -> v1.1`).

---

## 6. Clean Uninstallation

1. Remove any installed IDE guard hooks (preserving non-VetLock hooks):
   ```bash
   vetlock guard uninstall --client all
   ```
2. Uninstall the Python package:
   ```bash
   python -m pip uninstall -y vetlock
   ```
3. Optionally remove local baselines, Observatory SQLite databases, and cached registry metadata in `~/.vetlock/`:
   - Linux/macOS: `rm -rf ~/.vetlock`
   - Windows PowerShell: `Remove-Item -Recurse -Force "$env:USERPROFILE\.vetlock"`
