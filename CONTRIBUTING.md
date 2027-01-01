# Contributing to VetLock

Thank you for your interest in contributing to **VetLock**. VetLock is an Apache-2.0 licensed, offline-first AI coding environment security and governance platform. Every change must preserve our core invariants: **offline-by-default operation**, **strict typing**, **centralized secret redaction**, and **evidence-backed claims**.

---

## 1. Local Development Setup

### Prerequisites
- Python **3.12+** (CI tests Python `3.12` and `3.13` across Ubuntu, Windows, and macOS)
- Git

### Clone & Editable Install

```bash
git clone https://github.com/NingarajMN/vetlock.git
cd vetlock
python -m venv .venv
```

Activate your virtual environment and install development + live MCP dependencies:

- **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  python -m pip install --upgrade pip
  python -m pip install -e ".[dev,live]"
  ```
- **Windows (PowerShell):**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  python -m pip install --upgrade pip
  python -m pip install -e ".[dev,live]"
  ```

> **Windows Application Control (WDAC) Note:** If your enterprise Windows endpoint blocks `.venv\Scripts\*.exe` launchers, invoke all tools via `python -m <tool>` (`python -m vetlock`, `python -m pytest`, `python -m ruff`). Never disable OS security policies.

---

## 2. Mandatory Quality Checks

Run these checks before opening a pull request:

```bash
# Lint & formatting checks (line-length <= 100, rules E/F/I/UP/B/SIM)
python -m ruff check .

# Strict static type checking (zero # type: ignore allowed in src/)
python -m mypy src

# Full non-ML unit & regression suite with statement + branch coverage
python -m pytest -m "not ml" --cov=vetlock --cov-branch
```

### Additional Verification Harnesses

- **Detection evaluation governance (offline):**
  ```bash
  python benchmarks/eval/run_eval.py --synthetic-benign-count 100
  ```
- **Synthetic performance benchmarks (offline):**
  ```bash
  python benchmarks/perf/run_benchmarks.py --scales 10,100,1000 --out-json perf.json
  ```

---

## 3. Engineering Standards & Security Invariants

All pull requests are reviewed against the following non-negotiable standards:

1. **Offline-by-default:** Never introduce silent network calls, telemetry, auto-updates, or unconsented MCP server execution.
2. **Centralized secret redaction:** Route all user-visible findings, errors, warnings, logs, backups, SQLite rows, and JSON/SARIF exports through `vetlock.redaction`.
3. **Symlink & atomic file safety:** Use `vetlock.atomic_io` for atomic writes (`fsync` + `os.replace`, compact sibling temp names, Windows long-path compatibility, `O_NOFOLLOW` symlink refusal).
4. **Strict typing (`mypy --strict`):** Annotate every function signature and return type in `src/vetlock/`. Do not add `# type: ignore` or weaken `[tool.mypy]` rules.
5. **Backward compatibility:** Preserve existing CLI flags, exit codes (`0`/`1`/`2`/`3`), JSON v1 schema, and SARIF 2.1.0 compatibility unless a documented major-version migration is approved.
6. **Test-first & honest evidence:** Include meaningful unit/regression tests using synthetic, non-sensitive fixtures. Never commit real credentials, offensive exploit payloads, or fabricated benchmark/accuracy claims.

---

## 4. Branch & Commit Workflow

- Branch from `main` using a descriptive branch name (e.g., `feat/...`, `fix/...`, `docs/...`, `test/...`).
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `perf:`, `refactor:`, `chore:`).
- Keep unrelated refactoring out of functional bug-fix PRs.
- Update relevant documentation (`README.md`, `CHANGELOG.md`, `docs/*.md`) in the same PR when CLI flags, rules, or schemas change.

---

## 5. Community & Licensing

- All participants are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
- By submitting a contribution, you agree that your work will be licensed under the [Apache License 2.0](LICENSE).
- To report a security vulnerability privately, see [SECURITY.md](SECURITY.md) rather than opening a public issue.
