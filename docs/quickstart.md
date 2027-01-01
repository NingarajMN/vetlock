# VetLock Quickstart (5-Minute Developer Guide)

This guide walks a first-time developer through the complete local workflow in 7 steps: **install → scan → understand findings → review remediation → export reports → verify privacy guarantees → clean removal**.

Everything below runs **100% offline** by default. VetLock will not launch your MCP servers, send telemetry, or contact external networks.

---

## Step 1: Install VetLock

Install into an isolated Python 3.12+ virtual environment from a source checkout or built wheel (see [Installation Guide](installation.md) for all options):

```bash
git clone https://github.com/NingarajMN/vetlock.git
cd vetlock
python -m venv .venv

# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install .
vetlock --version
```

> **Windows Application Control (WDAC):** If `.venv\Scripts\vetlock.exe` is blocked by endpoint policy, use `python -m vetlock --version` (all subcommands work identically via `python -m vetlock ...`).

---

## Step 2: Run Your First Offline Local Scan

### Scan a clean starter MCP config (10-second verification)

```bash
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins
```

Expected output:

```text
No issues found.
Coverage: configs 1 scanned / 0 failed, schemas 0 scanned / 0 failed, skills 0 scanned / 0 failed, skipped 0
```

### Scan your own workspace and local IDE configurations

```bash
vetlock scan
```

By default, `vetlock scan` automatically discovers:
- Local MCP client configs across 9 supported clients (Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex, OpenCode, Antigravity) plus plugin manifests and static VS Code extension definitions
- Project and user agent skills/rules (`SKILL.md` + companion `scripts/`/`bin/`/`hooks/`/`lib/`/`tools/`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules`, `.cursorrules`, `.github/copilot-instructions.md`)

---

## Step 3: Understand the Findings

Try scanning a bundled adverse test fixture (synthetic, offline, non-executable) to see how VetLock reports findings:

```bash
vetlock scan --schema-file tests/fixtures/corpus/mcp/malicious/system_prompt_override.json --no-configs --no-skills --no-pins
```

Every finding displays:
- **Severity:** `[CRITICAL]`, `[HIGH]`, `[MEDIUM]`, `[LOW]`, or `[INFO]`
- **Rule ID:** e.g., `VL001` (hardcoded secret), `VL102` (instruction override), `VL301` (mutated pinned tool), `VL401` (policy denial)
- **Target & Tool:** `<client>:<server> / <tool>` plus source file path
- **Redacted Evidence:** Any secret-like substrings are redacted automatically before rendering
- **Coverage Summary:** Exact counts of scanned, failed, and skipped targets so errors never silently masquerade as a clean pass

---

## Step 4: Review Recommended Remediation

Use VetLock's built-in offline rule browser to inspect any rule ID and its remediation steps:

```bash
# Explain a specific rule ID (case-insensitive)
vetlock explain VL102

# List all 33 VetLock security rules
vetlock explain
```

For CI policy gating, start with the minimal starter policy in [examples/vetlock-starter.yaml](../examples/vetlock-starter.yaml):

```bash
vetlock policy check examples/vetlock-starter.yaml --config examples/mcp-sample.json --no-skills --ci
```

To record an approved cryptographic SHA-256 baseline for your project's skills and schemas (never auto-pinned without your explicit command):

```bash
vetlock pin --schema-file tests/fixtures/corpus/mcp/benign/filesystem.json --no-configs --no-skills
```

---

## Step 5: Generate Machine-Readable Reports (JSON & SARIF 2.1.0)

### VetLock JSON v1 Report

```bash
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins --json > vetlock-report.json
```

### SARIF 2.1.0 Report (for GitHub Code Scanning & IDE Security Panels)

```bash
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins --sarif --ci --fail-on high > vetlock.sarif
```

See [CLI & Report Schema Reference](cli-reference.md) for exact JSON v1 and SARIF 2.1.0 schemas and CI exit codes (`0` = clean, `1` = findings/policy failure, `2` = CLI/config error, `3` = incomplete scan).

---

## Step 6: Understand VetLock's Privacy Guarantees

- **Zero network egress by default:** `vetlock scan`, `vetlock explain`, `vetlock policy check`, `vetlock policy compile`, `vetlock guard eval`, and `vetlock inventory collect` never open network sockets.
- **Zero telemetry:** VetLock has no analytics, crash reporting, or phone-home code.
- **Zero unconsented execution:** MCP servers are never spawned unless you explicitly pass `--connect` (which prompts `[y/N]` per target unless `--yes` is passed).
- **Automatic redaction everywhere:** Secret values are redacted across terminal output, JSON, SARIF, backups, audit logs, and SQLite databases.

Read the full specification in [Privacy & Data Handling](privacy.md).

---

## Step 7: Remove VetLock Cleanly

If you installed guard hooks, remove them cleanly first (unrelated user/admin hooks are preserved):

```bash
vetlock guard uninstall --client all
```

Then uninstall the Python package and optionally delete local state (`~/.vetlock/`):

```bash
python -m pip uninstall -y vetlock
```

Optionally remove local baselines/databases created under `~/.vetlock/`:
- **Linux / macOS:** `rm -rf ~/.vetlock`
- **Windows PowerShell:** `Remove-Item -Recurse -Force "$env:USERPROFILE\.vetlock"`

---

## Next Steps
- Full command flags & report schemas: [CLI Reference](cli-reference.md)
- Policy & pinning configuration: [Configuration Reference](configuration.md)
- Enterprise guard hooks, fleet inventory & MDM: [Enterprise Deployment](enterprise-deployment.md)
- Hit an issue? Check [Troubleshooting](troubleshooting.md)
