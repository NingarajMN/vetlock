# Developer Onboarding Tutorial: Securing an AI-Assisted Repo in 10 Minutes (DRAFT)

> **Status:** `DRAFT — Every command verified against VetLock v1.2.0.`

---

## Prerequisites
- Python `3.12+`
- A local Git repository using Cursor, Claude Code, Codex, VS Code, or GitHub Copilot (or use VetLock's bundled `examples/` files)

---

## Step 1: Install VetLock in an Isolated Virtual Environment

```bash
git clone https://github.com/NingarajMN/vetlock.git
cd vetlock
python -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
vetlock -V
```

## Step 2: Run Your First Clean Offline Scan

```bash
vetlock scan --config examples/mcp-sample.json --no-skills --no-pins
```

You should see `No issues found.` and a `Coverage:` line confirming 1 config scanned and 0 failed.

## Step 3: Inspect How VetLock Catches a Poisoned MCP Tool Schema

```bash
vetlock scan --schema-file tests/fixtures/corpus/mcp/malicious/system_prompt_override.json --no-configs --no-skills --no-pins
```

Look up the flagged rule ID (`VL102`) offline for exact remediation guidance:

```bash
vetlock explain VL102
```

## Step 4: Approve a Cryptographic Baseline (`vetlock pin`)

VetLock never auto-pins targets silently. When you have reviewed a benign schema or skill folder, explicitly record its SHA-256 baseline:

```bash
vetlock pin --schema-file tests/fixtures/corpus/mcp/benign/filesystem.json --no-configs --no-skills
```

Future runs of `vetlock scan` diff against `~/.vetlock/pins.json` read-only and raise `VL301` (`CRITICAL`) if a pinned tool description mutates.

## Step 5: Enforce a Policy in GitHub Actions (SARIF 2.1.0)

1. Copy [examples/vetlock-starter.yaml](../../examples/vetlock-starter.yaml) to `vetlock.yaml` in your repository and list your approved MCP servers.
2. Validate locally:
   ```bash
   vetlock policy check vetlock.yaml --config examples/mcp-sample.json --no-skills --ci
   ```
3. Copy [examples/github-actions-vetlock.yml](../../examples/github-actions-vetlock.yml) to `.github/workflows/vetlock.yml` to run offline `vetlock scan --sarif --ci --fail-on high` gating on every pull request. To also enforce your repository `vetlock.yaml` policy in CI, add a workflow step running `vetlock policy check vetlock.yaml --sarif --ci`.

## Step 6: Optional — Install Local Offline Guard Hooks

```bash
vetlock guard status --client all
vetlock guard install --client cursor --policy ./vetlock.yaml
```

Remove them cleanly anytime (unrelated hooks are preserved):

```bash
vetlock guard uninstall --client cursor
```
