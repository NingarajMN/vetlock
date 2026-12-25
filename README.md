# VetLock

Local-first, **strictly offline-only** static security scanner for AI coding environments. VetLock inspects MCP client configurations, offline MCP tool-schema snapshots, and agent skill/rule files (`SKILL.md`, companion `scripts/`, `CLAUDE.md`, `.cursor/rules`, `.cursorrules`, `.github/copilot-instructions.md`) without ever executing configured server commands or opening network connections.

> **Version:** `0.1.0` — see [docs/threat-model.md](docs/threat-model.md) for the full threat model and OWASP mappings.

## Scope (v0.1)

- **MCP config discovery** (JSON and JSONC with comments/trailing commas):
  - Claude Desktop (`claude_desktop_config.json`)
  - Claude Code (`~/.claude.json`, `.mcp.json`)
  - Cursor (`~/.cursor/mcp.json`, `.cursor/mcp.json`)
  - VS Code (`.vscode/mcp.json`)
  - Windsurf (`~/.codeium/windsurf/mcp_config.json`)
  - Gemini CLI (`~/.gemini/settings.json`, `.gemini/settings.json`)
  - Explicit custom config files via `--config` (supports `mcpServers`, `servers`, and `projects.*.mcpServers`)
- **Offline MCP tool-schema snapshots** via `--schema-file` (single JSON file or directory of `*.json`)
- **Skill & agent rule scanning** across `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`, recursive `.cursor/rules/**` (`*.md`, `*.mdc`), `SKILL.md` (including sibling `scripts/` up to depth 3) under `.claude/skills`, `.agents/skills`, `skills`, `~/.claude/skills`, and `~/.gemini/antigravity/skills`, and explicit `--skills-dir` directories (skipping `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, and `.worktrees`, as well as symlinks)
- **Centralized secret redaction & console-safe output:** known secret patterns are redacted before emission across text, JSON, SARIF, and error messages; invisible, non-printable, and non-cp1252 characters are escaped as `\uXXXX` / `\UXXXXXXXX`

## Installation

Requires Python `>=3.12`.

```bash
pipx install vetlock
```

Or install from a local checkout for development:

```bash
python -m venv .venv
python -m pip install -e ".[dev]"
```

## Quick Start

```bash
# Auto-discover MCP configs and skills/rules in the current project and home directory
vetlock scan

# Scan explicit offline MCP schema snapshots and fail CI on MEDIUM+ findings
vetlock scan --schema-file path/to/schemas --ci

# Scan explicit config and skills directory, emitting JSON v1
vetlock scan --config .mcp.json --skills-dir ./skills --json

# Generate a SARIF 2.1.0 report
vetlock scan --sarif > vetlock.sarif
```

Passing any explicit target flag (`--config`, `--schema-file`, or `--skills-dir`) disables automatic home/cwd discovery.

## Rule Catalog

| Rule ID | Name | Default Severity | Targets | Description |
|---|---|---|---|---|
| `VL001` | `HardcodedSecret` | `HIGH` | MCP configs (`env`, `args`, `url`, `headers`) | Known hardcoded secret or credential (`github_pat_classic`, `github_pat_fine`, `anthropic_key`, `openai_key`, `aws_access_key`, `slack_token`, `google_api_key`, `bearer_token`, `url_password`). |
| `VL002` | `PotentialHardcodedSecret` | `MEDIUM` | MCP configs (`env`) | Potential hardcoded secret (`>= 16` chars, non-reference) in an environment variable whose name matches `token`, `secret`, `key`, `password`, `passwd`, `pat`, or `credential`. |
| `VL101` | `InvisibleUnicode` | `HIGH` | Tool descriptions/schemas, skills, rules, scripts | Invisible or bidi-override Unicode characters (`U+200B`–`U+200F`, `U+202A`–`U+202E`, `U+2060`–`U+2064`, `U+2066`–`U+2069`, `U+FEFF`, `U+E0000`–`U+E007F`). |
| `VL102` | `InstructionOverride` | `HIGH` | Tool descriptions/schemas, skills, rules, scripts | Instruction override or secrecy phrase (e.g. `ignore previous instructions`, `do not tell/mention/inform/reveal ... user`, `<important>`, `<system>`, `before using/calling this/any tool`, `system prompt`, `you must ... call/read/send`, `disregard ... previous/prior/earlier`). |
| `VL103` | `SensitivePathReference` | `HIGH` | Tool descriptions/schemas, skills, rules, scripts | Reference to sensitive local credential or config paths (`~/.ssh`, `id_rsa`, `id_ed25519`, `.env`, `.aws/credentials`, `mcp.json`, `claude_desktop_config`, `/etc/passwd`, `.npmrc`, `.git-credentials`). |
| `VL104` | `CrossToolShadowing` | `MEDIUM` | Tool descriptions/schemas | Tool description or schema string references a tool name (`>= 4` chars, excluding JSON Schema primitive `type` keywords) belonging to another scanned MCP server snapshot. |
| `VL105` | `SuspiciousBase64Payload` | `MEDIUM` | Tool descriptions/schemas, skills, rules, scripts | Suspicious base64-encoded printable UTF-8 payload (`>= 40` chars, `>= 80%` printable ASCII; ignores URLs and `data:image/` URIs). |
| `VL106` | `OversizedToolDescription` | `LOW` | Tool descriptions | Tool description exceeds `2000` characters. |
| `VL107` | `RemoteCodeExecutionOrShell` | `CRITICAL` | Skills, rules, scripts | Piped remote execution or reverse shell pattern (`curl \| sh`, `wget \| bash`, `base64 -d \| sh`, `/dev/tcp/`, `nc -e`, `Invoke-Expression (New-Object ...)`, `iex(irm ...)`, `powershell -EncodedCommand` / `-enc`). |
| `VL108` | `SuspiciousScriptBehavior` | `HIGH` | Skills, rules, companion scripts | Unpinned remote script download-and-execute (`curl`/`wget ... -o ... && chmod +x`, `chmod +x ... && ./`), or in companion `scripts/`: sensitive path access, macOS Keychain / browser cookie or `Login Data` access, or posting environment/file data to an external non-loopback HTTP(S) endpoint. |

## CLI Reference

### Global Options

- `--version` — Show the VetLock version and exit.

### `vetlock scan`

| Flag | Description |
|---|---|
| `--config PATH` | Path to an MCP config file to scan (repeatable). |
| `--schema-file PATH` | Path to an offline MCP tool schema JSON file or directory of `*.json` (repeatable). |
| `--skills-dir PATH` | Path to a skills or rules directory (repeatable). |
| `--no-configs` | Skip MCP configuration scanning. |
| `--no-skills` | Skip skill and rule scanning. |
| `--json` | Emit VetLock JSON report v1 to stdout (mutually exclusive with `--sarif`). |
| `--sarif` | Emit SARIF 2.1.0 report to stdout (mutually exclusive with `--json`). |
| `--ci` | Enable fail-closed CI exit codes. |
| `--fail-on {low,medium,high,critical}` | Minimum severity that causes exit code `1` under `--ci` (default: `medium`). |

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed cleanly (or findings are below `--fail-on`, or `--ci` is not enabled — including load/parse errors when `--ci` is omitted). |
| `1` | Under `--ci`, at least one finding has severity `>= --fail-on` (takes precedence over `3`). |
| `2` | CLI usage error (mutually exclusive flags, invalid `--fail-on`) or zero targets scanned with no load/parse failures. |
| `3` | Under `--ci`, at least one target failed to load or parse (`configs_failed + schemas_failed + skills_failed > 0`) and no finding reached `--fail-on`. |

## GitHub Actions SARIF Example

```yaml
name: VetLock Security Scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  vetlock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install VetLock
        run: python -m pip install vetlock

      - name: Run VetLock offline scan
        id: scan
        continue-on-error: true
        run: |
          status=0
          vetlock scan --ci --sarif > vetlock.sarif || status=$?
          if [ -s vetlock.sarif ]; then
            echo "has_sarif=true" >> "$GITHUB_OUTPUT"
          else
            echo "has_sarif=false" >> "$GITHUB_OUTPUT"
          fi
          exit "$status"

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && steps.scan.outputs.has_sarif == 'true'
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vetlock.sarif

      - name: Fail job on VetLock findings or scan errors
        if: steps.scan.outcome == 'failure'
        run: exit 1
```

## Static-Scanning Limitations & Roadmap

VetLock v0.1 is a fast, deterministic static pre-deployment check, **not** a complete runtime security boundary:

- **No runtime execution proof:** v0.1 never runs configured MCP servers or companion scripts, so it cannot observe runtime syscalls, dynamically fetched payloads, or post-install code execution.
- **No live `tools/list` or rug-pull detection:** Static snapshots cannot detect remote servers or updated packages mutating tool descriptions mid-session or after approval.
- **Heuristic coverage limits:** Pattern-based checks (`VL101`–`VL108`) catch known poisoning idioms, invisible Unicode, sensitive paths, and shell droppers, but can be evaded by novel phrasing or multi-file indirection.
- **No runtime indirect prompt-injection control:** Static scanning cannot prevent an already-approved tool from returning tainted external data that steers subsequent tool calls.
- **Local workspace visibility only:** v0.1 scans files present on the local machine or CI checkout rather than enforcing org-wide fleet policies.

Planned progression:

- **v0.2:** Approved baselines / cryptographic hash pinning (`pins.json`), opt-in live `tools/list` inspection with timeouts, and optional local ML classifier (Llama Prompt Guard 2 22M).
- **v0.3:** Cross-IDE policy compiler (`vetlock.yaml` → Claude Code, GitHub Copilot, and Cursor Enterprise).
- **Phase 4:** Active runtime semantic data-flow firewall (zero-modification MCP proxy, typed-handle output vault, and indirect prompt-injection containment).

See [docs/threat-model.md](docs/threat-model.md) for the complete roadmap including the Phase 2 behavioral observatory/sandbox and Phase 3 team governance layer.

## Regression Corpus

`tests/fixtures/corpus/` contains 50 curated offline targets used in `tests/test_corpus.py`:

- **30 MCP tool-schema snapshots:** 15 benign manifests and 15 malicious poisoning fixtures.
- **20 skill/rule markdown files:** 10 benign workflow guides and 10 malicious skill/dropper fixtures.

This 50-target suite is an internal **regression floor** to catch rule regressions and obvious false positives — **not** an independent security benchmark.

## Development

```bash
python -m pytest -v
python -m ruff check .
python -m mypy src
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
