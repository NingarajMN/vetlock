# CLI & Report Schema Reference (v1.2.0)

Every command below can be invoked as `vetlock ...` or `python -m vetlock ...`.

---

## 1. Global Options & Exit Codes

```text
vetlock [--version | -V] [--help] <command> [options]
```

### Standard Exit Codes

| Exit Code | Meaning | Triggered By |
|---:|---|---|
| `0` | **Clean / Success** | No findings meeting `--fail-on` threshold and no fatal errors; or non-`--ci` informational runs. |
| `1` | **Security Findings / Policy Violation** | Findings at or above `--fail-on` under `--ci`; `policy compile --strict` with unsupported native controls; `policy check --verify-mdm-perms` permission findings; `pin` blocked by unresolved `HIGH`/`CRITICAL` findings without `--force`; `sandbox run` verdict `suspicious` or `malicious`; `guard install`/`uninstall`/`status` client error. |
| `2` | **Usage / Configuration / Input Error** | Invalid CLI flags, unknown rule ID in `explain`, missing/invalid `vetlock.yaml`, zero discovered targets (`scan`, `policy check`, `pin`), missing optional `[live]` extra, invalid `--format`, `sandbox run` verdict `error` (`runtime_unavailable`), or file write failures. |
| `3` | **Incomplete Scan / Target Failure** | Under `--ci` (`scan`, `policy check`, `observatory poll`), or during `vetlock pin`, when one or more targets fail to parse, connect, consent, read `pins.json`, or time out (`incomplete_scan: true`). Prevents failed scans from passing CI silently. |

*Note on `vetlock guard eval`:* Defaults to `--exit-code-on-deny 0` so IDE hook runners parse the structured JSON `deny` decision on stdout cleanly; pass `--exit-code-on-deny 2` for hard exit-code blocking.

---

## 2. Commands Reference

### `vetlock scan`
Run an offline static security scan (or explicit `--connect` / `--ml` scan) across MCP configs, tool schemas, and skills/rules.

| Option | Default | Description |
|---|---|---|
| `--config PATH` | auto-discover | Explicit MCP config file to scan (repeatable; disables auto-discovery). |
| `--schema-file PATH` | none | Offline MCP tool schema JSON file or directory (repeatable; disables auto-discovery). |
| `--skills-dir PATH` | auto-discover | Explicit skills/rules directory to scan (repeatable; passing any of `--config`, `--schema-file`, or `--skills-dir` disables automatic home/cwd discovery). |
| `--no-configs` | `false` | Skip MCP configuration scanning. |
| `--no-skills` | `false` | Skip skill and rule scanning. |
| `--json` | `false` | Emit VetLock JSON v1 report to stdout. |
| `--sarif` | `false` | Emit SARIF 2.1.0 report to stdout. |
| `--ci` | `false` | Enable fail-closed CI exit codes (`1` on findings, `3` on incomplete scan). |
| `--fail-on {low,medium,high,critical}` | `medium` | Minimum severity causing exit code `1` under `--ci`. |
| `--connect` | `false` | Explicitly connect to configured MCP servers and inspect live `tools/list` (requires `[live]`). |
| `--yes` / `--dangerously-run-mcp-servers` | `false` | Approve connecting to all discovered servers without interactive `[y/N]` prompts. |
| `--server TEXT` | all | Restrict `--connect` to specific server name(s) or key(s) (repeatable). |
| `--pins PATH` | `~/.vetlock/pins.json` | PinStore baseline file to diff against (strictly read-only). |
| `--no-pins` | `false` | Disable pin baseline diffing even if `pins.json` exists. |
| `--ml` | `false` | Run optional local Llama Prompt Guard 2 classifier (requires `[ml]`). |
| `--timeout FLOAT` | `15.0` | Per-server timeout in seconds under `--connect`. |
| `--registry TEXT` | none | Local Observatory `index.json`/directory or HTTPS Trust Registry URL (`VL601`–`VL603`). |

---

### `vetlock explain [RULE_ID]`
Inspect VetLock's rule catalog and remediation steps offline.

| Argument / Option | Default | Description |
|---|---|---|
| `RULE_ID` | omitted (list all) | Specific rule ID (case-insensitive, e.g., `VL001`, `VL102`, `VL401`, `VL_DRIFT_EXEC`). |
| `--json` | `false` | Emit machine-readable JSON catalog or single-rule explanation. |

---

### `vetlock pin`
Explicitly approve and record cryptographic SHA-256 baselines for schemas, skills, and live servers.

| Option | Default | Description |
|---|---|---|
| `--config PATH` | auto-discover | Explicit MCP config file to pin with `--connect` (disables auto-discovery). |
| `--schema-file PATH` | none | Offline MCP tool schema JSON file or directory (repeatable; disables auto-discovery). |
| `--skills-dir PATH` | auto-discover | Explicit skills/rules directory to pin (repeatable; disables auto-discovery). |
| `--no-configs` / `--no-skills` | `false` | Skip config or skill discovery. |
| `--connect` | `false` | Connect to MCP servers to pin live `tools/list`. |
| `--yes` / `--dangerously-run-mcp-servers` | `false` | Non-interactive consent for `--connect`. |
| `--server TEXT` | all | Restrict `--connect` pinning to specific server(s) (repeatable). |
| `--ml` | `false` | Run optional local ML classifier during pin gating. |
| `--pins PATH` | `~/.vetlock/pins.json` | Target PinStore JSON file path. |
| `--force` | `false` | Record baselines even if unresolved `HIGH`/`CRITICAL` findings exist. |
| `--timeout FLOAT` | `15.0` | Per-server timeout in seconds under `--connect`. |

---

### `vetlock policy compile <POLICY_YAML>`
Compile `vetlock.yaml` into validated native managed configurations:
- `claude-code/managed-settings.json`
- `copilot/managed-settings.json`
- `cursor/permissions.json`

| Option | Default | Description |
|---|---|---|
| `--out-dir PATH` | `compiled-policies` | Output directory for compiled native IDE configs. |
| `--target {claude-code,copilot,cursor}` | all | Target IDE(s) to compile (repeatable). |
| `--strict` | `false` | Fail closed (exit `1`) and write zero files if any control is unsupported natively. |
| `--json` | `false` | Emit machine-readable compilation & compatibility report to stdout. |

### `vetlock policy check <POLICY_YAML>`
Evaluate local MCP configs, workspace skills, and optional MDM file permissions offline against `vetlock.yaml`.

| Option | Default | Description |
|---|---|---|
| `--config PATH` / `--skills-dir PATH` | auto-discover | Explicit configs or skills dirs (repeatable). |
| `--no-configs` / `--no-skills` | `false` | Skip MCP configs or skills. |
| `--verify-mdm-perms` | `false` | Audit managed policy/hook files and ancestor directories for symlinks or writable bits (`0o022`). |
| `--mdm-path PATH` | OS defaults | Managed path(s) to audit with `--verify-mdm-perms` (repeatable). |
| `--json` / `--sarif` | `false` | Emit JSON v1 or SARIF 2.1.0 report. |
| `--ci` / `--fail-on` | `false` / `medium` | Fail-closed CI exit codes. |

---

### `vetlock guard {install | uninstall | status | eval}`
Offline-first managed agent hooks for `claude_code`, `cursor`, `codex`, and `copilot`.

- **`vetlock guard install`**: `--client <name|all>` (repeatable), `--managed`, `--policy PATH`, `--pins PATH`, `--fail-mode {closed,open}`, `--no-backup`, `--json` (plus hidden testing overrides `--home PATH`, `--managed-root PATH`).
- **`vetlock guard uninstall`**: `--client <name|all>`, `--managed`, `--no-backup`, `--json` (plus hidden testing overrides `--home PATH`, `--managed-root PATH`).
- **`vetlock guard status`**: `--client <name|all>`, `--managed`, `--json` (plus hidden testing overrides `--home PATH`, `--managed-root PATH`).
- **`vetlock guard eval`**: reads hook JSON from stdin offline (`--client`, `--event`, `--policy`, `--pins`, `--fail-mode`, `--require-pin`, `--audit-log`, `--timeout 5.0`, `--max-bytes 1048576`, `--exit-code-on-deny 0`).

---

### `vetlock inventory {collect | mdm-template}`
- **`vetlock inventory collect`**: `--all-users`, `--out PATH`, `--verify-signatures`, `--sign-env VAR_NAME`, `--key-id ID`, `--json`.
- **`vetlock inventory mdm-template`**: `--format {macos,intune,gpo}` *(required)*, `--policy-path PATH`, `--fail-mode {closed,open}`, `--org-id ID`, `--out PATH`.

---

### `vetlock observatory {import | harvest | poll | diffs | export}`
- **`vetlock observatory import <CATALOG_JSON>`**: `--source NAME` *(required)*, `--db PATH`.
- **`vetlock observatory harvest`**: `--source {official,smithery,glama}` *(required)*, `--db PATH`, `--url URL`, `--max-pages 10`, `--timeout 15.0`, `--json`.
- **`vetlock observatory poll`**: `--db PATH`, `--opt-out-file PATH`, `--timeout 15.0`, `--concurrency 8`, `--json`, `--ci`.
- **`vetlock observatory diffs`**: `--db PATH`, `--min-severity medium`, `--limit 100`, `--json`.
- **`vetlock observatory export`**: `--db PATH`, `--out-dir registry-export`.

---

### `vetlock sandbox {extract-env | run}`
- **`vetlock sandbox extract-env <PATH>`**: `--json` (emits synthetic honeytoken metadata only — never raw values).
- **`vetlock sandbox run`**: `--cmd EXECUTABLE` *(required)*, `--arg TEXT` (repeatable), `--workdir PATH`, `--runtime {local,gvisor}`, `--gvisor-image` / `--image` (`python:3.12-slim`), `--timeout 20.0`, `--invoke-tools`, `--no-invoke` (deprecated default), `--json`.

---

## 3. Report Schemas

### VetLock JSON Report v1 (`--json`)

```json
{
  "version": 1,
  "tool_version": "1.2.0",
  "generated_at": "2027-01-01T10:00:00+00:00",
  "incomplete_scan": false,
  "coverage": {
    "configs_scanned": 1,
    "configs_failed": 0,
    "schemas_scanned": 0,
    "schemas_failed": 0,
    "skills_scanned": 0,
    "skills_failed": 0,
    "skipped": 0
  },
  "summary": {
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0,
    "info": 0
  },
  "warnings": [],
  "errors": [
    {
      "target_kind": "config",
      "path": "path/to/file.json",
      "message": "redacted error text",
      "failure_code": "VL_E005",
      "is_failure": true
    }
  ],
  "findings": [
    {
      "rule_id": "VL102",
      "severity": "high",
      "target_key": "cursor:my-server",
      "tool": "fetch_doc",
      "source": "schemas/my-server.json",
      "message": "redacted finding summary",
      "evidence": "redacted snippet",
      "fingerprint": "a1b2c3d4e5f67890"
    }
  ]
}
```

### SARIF 2.1.0 (`--sarif`)
- Conforms to `https://json.schemastore.org/sarif-2.1.0.json` (`version: "2.1.0"`).
- `runs[0].tool.driver.rules` includes all 33 rules with `id`, `name`, `shortDescription.text`, and `help.text` (remediation).
- `runs[0].results[].level` maps `CRITICAL`/`HIGH` → `error`, `MEDIUM` → `warning`, `LOW`/`INFO` → `note`.
- `runs[0].results[].partialFingerprints["vetlock/v1"]` carries a deterministic 16-hex SHA-256 fingerprint for deduplication in GitHub Code Scanning.
- `runs[0].invocations[0].executionSuccessful` is `false` whenever `incomplete_scan` is `true`.

### Typed Failure Codes (`errors[].failure_code`)

| Code | Slug | `is_failure` | Meaning |
|---|---|---:|---|
| `VL_E001` | `server_connect` | `true` | Live MCP server startup or connection failed. |
| `VL_E002` | `skill_read_error` | `true` | Failed to read or parse an agent skill/rule or companion script. |
| `VL_E003` | `file_not_found` | `false` | Optional config or skill path not found. |
| `VL_E004` | `unknown_format` | `false` | Unrecognized or non-MCP configuration format. |
| `VL_E005` | `parse_error` | `true` | Failed to parse configuration, schema, or policy file. |
| `VL_E006` | `network_blocked` | `true` | HTTP destination blocked by SSRF/network policy or transport error. |
| `VL_E007` | `store_load_error` | `true` | Failed to load pin store or trust registry feed. |
| `VL_E008` | `partial_capability` | `true` | Live MCP server returned partial capabilities or hit pagination/item caps. |
| `VL_E009` | `user_declined` | `true` | User declined live execution or `--server` filter matched no targets. |
