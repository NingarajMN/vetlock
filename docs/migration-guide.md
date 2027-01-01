# Migration Guide

This guide summarizes behavioral, schema, and operational changes across VetLock releases so teams can upgrade safely.

---

## Upgrading from `v1.1.0` → `v1.2.0`

**Breaking changes:** None. Fully backward compatible with `v1.1.x` policies, `pins.json`, `observatory.db`, JSON v1 reports, and CLI scripts.

### What's New
- **New `vetlock explain [RULE_ID]` command** and `-V` short version alias (`vetlock -V`).
- **SARIF 2.1.0 enrichment:** `runs[0].tool.driver.rules[]` now includes `help.text` remediation guidance for all 33 rules (fully conformant with SARIF 2.1.0).
- **Rich terminal tip:** `render_text()` appends a dimmed tip pointing developers to `vetlock explain <RULE_ID>` whenever findings are reported.
- **Starter examples:** Added `examples/vetlock-starter.yaml`, `examples/mcp-sample.json`, and `examples/github-actions-vetlock.yml`.

---

## Upgrading from `v1.0.x` → `v1.1.0`

**Breaking changes:** Minor security tightening on malformed policy wildcards; automatic forward migration on `observatory.db`.

### Actionable Changes
1. **SQLite Observatory schema versioning (`PRAGMA user_version = 1`):**
   - Existing `v1.0.x` databases (`user_version = 0`) are automatically upgraded to `user_version = 1` on first open with zero data loss.
   - **Downgrade note:** Databases upgraded to future versions (`user_version > 1`) cannot be opened by older VetLock binaries (`ObservatoryStore` fails closed with `ValueError` before mutating WAL state).
2. **Policy wildcard tightening (`_host_matches`):**
   - Malformed empty/double-dot host wildcards (`"*."`, `"*..."`, `"*..example.com"`) in `vetlock.yaml` now evaluate to `False` instead of falling through to match arbitrary hosts. Valid wildcards (`"*.mcp.company.com"`, `"mcp-*.example.com"`) are unchanged.
3. **CI coverage:** `.github/workflows/ci.yml` now collects both statement and branch coverage (`--cov-branch`).

---

## Upgrading from `v1.0.0` → `v1.0.1`

**Breaking changes:** None.

### Actionable Changes
- **Windows long paths:** Atomic writes across hooks, Observatory exports, Trust Registry cache, PinStore, inventory bundles, and CLI outputs now handle `247`–`300+` character paths via `vetlock.atomic_io` without modifying Windows Registry settings.
- **WDAC module invocation:** `python -m vetlock ...` is now supported directly via `src/vetlock/__main__.py`.
- **MDM configuration ingestion:** `vetlock guard eval` and `vetlock guard status` now automatically read read-only MDM settings (`PolicyPath`, `FailMode`) from macOS `/Library/Managed Preferences/dev.vetlock.managed.plist` or Windows `HKLM\SOFTWARE\Policies\VetLock` as fallbacks when CLI flags are omitted. Explicit `--policy` and `--fail-mode` CLI flags always take precedence.

---

## Upgrading from `v0.7.x`–`v0.9.x` → `v1.0.0`

- **Enterprise Fleet Inventory (`vetlock inventory collect`, `mdm-template`):** Additive commands; no breaking changes to `scan`, `pin`, `policy`, or `guard`.
- **gVisor Sandbox (`vetlock sandbox run --runtime gvisor`):** Now executes real rootless Docker + `runsc` containers instead of dry-run spec generation, failing closed with `runtime_unavailable` when Docker or `runsc` is absent.

---

## Upgrading from `v0.6.x` → `v0.7.0+` (Important Security Defaults)

`v0.7.0` introduced intentional fail-closed security defaults that affect automation scripts:

1. **Interactive per-target `--connect` consent:** `vetlock scan --connect` and `vetlock pin --connect` now prompt `[y/N]` per target and fail closed in non-interactive shells. Update CI jobs to pass `--yes` (or `--dangerously-run-mcp-servers`) and preferably scope targets with `--server <name>`.
2. **Sandbox tool invocation disabled by default:** `vetlock sandbox run --runtime local` now runs `initialize` + `tools/list` only by default. Pass `--invoke-tools` to opt back in to stateful tool probing (`--no-invoke` remains accepted as a deprecated no-op).
3. **Strict SSRF/network validation:** Plaintext `http://`, `localhost`, private/link-local/IMDS destinations, and embedded URL credentials are blocked under `public` policy.
4. **Honest Grade `U` Trust Scores (`v0.7.1`):** Unpolled Observatory targets report `grade: "U"` and `score: null` instead of a default score of `100`.

For full `v0.7.0` migration details, see [docs/security-migration-v07.md](security-migration-v07.md).
