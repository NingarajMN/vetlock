# VetLock Security Migration Guide: v0.6.0 -> v0.7.0

VetLock `0.7.0` introduces fail-closed defaults for live server execution, sandbox tool invocation, network destination validation, and secret persistence. Review the changes below before upgrading interactive workflows or CI/CD pipelines from `v0.6.0`.

## 1. `--connect` Requires Per-Target Approval or `--yes`

In `v0.6.0`, `vetlock scan --connect` and `vetlock pin --connect` printed a stderr notice and immediately launched all discovered MCP servers.

In `v0.7.0`:
- VetLock displays redacted previews of every discovered target on **stderr** (stripping raw `env` values, `headers` values, and URL query/fragment secrets) and prompts **`[y/N]` per target**.
- Prompts fail closed on empty input, unrecognized responses, `EOF` (non-interactive pipes/CI), or `Ctrl+C`. Declined servers are skipped and recorded as `TargetError` entries (causing exit code `3` under `--ci` if no higher-severity finding triggers exit `1`).
- **CI / automation migration:** Any non-interactive script or CI pipeline running `vetlock scan --connect` or `vetlock pin --connect` must pass `--yes` (or its explicit alias `--dangerously-run-mcp-servers`).
- **Targeted connections:** Use repeatable `--server <name-or-key>` to connect only to specific servers when `--connect` is enabled.
- **Stdio subprocess hardening:** Child stdio servers now strip dangerous loader and environment override variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT`, `BASH_ENV`, `ENV`, `PATH`, `PATHEXT`, `COMSPEC`, `SYSTEMROOT`, `WINDIR`, `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`) and run inside an isolated temporary `cwd`. Servers that previously relied on relative working-directory paths or loader env overrides in `mcpServers.*.env` should pass explicit paths or arguments instead.

```bash
# v0.6.0 CI command
vetlock scan --config .mcp.json --connect --ci

# v0.7.0 CI command
vetlock scan --config .mcp.json --connect --yes --ci

# v0.7.0 targeted connection
vetlock scan --config .mcp.json --connect --server github --yes --ci
```

## 2. `vetlock sandbox run --runtime local` Disables `tools/call` by Default

In `v0.6.0`, `vetlock sandbox run --runtime local` automatically invoked up to 3 tools via `tools/call` during stateful probing unless `--no-invoke` was passed.

In `v0.7.0`:
- Automatic `tools/call` invocation is **disabled by default** (`initialize` + `tools/list` only).
- Pass `--invoke-tools` to explicitly opt in to probing up to 3 tools via `tools/call`.
- `--no-invoke` remains accepted (hidden) for backward compatibility; if both `--invoke-tools` and `--no-invoke` are passed, `--no-invoke` wins (`tools/call` stays disabled).
- Both text and JSON outputs now include honest capability reporting:
  - `--runtime local` reports `isolation_level: "process_only"`, `measured_rules: ["VL502", "VL505"]`, `unmeasured_rules: ["VL501", "VL503", "VL504"]`, `tools_invoked`, and `limitations`.
  - `--runtime gvisor` reports `executed: false`, `isolation_level: "gvisor_spec_only"`, `measured_rules: []`, and `unmeasured_rules: ["VL501", "VL502", "VL503", "VL504", "VL505"]` because it generates a hardened `docker run` spec without executing containers.

```bash
# v0.7.0 safe default (initialize + tools/list only)
vetlock sandbox run --cmd python --arg server.py --runtime local --json

# Opt in to stateful tools/call probing
vetlock sandbox run --cmd python --arg server.py --runtime local --invoke-tools --json
```

## 3. `vetlock observatory poll` Enforces HTTPS-Only `public` Policy

In `v0.6.0`, `vetlock observatory poll` permitted `http://` URLs and only checked literal non-global IPs.

In `v0.7.0`:
- `vetlock observatory poll` enforces `policy="public"` with `allow_http=False` and `allow_userinfo=False` through `src/vetlock/net_security.py`.
- Plaintext `http://` endpoints, `localhost` / `*.localhost`, URL userinfo (`user:pass@`), non-canonical numeric IPv4 shorthands, IPv6 zone identifiers, private/CGNAT ranges, loopback addresses, and cloud metadata IPs (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`) are blocked before connecting and on DNS resolution / redirect hops.
- Any legacy `http://` or private `remote_mcp` targets stored in `observatory.db` will be recorded as failed poll snapshots rather than contacted. Update those catalog entries to `https://` public endpoints.
- `vetlock observatory harvest` and `vetlock scan --registry <URL>` enforce `policy="public"` with DNS SSRF and redirect validation (blocking `HTTPS -> HTTP` downgrades and non-global targets). HTTP `--connect` uses `local_approved` policy by default while still blocking link-local/IMDS/multicast/reserved destinations and unsafe redirects.

## 4. Secret Redaction & Storage Compatibility (`observatory.db`, `pins.json`, `registry-cache`)

- **Schema compatibility:** Existing `~/.vetlock/observatory.db` SQLite databases and `~/.vetlock/pins.json` files remain **100% schema-compatible** — no manual database migration is required.
- **Automatic write-time redaction & permissions:** New writes to `observatory.db` (target fields, snapshot `tools_json`/`error`, drift `added_text`/`summary`), `pins.json` (server/skill source metadata), and `registry-cache` envelopes automatically redact expanded secret patterns (PEM private keys, URL credentials/query secrets, GitLab/npm/Hugging Face/PyPI/SendGrid/Stripe/GitHub/AWS/Slack/Google tokens, JWTs, Bearer/Basic auth) and enforce owner-only permissions on POSIX (`0o700` on directories, `0o600` on files).
- **Registry cache refresh:** `TrustRegistryClient` now validates cached HTTP(S) envelopes under `~/.vetlock/registry-cache/<sha256>.json` using `url_sha256` alongside a redacted `url` field. Legacy cache entries without `url_sha256` are treated as cache misses and refresh cleanly on the next `vetlock scan --registry <URL>` fetch.
