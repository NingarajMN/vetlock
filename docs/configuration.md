# Configuration Reference

VetLock is configured through declarative local files — zero cloud control plane or account is required.

---

## 1. Canonical Policy File (`vetlock.yaml`)

Validated strictly by Pydantic (`src/vetlock/policy/schema.py`, `extra="forbid"`). See [examples/vetlock-starter.yaml](../examples/vetlock-starter.yaml) (minimal) and [examples/vetlock.yaml](../examples/vetlock.yaml) (enterprise full example).

### Top-Level Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `version` | `int` | `1` | Policy schema version (must be `1`) |
| `strict_managed_only` | `bool` | `true` | When `true`, flags any MCP server not matched by `allow_mcp` (`VL402`) and compiles `allowManagedMcpServersOnly: true` for Claude Code |
| `allow_mcp` | `list[ServerRule]` | `[]` | Approved MCP servers and optional tool allowlists |
| `deny_mcp` | `list[ServerRule]` | `[]` | Explicitly blocked MCP servers/tools (`VL401`); **always overrides `allow_mcp`** |
| `skills` | `SkillPolicy` | `{}` | Cryptographic SHA-256 pinning rules for skills & workspace instruction files |

### `ServerRule` Schema

Each entry in `allow_mcp` or `deny_mcp` **must specify exactly one transport matcher** (`server_url` XOR `server_command` XOR `server_name`):

| Field | Type | Constraints |
|---|---|---|
| `server_url` | `str \| None` | Must start with `http://` or `https://` with non-empty host/pattern. Supports strict subdomain wildcards (`https://*.mcp.company.com/*`); rejects empty/malformed wildcards (`*.`, `*..example.com`) and authority/userinfo boundary escapes. |
| `server_command` | `list[str] \| None` | Non-empty list of non-empty strings matching exact `[command, *args]` argv (e.g., `["npx", "-y", "@modelcontextprotocol/server-postgres@0.6.2"]`). |
| `server_name` | `str \| None` | Must match `^[a-zA-Z0-9._-]+$`. Note: prefer structural `server_url` or `server_command` matchers over user-chosen names. |
| `cursor_name` | `str \| None` | Optional Cursor MCP server label used when compiling `cursor/permissions.json` (`<cursor_name>:<tool>`). |
| `tools` | `list[str]` | Default `["*"]`. Tool-name glob allowlist/denylist (e.g., `["query_*", "describe_table"]`). Enforced in `vetlock guard eval`, Cursor `permissions.json`, and Python API `evaluate_policy(..., tools_by_server=...)` (CLI `vetlock policy check` evaluates static configs/skills without live tool lists); flagged as unsupported natively in Claude Code / Copilot under `vetlock policy compile --strict`. |

### `SkillPolicy` Schema

| Field | Type | Default | Description |
|---|---|---|---|
| `allowed_sha256` | `dict[str, str]` | `{}` | Maps a scoped path, artifact key, or skill/rule name to its lowercase 64-character hex SHA-256 digest. Mismatches raise `VL403` (`CRITICAL`). |
| `block_unpinned` | `bool` | `false` | When `true`, any discovered skill or workspace rule file absent from `allowed_sha256` raises `VL404` (`MEDIUM`). |

---

## 2. Cryptographic Pin Baseline (`pins.json`)

Default location: `~/.vetlock/pins.json` (override with `--pins <path>`).

- **Read-only during `vetlock scan`:** Scanning never creates or modifies `pins.json`.
- **Written only on explicit `vetlock pin`:** Requires user action; refuses to pin targets with unresolved `HIGH`/`CRITICAL` findings unless `--force` is passed.
- **Project-scoped keys:** Entries include a deterministic SHA-256 prefix of the resolved config/project directory so identically named servers (e.g., `cursor:filesystem`) in two different repos never collide.
- **Corrupt store handling:** If `pins.json` is malformed during `vetlock scan`, it is left untouched on disk and `--ci` exits with code `3` (`incomplete_scan: true`). During `vetlock pin`, a corrupt file is moved aside atomically before writing a clean baseline.

---

## 3. Managed MDM Settings (`PolicyPath` & `FailMode`)

Read-only MDM fallback settings consumed by `vetlock guard eval` and `vetlock guard status` (see [Enterprise Deployment](enterprise-deployment.md)):

| Setting | Valid Values | Precedence |
|---|---|---|
| `PolicyPath` | Non-empty filesystem path (no NUL/CR/LF) | CLI `--policy` > MDM `PolicyPath` > `<cwd>/vetlock.yaml` |
| `FailMode` | `closed` or `open` | CLI `--fail-mode` > MDM `FailMode` > default `closed` |
| `ManagedBy` | Optional string label | Informational metadata in `vetlock guard status` |

Platform lookup locations:
- **macOS:** `/Library/Managed Preferences/dev.vetlock.managed.plist` (symlink-refused, 1 MiB cap)
- **Windows:** `HKLM\SOFTWARE\Policies\VetLock` (read-only `KEY_READ`)

---

## 4. SQLite Observatory Database (`observatory.db`)

Default location: `~/.vetlock/observatory.db` (override with `--db <path>`).

- Opens in SQLite `WAL` journal mode with `PRAGMA busy_timeout = 5000` (5.0s lock wait) and `PRAGMA foreign_keys = ON`.
- Tracks schema version in `PRAGMA user_version` (`SCHEMA_VERSION = 1`).
- Automatically upgrades existing `v1.0.x` databases (`user_version = 0`) to `1` preserving all tables and rows.
- Fails closed (closing the connection before mutating WAL state) if opened against a database with `user_version > 1`.

---

## 5. Environment Variables

VetLock intentionally uses minimal environment variables:

| Variable | Used By | Purpose |
|---|---|---|
| `<NAME>` passed to `--sign-env <NAME>` | `vetlock inventory collect` | Supplies the HMAC-SHA256 signing key for canonical inventory bundles without exposing secrets in shell history or `argv`. |
| `PROGRAMDATA` | `vetlock guard` (Windows) | Resolves Windows OS-level `--managed` hook paths (defaults to `C:\ProgramData`). |
| `APPDATA` | `vetlock scan` / discovery (Windows) | Resolves roaming Windows IDE config directories (e.g., Claude Desktop / VS Code user configs). |
| `SYSTEMDRIVE` | `vetlock inventory collect --all-users` (Windows) | Locates `C:\Users` root when enumerating local user profiles. |
| `COVERAGE_CORE` | Local test runs on WDAC Windows | Set `COVERAGE_CORE=pytrace` when running `pytest --cov` if compiled C-tracer wheels are blocked by WDAC. |
