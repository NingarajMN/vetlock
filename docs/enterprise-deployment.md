# VetLock Enterprise Deployment Guide (v0.3.0)

This guide explains how to compile a single canonical `vetlock.yaml` policy into native managed IDE configurations, deploy them via MDM/admin tooling across macOS, Windows, and Linux, combine endpoint enforcement with `vetlock policy check` in CI, and verify that controls actually hold after rollout.

---

## 1. End-to-End Policy Workflow

VetLock v0.3.0 separates **policy authoring**, **native IDE distribution**, and **CI verification**:

1. **Author one canonical policy** (`vetlock.yaml` — see [`examples/vetlock.yaml`](../examples/vetlock.yaml)).
2. **Compile and validate** native JSON payloads for each target IDE:
   ```bash
   vetlock policy compile examples/vetlock.yaml --out-dir ./compiled-policies
   ```
   This emits:
   - `compiled-policies/claude-code/managed-settings.json`
   - `compiled-policies/copilot/managed-settings.json`
   - `compiled-policies/cursor/permissions.json`
3. **Review the Policy Compatibility Report** printed by `vetlock policy compile` (or pass `--json` for CI parsing):
   - `supported`: Enforced natively by the compiled JSON file.
   - `partial`: Enforced with caveats (e.g., `serverName`-only weak boundary, Claude Code `serverName` precedence trap, or Copilot's built-in GitHub MCP server exemption).
   - `unsupported`: No native equivalent in that IDE's JSON file (e.g., `deny_mcp` in Cursor `permissions.json`, per-tool globs in Claude Code / Copilot, or `skills` SHA-256 pinning).
   - `requires_admin_deployment`: Effective only when deployed to a root/Administrator-owned managed path or configured in the vendor's Enterprise Admin console.
4. **Fail-closed compilation (`--strict`)**: If your compliance posture prohibits silent omissions, add `--strict`:
   ```bash
   vetlock policy compile policy.yaml --target claude-code --strict
   ```
   When any target has an `unsupported` compatibility item, `--strict` exits with code `1` and writes **zero** files to `--out-dir`.
5. **Deploy via MDM** to developer endpoints (Section 2) **and** run `vetlock policy check` in CI (Section 3) to close native IDE gaps.

> **Offline guarantee:** `vetlock policy compile` and `vetlock policy check` never spawn MCP servers and never make network calls.

---

## 2. MDM & Admin Deployment Paths by IDE

Native managed policy files must be placed in system-level directories owned by `root` (macOS/Linux) or `Administrator` / `SYSTEM` (Windows) with **read-only permissions for standard users** (`0644` on Unix, read-only ACL for `Users` on Windows). If a standard developer account can edit or delete the file, the policy is advisory rather than enforced.

### 2.1 Claude Code (`claude-code/managed-settings.json`)

| OS | Managed File Path | Recommended Delivery |
|---|---|---|
| **macOS** | `/Library/Application Support/ClaudeCode/managed-settings.json` | Jamf Pro, Kandji, Mosyle, or Intune package/script (`root:wheel`, mode `0644`) |
| **Linux** | `/etc/claude-code/managed-settings.json` | Ansible, Puppet, Chef, or deb/rpm config package (`root:root`, mode `0644`) |
| **Windows** | `C:\Program Files\ClaudeCode\managed-settings.json` | Microsoft Intune Win32 app / PowerShell remediation or GPO File Preference (owned by `SYSTEM`/`Administrators`, read-only for `Users`) |

**Key behaviors & caveats:**
- `strict_managed_only: true` compiles to `"allowManagedMcpServersOnly": true`, preventing user-level (`~/.claude.json`, `.mcp.json`) servers from loading unless matched by `allowedMcpServers`.
- Every entry in `allowedMcpServers` and `deniedMcpServers` contains **exactly one** key (`serverUrl`, `serverCommand`, or `serverName`).
- **Precedence trap:** Avoid mixing `server_name` with `server_url` or `server_command` in `allow_mcp`. Claude Code ignores `serverName` fallback for transports that already have structural matchers. VetLock warns with `partial` when this occurs.
- Per-tool globs (`tools: ["query_*"]`) and `skills` SHA-256 rules are **not** enforced by Claude Code's `managed-settings.json`.

### 2.2 GitHub Copilot (`copilot/managed-settings.json`)

| OS | Managed File Path | Recommended Delivery |
|---|---|---|
| **macOS** | `/Library/Application Support/GitHub Copilot/managed-settings.json` | Jamf Pro / Kandji / Intune (`root:wheel`, mode `0644`) + GitHub Enterprise MCP policy |
| **Linux** | `/etc/github-copilot/managed-settings.json` | Ansible / Puppet / OS package (`root:root`, mode `0644`) + GitHub Enterprise MCP policy |
| **Windows** | `C:\ProgramData\GitHub Copilot\managed-settings.json` | Intune / GPO (`SYSTEM`/`Administrators` full control, `Users` read-only) + GitHub Enterprise MCP policy |

**Key behaviors & caveats:**
- Combine OS-level `managed-settings.json` deployment with **GitHub Organization / Enterprise Admin** MCP settings (MCP policy & Enterprise MCP Registry allowlist in GitHub Enterprise settings, plus VS Code MDM policy if governing VS Code Copilot Chat).
- `allowedMcpServers` is **fail-closed** when present: an empty `"allowedMcpServers": []` blocks all third-party MCP servers. Setting `strict_managed_only: false` emits a `partial` compatibility note because Copilot managed allowlists remain fail-closed.
- **Built-in server exemption:** Copilot's built-in GitHub MCP server may remain exempt from third-party `allowedMcpServers` restrictions depending on your GitHub Enterprise policy; review the GitHub Enterprise MCP toggle separately.
- Per-tool globs and `skills` SHA-256 rules are **not** enforced natively.

### 2.3 Cursor (`cursor/permissions.json` + Enterprise Admin Controls)

| OS | Managed File Path | Recommended Delivery |
|---|---|---|
| **macOS** | `/Library/Application Support/Cursor/permissions.json` | Jamf Pro / Kandji / Intune (`root:wheel`, mode `0644`) |
| **Linux** | `/etc/cursor/permissions.json` | Ansible / Puppet / OS package (`root:root`, mode `0644`) |
| **Windows** | `C:\ProgramData\Cursor\permissions.json` | Intune / GPO (`SYSTEM`/`Administrators` full control, `Users` read-only) |

**Key behaviors & caveats:**
- `permissions.json` compiles `allow_mcp` rules that define `cursor_name` (or `server_name`) into `"<server>:<tool>"` entries inside `"mcpAllowlist"` (e.g., `"postgres:query_*"`).
- **Empty-array guard:** VetLock **never** emits `"mcpAllowlist": []`. An empty array in Cursor `permissions.json` can fall back to cached `state.vscdb` permissions. If no Cursor-named allow rules exist, VetLock omits `"mcpAllowlist"` and records an `unsupported` compatibility item.
- **Required Cursor Enterprise Admin MCP controls:** `permissions.json` is **allowlist-only** and matches by Cursor server label rather than transport URL or stdio argv. To enforce:
  - `deny_mcp` rules,
  - `server_url` / `server_command` rules without a `cursor_name`, or
  - `strict_managed_only` lockdown of arbitrary developer-added MCP servers,
  you **must** also configure MCP Access Control in the **Cursor Enterprise Admin Dashboard** (and/or distribute a locked-down MDM `mcp.json`) and gate repository configs with `vetlock policy check` in CI.

---

## 3. Native IDE Enforcement vs. `vetlock policy check` in CI

No single IDE enforces every governance control natively. Pairing MDM-deployed native configs with `vetlock policy check` in CI provides defense in depth:

| Policy Control (`vetlock.yaml`) | Claude Code (`managed-settings.json`) | GitHub Copilot (`managed-settings.json`) | Cursor (`permissions.json`) | `vetlock policy check` (CI / Local) |
|---|---|---|---|---|
| `allow_mcp` by `server_url` wildcard | **Supported** (`serverUrl`) | **Supported** (`serverUrl`) | **Unsupported** (requires `cursor_name` or Enterprise Admin) | **Supported** (component-scoped scheme/host/path match) |
| `allow_mcp` by exact `server_command` | **Supported** (`serverCommand`) | **Supported** (`serverCommand`) | **Unsupported** (requires `cursor_name` or Enterprise Admin) | **Supported** (exact `[command, *args]` match) |
| `allow_mcp` by `server_name` | **Partial** (label only; precedence trap if mixed) | **Partial** (label only) | **Supported** (maps to `<name>:<tool>`) | **Supported** (name match) |
| `deny_mcp` (overrides `allow_mcp`) | **Supported** (`deniedMcpServers`) | **Supported** (`deniedMcpServers`) | **Unsupported** (use Cursor Enterprise Admin) | **Supported** — `VL401` (`HIGH`) |
| `strict_managed_only: true` | **Requires Admin Deployment** (`allowManagedMcpServersOnly`) | **Requires Admin Deployment** (fail-closed when set) | **Requires Admin Deployment** (Enterprise Admin controls) | **Supported** — `VL402` (`HIGH`) |
| Per-tool globs (`tools: ["query_*"]`) | **Unsupported** | **Unsupported** | **Supported** (`mcpAllowlist` `<server>:<tool>`) | **N/A** (static config check inspects server definitions) |
| `skills.allowed_sha256` pinning | **Unsupported** | **Unsupported** | **Unsupported** | **Supported** — `VL403` (`CRITICAL`) |
| `skills.block_unpinned: true` | **Unsupported** | **Unsupported** | **Unsupported** | **Supported** — `VL404` (`MEDIUM`) |

### Recommended CI Gate (GitHub Actions)

Run `vetlock policy check` on every pull request that modifies MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) or agent skills/rules (`SKILL.md`, `CLAUDE.md`, `.cursor/rules/**`, `.github/copilot-instructions.md`):

```yaml
name: VetLock Policy Check
on:
  pull_request:

jobs:
  policy-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install vetlock
      - name: Enforce organization MCP & skill policy
        run: |
          vetlock policy check policy/vetlock.yaml \
            --ci \
            --fail-on medium \
            --sarif > vetlock-policy.sarif
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vetlock-policy.sarif
```

**Exit codes under `--ci`:**
- `0`: All discovered MCP configs and skills comply with `vetlock.yaml` (no findings at or above `--fail-on`).
- `1`: Policy violation detected (`VL401`–`VL404` at or above `--fail-on`).
- `2`: Invalid `vetlock.yaml` schema or CLI argument error.
- `3`: Unreadable or malformed local MCP config / skill file (fail-closed).

---

## 4. Post-Deployment Enforcement Verification Checklist

Run this checklist on a **standard (non-admin) test developer account** on each OS (macOS, Windows, Linux) after MDM rollout:

### A. File Integrity & Permissions
- [ ] **Compiled payloads validated:** `vetlock policy compile policy/vetlock.yaml --out-dir ./out` exited `0` (and passed `--strict` if required for the target subset).
- [ ] **Correct paths:** Managed JSON files exist at the exact OS-specific paths listed in Section 2.
- [ ] **Tamper resistance:** Attempt to modify or delete each managed JSON file as a standard developer user:
  - macOS/Linux: `echo '{}' >> "/Library/Application Support/ClaudeCode/managed-settings.json"` returns `Permission denied`.
  - Windows: Attempting to edit `C:\Program Files\ClaudeCode\managed-settings.json` or `C:\ProgramData\Cursor\permissions.json` as a standard user fails with `Access is denied`.
- [ ] **Cursor empty-array check:** Confirm `cursor/permissions.json` either contains a non-empty `"mcpAllowlist"` array of `"<server>:<tool>"` strings or omits `"mcpAllowlist"` entirely (never `[]`).

### B. Negative Enforcement Tests (Must Be Blocked)
- [ ] **Claude Code — Denied server:** Add a server matching `deny_mcp` (e.g., `http://insecure.example.com/mcp`) to project `.mcp.json`; restart Claude Code and verify the server is rejected.
- [ ] **Claude Code — Unlisted server:** Add an unlisted stdio server (`npx -y @example/unlisted-mcp`) to `.mcp.json`; verify `allowManagedMcpServersOnly: true` blocks it.
- [ ] **GitHub Copilot — Unlisted & denied servers:** Add an unlisted third-party MCP server to `.vscode/mcp.json` or Copilot config; reload IDE and verify Copilot refuses to start or expose tools from it.
- [ ] **Cursor — Disallowed tool:** With `postgres:query_*` allowlisted, verify a non-allowlisted tool (e.g., `postgres:drop_table`) is blocked by `permissions.json`.
- [ ] **Cursor — Enterprise Admin lockdown:** Attempt to add a denied or unlisted MCP server in Cursor settings; verify Cursor Enterprise Admin MCP policy blocks it.

### C. Positive Enforcement Tests (Must Succeed)
- [ ] **Allowlisted remote server:** Configure a server matching `allow_mcp` (`server_url`, e.g., `https://dev.mcp.company.com/sse`); verify Claude Code and Copilot load it normally.
- [ ] **Allowlisted exact stdio command:** Configure the exact pinned `server_command` array (e.g., `["npx", "-y", "@modelcontextprotocol/server-postgres@0.6.2"]`); verify it connects cleanly, and verify changing any argument or version tag causes it to be blocked.
- [ ] **Cursor allowlisted tool:** Verify an allowlisted tool (`postgres:query_users`) executes as expected in Cursor.

### D. CI Policy Gate Verification
- [ ] **Compliant repo passes:** `vetlock policy check policy/vetlock.yaml --ci` exits `0`.
- [ ] **Denied server fails CI (`VL401`):** Temporarily add a `deny_mcp` entry to `.mcp.json` and confirm `vetlock policy check policy/vetlock.yaml --ci` exits `1` with `VL401`.
- [ ] **Unlisted server fails CI (`VL402`):** Temporarily add an unlisted server with `strict_managed_only: true` and confirm exit `1` with `VL402`.
- [ ] **Tampered skill fails CI (`VL403`):** Modify a pinned `SKILL.md` or `CLAUDE.md` by one byte and confirm exit `1` with `VL403` (`CRITICAL`).
- [ ] **Invalid policy fails closed:** Corrupt `vetlock.yaml` (e.g., set both `server_url` and `server_command` on one rule) and confirm exit `2` with a redacted validation error.
