# VetLock Enterprise Deployment Guide (v1.2.0)

This guide explains how enterprises compile canonical `vetlock.yaml` policies into native managed IDE configurations, generate and deploy MDM profiles for managed VetLock guard settings (`PolicyPath`, `FailMode`), verify endpoint permissions, collect offline fleet inventories, and validate enforcement honestly.

---

## 1. Deployment Maturity Layers (Clear Separation of Guarantees)

VetLock explicitly distinguishes four separate deployment layers. **Template generation alone is not MDM enforcement:**

| Layer | Description | VetLock Components | Current Verification Status (`v1.2.0`) |
|---|---|---|---|
| **1. Template Generation** | Producing syntactically valid native IDE configs and MDM starting templates | `vetlock policy compile`, `vetlock inventory mdm-template --format macos\|intune\|gpo` | `PASS` (verified via XML plist, JSON, `.reg`, and native IDE validator tests) |
| **2. Configuration Ingestion** | Application reading deployed OS MDM preferences (`PolicyPath`, `FailMode`) at runtime | `load_managed_mdm_settings()` in `src/vetlock/inventory/mdm.py`, wired into `vetlock guard eval` and `vetlock guard status` | `PASS` (verified via isolated macOS plist & mocked Windows Registry tests) |
| **3. Application-Level Enforcement** | Offline pre-invocation evaluation (`vetlock guard eval`), managed hook install (`vetlock guard install --managed`), permission audits (`vetlock policy check --verify-mdm-perms`), and CI gating (`vetlock policy check --ci`) | `guard/evaluator.py`, `guard/installer.py`, `inventory/mdm.py`, `policy/evaluator.py` | `PARTIALLY VERIFIED` (automated tests & isolated profiles `PASS`; live proprietary IDE binaries `NOT TESTED`) |
| **4. Real Enterprise Deployment Validation** | End-to-end Jamf Pro / Kandji / Microsoft Intune / Active Directory GPO rollout to real managed developer endpoints | Customer MDM infrastructure + staging ring | `NOT TESTED` (must be validated in a staging MDM ring before fleet rollout) |

---

## 2. How MDM `PolicyPath` and `FailMode` Work End-to-End

### 2.1 Generating MDM Templates (`vetlock inventory mdm-template`)

```bash
# Apple macOS configuration profile (.mobileconfig XML plist)
vetlock inventory mdm-template --format macos \
  --policy-path /etc/vetlock/vetlock.yaml \
  --fail-mode closed \
  --org-id dev.vetlock.managed \
  --out vetlock-managed.mobileconfig

# Microsoft Intune custom OMA-URI profile JSON
vetlock inventory mdm-template --format intune \
  --policy-path "C:\ProgramData\VetLock\vetlock.yaml" \
  --fail-mode closed \
  --out vetlock-intune-oma-uri.json

# Windows Group Policy Registry template (.reg)
vetlock inventory mdm-template --format gpo \
  --policy-path "C:\ProgramData\VetLock\vetlock.yaml" \
  --fail-mode closed \
  --out vetlock-gpo.reg
```

### 2.2 Where MDM Writes Settings & How VetLock Consumes Them

| Platform | MDM Delivery Mechanism | OS Storage Location Read by VetLock | Keys Consumed |
|---|---|---|---|
| **macOS** | Jamf Pro / Kandji / Mosyle / Intune `.mobileconfig` (`PayloadType: dev.vetlock.managed`) | `/Library/Managed Preferences/dev.vetlock.managed.plist` (read-only, symlink refused via `O_NOFOLLOW`, 1 MiB cap) | `PolicyPath`, `FailMode`, `ManagedBy` |
| **Windows (Intune & GPO)** | Intune Custom OMA-URI (`./Device/Vendor/MSFT/Registry/HKLM/SOFTWARE/Policies/VetLock/...`) or AD GPO `.reg` | `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\VetLock` (read-only `KEY_READ`) | `PolicyPath`, `FailMode`, `ManagedBy` |
| **Linux** | Configuration management (Ansible, Puppet, Chef, deb/rpm) | Managed hook commands via `vetlock guard install --managed --policy /etc/vetlock/vetlock.yaml --fail-mode closed` | Embedded in managed hook config files |

### 2.3 Precedence, Reloading, Verification & Removal

1. **Resolution precedence in `vetlock guard eval`:**
   - **Policy path:** Explicit `--policy <path>` CLI flag > MDM `PolicyPath` (if configured) > workspace auto-discovered `<cwd>/vetlock.yaml`.
   - **Fail mode:** Explicit `--fail-mode <closed|open>` CLI flag > MDM `FailMode` (if configured) > default `"closed"`.
   - **Note:** `vetlock guard install` embeds `--fail-mode` (default `closed`) in generated hook commands and embeds `--policy` only when `--policy` is passed. Omitting `--policy` during `vetlock guard install --managed` lets `vetlock guard eval` pick up dynamic MDM `PolicyPath` changes without rewriting IDE hook files; dynamic MDM `FailMode` takes effect whenever `vetlock guard eval` is invoked without an explicit `--fail-mode` flag.
2. **How configuration changes are reflected:** `vetlock guard eval` reads OS MDM settings fresh on every hook invocation (zero daemon restart required). Updating the MDM profile or GPO immediately takes effect on the next agent tool call.
3. **How administrators confirm successful deployment:**
   - Run `vetlock guard status --managed --json` on a target endpoint and inspect both `"statuses"` (managed hook registration) and `"mdm_settings"` (`"policy_path"`, `"fail_mode"`, `"source"`, `"warnings"`).
   - Run `vetlock policy check /path/to/vetlock.yaml --verify-mdm-perms --json` to verify managed files and ancestor directories are regular files, non-symlinks, and not group/world-writable (`mode & 0o022 == 0` on POSIX).
4. **How administrators remove a deployment:**
   - Unassign/remove the `.mobileconfig`, Intune OMA-URI profile, or GPO registry key (`HKLM\SOFTWARE\Policies\VetLock`).
   - Run `vetlock guard uninstall --managed` (removing only VetLock-managed hook entries while preserving unrelated admin hooks).
   - Confirm `vetlock guard status --managed --json` reports `"installed": false` and `"mdm_settings": {"policy_path": null, "fail_mode": null, ...}`.

---

## 3. Cross-IDE Managed Policy Compiler (`vetlock policy compile`)

VetLock also compiles one canonical [`vetlock.yaml`](../examples/vetlock.yaml) into native managed IDE JSON configurations:

```bash
vetlock policy compile examples/vetlock.yaml --out-dir ./compiled-policies
# Fail closed (exit 1, write zero files) if any control is unsupported on selected targets:
vetlock policy compile examples/vetlock.yaml --target claude-code --strict --json
```

Native managed policy files must be owned by `root` (macOS/Linux, mode `0644`) or `SYSTEM`/`Administrators` (Windows, read-only ACL for standard `Users`):

| IDE | Compiled Artifact | macOS Managed Path | Linux Managed Path | Windows Managed Path |
|---|---|---|---|---|
| **Claude Code** | `claude-code/managed-settings.json` | `/Library/Application Support/ClaudeCode/managed-settings.json` | `/etc/claude-code/managed-settings.json` | `C:\Program Files\ClaudeCode\managed-settings.json` |
| **GitHub Copilot** | `copilot/managed-settings.json` | `/Library/Application Support/GitHub Copilot/managed-settings.json` | `/etc/github-copilot/managed-settings.json` | `C:\ProgramData\GitHub Copilot\managed-settings.json` |
| **Cursor** | `cursor/permissions.json` | `/Library/Application Support/Cursor/permissions.json` | `/etc/cursor/permissions.json` | `C:\ProgramData\Cursor\permissions.json` |

### Native IDE Control Matrix vs. CI Enforcement

| Policy Control (`vetlock.yaml`) | Claude Code (`managed-settings.json`) | GitHub Copilot (`managed-settings.json`) | Cursor (`permissions.json`) | `vetlock policy check` (CI) | `vetlock guard eval` (Offline Hook) |
|---|---|---|---|---|---|
| `allow_mcp` by `server_url` wildcard | **Supported** | **Supported** | **Unsupported** (requires `cursor_name` / Enterprise Admin) | **Supported** | **Supported** |
| `allow_mcp` by exact `server_command` | **Supported** | **Supported** | **Unsupported** | **Supported** | **Supported** |
| `allow_mcp` by `server_name` | **Partial** (precedence trap if mixed) | **Partial** | **Supported** | **Supported** | **Supported** |
| `deny_mcp` (overrides `allow_mcp`) | **Supported** | **Supported** | **Unsupported** | **Supported** (`VL401`) | **Supported** (`VL401`) |
| `strict_managed_only: true` | **Requires Admin Deployment** | **Requires Admin Deployment** | **Requires Admin Deployment** | **Supported** (`VL402`) | **Supported** (`VL402`) |
| Per-tool globs (`tools: ["query_*"]`) | **Unsupported** | **Unsupported** | **Supported** | Static config only | **Supported** |
| `skills.allowed_sha256` / `block_unpinned` | **Unsupported** | **Unsupported** | **Unsupported** | **Supported** (`VL403` / `VL404`) | — |

---

## 4. Offline Enterprise Fleet Inventory (`vetlock inventory collect`)

Collect privacy-preserving endpoint inventory bundles across the current user or all local user profiles (`--all-users` with cross-user env isolation via `is_own_home`):

```bash
vetlock inventory collect --all-users --verify-signatures \
  --sign-env VETLOCK_HMAC_KEY \
  --key-id prod-2026-q4 \
  --out /var/log/vetlock/inventory.json --json
```

- **Zero source-code, prompt, or credential exfiltration:** Only redacted metadata, sorted `env_keys`/`header_keys`, and `O_NOFOLLOW` SHA-256 digests are recorded.
- **Tamper-evident bundles:** Optional HMAC-SHA256 signing via an environment variable (`--sign-env`, never a CLI flag) and atomic `0o600` file writes.

---

## 5. Staging Ring Validation Checklist (Before Fleet Rollout)

Run on a **standard (non-admin) test account** on each target OS (macOS, Windows, Linux):

- [ ] **Template & policy compilation:** `vetlock policy compile` and `vetlock inventory mdm-template` exit `0`.
- [ ] **MDM delivery & ingestion:** Deploy `.mobileconfig` / Intune OMA-URI / GPO `.reg` to staging host; confirm `vetlock guard status --managed --json` displays the expected `mdm_settings.policy_path`, `mdm_settings.fail_mode`, and zero `mdm_settings.warnings`.
- [ ] **Permission integrity:** `vetlock policy check <policy.yaml> --verify-mdm-perms --json` exits `0` with zero findings; standard user cannot modify managed policy or hook files (`Permission denied` / `Access is denied`).
- [ ] **Negative enforcement:** Denied MCP server (`VL401`) and unlisted server under `strict_managed_only: true` (`VL402`) are blocked by both native IDE settings and `vetlock guard eval`.
- [ ] **Dynamic update & clean removal:** Change `FailMode` or `PolicyPath` via MDM and verify `vetlock guard status --managed --json` reflects the update; unassign profile + run `vetlock guard uninstall --managed` and verify clean revert.
