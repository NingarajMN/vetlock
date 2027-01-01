# VetLock IDE Hook & Policy Integration Compatibility Matrix

**Version:** `1.0.1` (Release Candidate)  
**Updated:** 2026-12-31

> **Verification Boundary:** This matrix strictly distinguishes **isolated temporary-profile verification** (automated tests against VetLock's file/schema/CLI implementation in isolated directories, without modifying any real developer IDE configuration) from **real proprietary IDE binary integration testing** (running actual vendor IDE applications end-to-end). Never treat fixture/profile verification as real vendor binary verification.

---

## 1. Guard Hook Integration Matrix (`vetlock guard`)

| Client | Supported Version | Supported Operating Systems | Installation Verified (Isolated Profile) | Status Verified (Isolated Profile) | Removal Verified (Isolated Profile) | Actual Client Integration Verified | Known Limitations |
|---|---|---|---|---|---|---|---|
| **Claude Code** (`claude_code`) | Hook schema `PreToolUse` / `SessionStart` (`settings.json` / `managed-settings.json`) | Linux, macOS, Windows | `PASS` (`tests/test_ide_lifecycle.py`, `tests/test_guard_installer.py`) | `PASS` | `PASS` | `NOT TESTED` (proprietary binary not automated in CI) | User-scope `~/.claude/settings.json` is user-editable without OS `--managed` / MDM rollout; IDE hook payload formats may change across Claude Code releases. |
| **Cursor** (`cursor`) | Hook schema `beforeMCPExecution` / `SessionStart` (`hooks.json`) | Linux, macOS, Windows | `PASS` (including Windows long paths `247`–`300+` chars) | `PASS` | `PASS` | `NOT TESTED` (proprietary binary not automated in CI) | User-scope `~/.cursor/hooks.json` is user-editable without OS `--managed` rollout; Cursor `permissions.json` (compiled by `vetlock policy compile`) is allowlist-only and does not natively enforce `deny_mcp`. |
| **OpenAI Codex** (`codex`) | User `hooks.json` & managed `requirements.toml` (`PreToolUse` / `SessionStart`) | Linux, macOS, Windows | `PASS` (JSON + byte-preserving `tomllib`-validated `requirements.toml`) | `PASS` | `PASS` | `NOT TESTED` (proprietary binary not automated in CI) | Managed `requirements.toml` editor conservatively aborts untouched (`GuardTomlError`) on malformed TOML, duplicate/mismatched markers, or unsupported inline-table `hooks.<event>` layouts to prevent admin config corruption. |
| **GitHub Copilot** (`copilot`) | Hook schema `PreToolUse` / `SessionStart` (`vetlock-guard.json`) | Linux, macOS, Windows | `PASS` (incl. POSIX `0644` `mode & ~0o022` tightening and Windows long paths) | `PASS` | `PASS` | `NOT TESTED` (proprietary binary not automated in CI) | POSIX write-bit tightening (`0644`) applies on Linux/macOS; Windows ACL hardening requires Intune/GPO deployment; built-in GitHub MCP server exemptions depend on GitHub Enterprise settings. |

---

## 2. Isolated Lifecycle Scenarios Verified (`tests/test_ide_lifecycle.py`, `tests/test_guard_installer.py`)

All 4 supported clients were verified across isolated temporary profiles (zero modification to host user IDE configs) for:

1. **Fresh installation** (user scope and `--managed` OS-root scope) — `PASS`
2. **Status reporting** (`exists`, `installed`, registered events, error reporting) — `PASS`
3. **Repeated idempotent installation** (in-place update without duplicate hook entries) — `PASS`
4. **Policy & pins embedding + offline enforcement** (`--policy`, `--pins`, `--fail-mode closed|open` embedded in hook commands and enforced offline by `vetlock guard eval`) — `PASS`
5. **Unrelated configuration & comment preservation** (existing user/admin hooks and Codex TOML comments preserved across install/update/uninstall) — `PASS`
6. **Secret-redacted backup creation** (`.vetlock.bak` redacts tokens/credentials and applies `0o600` on POSIX) — `PASS`
7. **Clean uninstallation** (removes only VetLock entries, preserves unrelated hooks, deletes VetLock-only files) — `PASS`
8. **Recovery after interrupted operations** (stale `.vl_*.tmp` sibling ignored cleanly; malformed JSON/TOML aborts cleanly without mutating existing file) — `PASS`
9. **Unsupported client behavior** (explicit error and exit code `2` with zero filesystem mutations) — `PASS`
10. **Missing client/config behavior** (`status` returns `exists=False, installed=False`; `uninstall` returns `action="not_installed", changed=False`) — `PASS`

---

## 3. Native Policy Compiler Matrix (`vetlock policy compile`)

| Client | Compiled Artifact | Native Single-Matcher Enforcement | Actual Client Binary Verification |
|---|---|---|---|
| **Claude Code** | `claude-code/managed-settings.json` | `PASS` (validated by `policy/validator.py`) | `NOT TESTED` |
| **GitHub Copilot** | `copilot/managed-settings.json` | `PASS` (validated by `policy/validator.py`) | `NOT TESTED` |
| **Cursor** | `cursor/permissions.json` | `PASS` (empty-array guard enforced) | `NOT TESTED` |
