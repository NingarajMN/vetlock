# Privacy & Data Handling Guarantees

VetLock is built for engineering teams and enterprises handling confidential source code, credentials, and proprietary internal AI integrations.

---

## 1. Local-First, Offline-by-Default Guarantee

By default, VetLock performs **100% of analysis locally on the endpoint**:

- **Zero telemetry:** VetLock contains no analytics SDKs, crash uploaders, update-check pings, or usage metrics.
- **Zero default network calls:** `vetlock scan`, `vetlock explain`, `vetlock pin` (offline), `vetlock policy compile`, `vetlock policy check`, `vetlock guard install/uninstall/status/eval`, `vetlock inventory collect`, `vetlock inventory mdm-template`, and `vetlock sandbox extract-env` open **zero** network sockets.
- **No mandatory cloud account or SaaS backend:** Every shipped feature works completely offline, including inside air-gapped environments.

---

## 2. Explicit Opt-In Network & Execution Boundaries

External network activity or local subprocess execution occurs **only** when the user explicitly invokes an opt-in command or flag:

| Command / Flag | External / Execution Action | Safety & Privacy Controls |
|---|---|---|
| `vetlock scan --connect` / `vetlock pin --connect` | Connects to configured stdio/HTTP MCP servers (`initialize`, `tools/list`, `prompts/list`, `resources/list`) | Prompts `[y/N]` per target on stderr (fails closed on EOF/empty unless `--yes`); strips dangerous loader env vars; spawns stdio in isolated temp `cwd`; validates HTTP URLs via `net_security.py`. |
| `vetlock scan --ml` | Loads local Llama Prompt Guard 2 model (`transformers`/`torch`) | Model inference runs 100% locally; initial HuggingFace model download occurs only if not cached locally and `--ml` is explicitly passed. |
| `vetlock scan --registry <URL>` | Fetches static Trust Registry JSON index | Enforces `net_security.py` HTTPS/policy checks; never uploads local configs or prompts (only downloads public index JSON and matches locally). |
| `vetlock observatory harvest` / `poll` | Queries public MCP registries or polls active `remote_mcp` endpoints read-only | Enforces HTTPS-only `public` policy; sends transparent `User-Agent: VetLock-Observatory/<version>`; honors `--opt-out-file`; never calls `tools/call`. |
| `vetlock sandbox run` | Runs specified MCP server in local honeypot or rootless gVisor container | Injects **only** synthetic `VLHONEY...` honeytokens — never reads or injects real host credentials (`--runtime gvisor` uses `--network=none`). |

---

## 3. Centralized Secret Redaction

`src/vetlock/redaction.py` enforces secret redaction across **every** output and persistence channel:

- Terminal output (`render_text`)
- Machine-readable reports (`--json`, `--sarif`, including error messages, warnings, and file URIs)
- SQLite Observatory database rows (`targets`, `snapshots`, `drift_events`, and snapshot error strings)
- Local Trust Registry cache files
- Guard hook `.vetlock.bak` backup files and `--audit-log` JSONL files
- Fleet inventory bundles (`vetlock inventory collect`)
- Exception and validation error messages

Known credential patterns (GitHub PATs, AWS keys, OpenAI/Anthropic API keys, Slack tokens, Bearer JWTs, URL embedded `user:password@` credentials, private key headers, and high-entropy sensitive env values) are replaced with redacted markers (e.g., `ghp_…`, `https://user:…@host`) before persistence or display.

---

## 4. Zero-Source-Code Fleet Inventory Guarantee

`vetlock inventory collect` is specifically designed to collect governance posture **without exposing proprietary code, prompts, or secrets**:

- **Recorded:** Client name, server name, transport type, redacted config path & SHA-256 digest, environment variable **key names only** (`env_keys`), HTTP header **key names only** (`header_keys`), stdio binary path/SHA-256/OS signature metadata, and skill file metadata (path, SHA-256, byte size, companion file count).
- **Never recorded:** Source code, prompt text, `SKILL.md` file contents, environment variable **values**, HTTP header **values**, or raw credentials.
- **Cross-user isolation:** Under `--all-users`, `is_own_home()` strips scanner-process environment overrides before inspecting other user profiles.
- **File permissions:** Inventory bundles, backups, SQLite databases (plus `-wal`/`-shm` sidecars), and `--env-file` honeytoken files are created atomically with owner-only permissions (`0o600` on POSIX) and refuse symlink targets.
