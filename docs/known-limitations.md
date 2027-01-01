# Known Limitations & Technical Boundaries

VetLock documents its security, detection, and platform boundaries transparently so engineering and security teams can deploy it accurately within a defense-in-depth architecture.

---

## 1. Execution & Isolation Boundaries

- **Live gVisor (`--runtime gvisor`) requires Linux + rootless Docker + `runsc`:** Standard GitHub Actions runners and Windows/macOS developer laptops lack `runsc`. When unavailable, VetLock fails closed with `verdict: "error"` (`runtime_unavailable`, non-zero exit) and never reports `clean`. Live `@pytest.mark.gvisor` integration tests remain `BLOCKED` pending an authorized `runsc` Linux host (see [gVisor Validation Runbook](gvisor-validation-runbook.md)).
- **`--runtime local` is `process_only`:** Local sandbox runs provide synthetic `VLHONEY...` env isolation, a temporary planted honeypot `HOME`, and stateful `tools/list` rug-pull detection (`VL502`, `VL505` measured), **not** kernel, filesystem, or network namespace containment (`VL501`, `VL503`, `VL504` honestly reported in `unmeasured_rules`).
- **`vetlock guard eval` is pre-execution policy & lexical gating, not OS sandboxing:** Guard hooks inspect JSON hook payloads offline (`<20 ms` target) against `vetlock.yaml`, `pins.json`, and fast heuristics (`VL1xx`); they do not containerize the MCP server process itself.
- **No runtime indirect prompt-injection firewall yet:** Static scanning, pinning, and pre-tool hooks cannot stop an already-approved tool from returning tainted external web/document content that steers subsequent agent turns.

---

## 2. Detection & Evaluation Boundaries

- **Small development regression corpus (`50` samples):** `benchmarks/eval/corpus_v1_manifest.json` contains 50 curated `dev` fixtures (`25` adverse, `25` benign) with `0` independent held-out `eval` samples. Wide statistical confidence intervals apply (`95%` Recall CI `[0.8668, 1.0000]`, FPR CI `[0.0000, 0.1332]`). Do not cite `dev` pass rates as independent production accuracy benchmarks. See [Evaluation Governance](evaluation-governance.md).
- **Heuristic & ML evasion:** Pattern-based checks (`VL101`–`VL108`) and optional Llama Prompt Guard 2 (`VL201`) detect common poisoning idioms, invisible Unicode, credential path references, and shell droppers, but can be evaded by novel phrasing, adversarial obfuscation, or multi-file indirection.
- **Optional `[ml]` extra not tested in default CI:** `[ml]` (`torch`, `transformers`) is deselected (`1 deselected`) in base CI and local non-ML test runs.
- **Schema pinning detects advertised metadata drift, not silent server-code changes:** `vetlock pin` and `VL301`–`VL303`/`VL305` catch mutations to advertised MCP tool schemas (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`) and local skill/script files. A malicious remote server can alter backend execution logic while keeping its advertised schema identical.

---

## 3. Network & Protocol Boundaries

- **Sub-second DNS rebinding TOCTOU window:** `src/vetlock/net_security.py` resolves DNS and validates every returned IP before outbound requests, blocking static private/loopback/IMDS SSRF. Because stdlib `urllib` and `httpx` re-resolve hostnames on socket connect, a residual sub-second DNS rebinding TOCTOU window remains until a custom pinned-socket transport is introduced.
- **Static VS Code extension scanning (`vscode_extensions.py`):** Extracts literal `McpStdioServerDefinition` / `McpHttpServerDefinition` invocations statically without executing JavaScript; dynamically constructed commands or URLs built at runtime from variables/config are intentionally not executed or evaluated.

---

## 4. Platform, IDE & Enterprise MDM Boundaries

- **Real proprietary IDE binary & enterprise MDM staging validation:** IDE hook lifecycle (`tests/test_ide_lifecycle.py`) and read-only MDM ingestion (`tests/test_mdm_ingestion.py`) are thoroughly verified against isolated profile fixtures and synthetic plists/registries, **not** against live proprietary Claude Code, Cursor, Codex, or Copilot binaries or production Intune/Jamf/GPO fleets.
- **User-scope guard hooks are bypassable locally:** `vetlock guard install` without `--managed` writes to user-writable config files. Enterprise enforcement requires OS-level `--managed` paths deployed via MDM with root/Administrator ownership (see [Enterprise Deployment](enterprise-deployment.md)).
- **Codex `requirements.toml` conservative safety:** The byte-preserving TOML editor intentionally aborts untouched on malformed TOML or unsupported inline-table `[hooks]` layouts rather than risking admin config corruption.
- **Linux ELF binary signature verification:** `vetlock inventory collect --verify-signatures` queries macOS `codesign` and Windows Authenticode; Linux ELF binaries currently report SHA-256 digests with status `unverified`.
- **Cold CLI startup latency:** Measured at `~670–895 ms` on Windows Python 3.15 (`547 ms` spent importing `vetlock.cli` due to eager subpackage/Pydantic/Typer imports). Lazy CLI subcommand loading is tracked as future technical debt.
