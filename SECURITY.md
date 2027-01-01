# Security Policy

## Supported Versions

VetLock follows Semantic Versioning (`MAJOR.MINOR.PATCH`). Security fixes are applied to the latest minor release on `main`:

| Version | Supported | Notes |
|---|---|---|
| `1.2.x` | Yes | Current release line |
| `1.1.x` | Security fixes via upgrade to `1.2.x` | Phase 2 release |
| `1.0.x` | Security fixes via upgrade to `1.2.x` | Phase 1 stabilization |
| `< 1.0.0` | No | Pre-1.0 milestones; see [docs/migration-guide.md](docs/migration-guide.md) |

---

## Reporting a Vulnerability

**Please do NOT open public GitHub issues for suspected security vulnerabilities.**

To report a security issue responsibly:

1. Use **GitHub Private Vulnerability Reporting** under the repository's **Security → Advisories → Report a vulnerability** tab (`https://github.com/NingarajMN/vetlock/security/advisories/new`).
2. Include:
   - Affected VetLock version (`vetlock --version`), OS, and Python version
   - Clear description of the vulnerability and impacted component (e.g., SSRF/DNS bypass, symlink TOCTOU, secret redaction bypass, policy evaluation bypass, sandbox escape)
   - Minimal, benign proof-of-concept reproduction steps (please use synthetic tokens/fixtures, never real credentials)
   - Any suggested remediation or mitigation

### Response Targets (Best-Effort Maintainer SLA)
- **Acknowledgment:** Within 3 business days
- **Initial triage & severity assessment:** Within 7 business days
- **Fix & coordinated disclosure:** Prioritized by severity, accompanied by regression tests and a `CHANGELOG.md` / `docs/threat-model.md` update

---

## Security Architecture & Known Boundaries

VetLock is designed as an **offline-first, local security tool**:

- **Zero silent execution or network egress:** `vetlock scan`, `vetlock policy check`, `vetlock policy compile`, `vetlock guard eval`, and `vetlock inventory collect` never execute MCP servers or open network sockets by default.
- **Explicit per-target consent:** Live inspection (`--connect`) requires interactive `[y/N]` approval per server (or explicit `--yes` in CI) and strips dangerous loader/environment variables before spawning stdio subprocesses in an isolated temp working directory.
- **Centralized network destination validation:** `src/vetlock/net_security.py` enforces `public`, `private`, and `local_approved` policies blocking loopback, RFC 1918 private ranges, cloud metadata endpoints (IMDS), non-canonical numeric IPs, and redirect downgrades.
- **Centralized secret redaction:** `src/vetlock/redaction.py` redacts known credential formats across terminal, JSON, SARIF, SQLite Observatory rows, `.vetlock.bak` backups, audit logs, and inventory bundles.

For the full threat model, defense layers, and honestly documented residual boundaries (such as the sub-second DNS rebinding TOCTOU window in stdlib/httpx clients, Linux `runsc` requirements for `--runtime gvisor`, and static heuristic evasion limits), see:

- [docs/threat-model.md](docs/threat-model.md)
- [docs/privacy.md](docs/privacy.md)
- [docs/known-limitations.md](docs/known-limitations.md)
