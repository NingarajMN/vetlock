# VetLock Enterprise Control Plane — Product Requirements Document (PRD)

**Status:** **PROPOSED ARCHITECTURE ROADMAP — NOT IMPLEMENTED**  
**Commercial Alignment:** Open-Core Team & Enterprise Editions (open-source Apache-2.0 CLI remains 100% independent and offline-capable; no features removed from Community Edition)

---

## 1. Executive Summary

Organizations adopting Claude Code, Cursor, Codex, GitHub Copilot, and custom MCP servers face an urgent governance gap: individual developers install dozens of local MCP servers and `SKILL.md` bundles that carry broad filesystem and credential access, yet security teams lack centralized visibility, consistent policy distribution, and auditable compliance evidence.

VetLock Enterprise adds an optional, **self-hostable modular-monolith control plane** that aggregates privacy-preserving metadata bundles from consented endpoints and distributes signed `vetlock.yaml` policies — while guaranteeing that **no source code, prompt text, or raw secret ever leaves a developer's machine**.

---

## 2. Capability Matrix (Problem, Value, Complexity & Classification)

| Capability | Customer Problem | Target Persona | Business Value | Technical Complexity | Dependencies | Est. Effort | Validation Requirements | Classification |
|---|---|---|---|---|---|---|---|---|
| **Centralized Fleet Inventory** | Shadow MCP servers & skills across laptops are invisible to security teams | CISO, AppSec Lead, IT Sec | Immediate visibility across orgs (100–10,000 endpoints) | Medium | Existing `vetlock inventory collect` bundle schema v1 | 3–4 wks | 5 design partner interviews confirming bundle schema fields | **MVP (Team & Enterprise)** |
| **Organization & Workspace Management** | Multiple engineering orgs/BUs need isolated views & policy scopes | Platform Eng, Security Architect | Multi-team adoption without cross-BU noise | Low–Medium | Postgres tenant schema | 2 wks | Validate org/team hierarchy with 3 pilot orgs | **MVP (Team & Enterprise)** |
| **Centralized Policy Distribution** | Updating `vetlock.yaml` manually across repos & laptops drifts quickly | SecOps, DevSecOps | Single source of truth for `allow_mcp` / `deny_mcp` / skill SHA-256 pins | Medium | Signed policy bundles + CLI `vetlock policy sync` opt-in | 3–4 wks | Verify MDM + CLI sync workflow in 2 staging pilots | **MVP (Team & Enterprise)** |
| **Endpoint Enrollment & Device Lifecycle** | Enrolling, rotating credentials, and revoking lost laptops cleanly | IT Ops, Endpoint Security | Secure mTLS / short-lived OIDC device auth & offboarding | Medium–High | MDM deployment (`macos`/`intune`/`gpo`), token revocation list | 3–4 wks | Validate Jamf/Intune enrollment in 2 pilot rings | **MVP (Enterprise)** |
| **Historical Configuration & Drift Tracking** | Security teams need to detect newly added/mutated MCP tools over time | AppSec, SOC Analyst | Continuous shadow-AI & rug-pull alerting across fleet | Medium | Snapshot diff engine over inventory bundles | 2–3 wks | Validate alert signal-to-noise with 3 pilot teams | **MVP (Team & Enterprise)** |
| **Notification Integrations (Slack / Webhook / Email)** | Teams miss drift/policy violations unless routed to existing channels | Engineering Manager, SecOps | Faster remediation without dashboard polling | Low | Outbound webhook worker + severity routing rules | 1–2 wks | Confirm preferred alert channels in customer interviews | **MVP (Team & Enterprise)** |
| **Role-Based Access Control (RBAC)** | Auditors need read-only access; platform engineers manage policies | Enterprise Security, Compliance | Least-privilege governance for regulated teams | Medium | Organization & user tables (`Admin`, `PolicyEditor`, `Auditor`, `Viewer`) | 2 wks | Enterprise security review checklist | **MVP (Enterprise)** |
| **Enterprise SSO (OIDC / SAML 2.0)** | Enterprises prohibit standalone username/password accounts | IT Security, IAM Team | Mandatory procurement gate for >100-seat companies | Medium | OIDC (Okta, Entra ID, Google Workspace) first; SAML 2.0 second | 2–3 wks | Test against Okta & Microsoft Entra ID sandboxes | **MVP (Enterprise)** |
| **Audit Logging (Tamper-Evident)** | Auditors require who-changed-what-policy-when records | Compliance Officer, Internal Audit | SOC 2 / ISO 27001 / ISO 42001 evidence | Low–Medium | Append-only `audit_logs` table + hash chaining | 1–2 wks | Review log fields with compliance design partner | **MVP (Enterprise)** |
| **Self-Hosted Deployment (Docker Compose / Helm)** | Regulated enterprises cannot send metadata to vendor SaaS | FinServ / Healthcare / Gov SecOps | Unlocks air-gapped & VPC-only enterprise deals | Medium | Single container image + Postgres + optional Redis | 2–3 wks | Verify offline Helm deploy on Kubernetes staging cluster | **MVP (Enterprise)** |
| **Compliance Reporting (SOC 2 / ISO 42001 / Export)** | Manual spreadsheet collection for AI governance audits | GRC Manager, CISO | Accelerates enterprise budget justification | Medium | Historical snapshots + policy compliance history | 2–3 wks | Validate report format with 2 GRC stakeholders | **Future (v2.1)** |
| **SIEM Integrations (Splunk / Sentinel / Datadog / OCSF)** | SOC monitors alerts centrally in SIEM, not standalone UIs | SOC Engineer | Integrates AI agent alerts into incident response | Medium | Structured OCSF/CEF/JSON event stream & HEC push | 2–3 wks | Validate schema with 2 enterprise SOC partners | **Future (v2.1)** |
| **Data Retention & Legal Hold Controls** | Corporate privacy policies mandate 30/90/365-day retention limits | Privacy Counsel, DPO | Passes enterprise legal & GDPR review | Low–Medium | Scheduled purge jobs + per-org retention policy | 1–2 wks | DPO privacy questionnaire validation | **MVP (Enterprise)** |
| **Administrative Policy Approval Workflows** | Two-person approval before pushing org-wide `vetlock.yaml` changes | Security Governance | Prevents accidental developer lockouts | Medium | Draft → Review → Signed Publish state machine | 2–3 wks | Validate change-management workflow with 500+ seat org | **Future (v2.2)** |

---

## 3. Non-Negotiable Architecture Principles

1. **Offline CLI Independence:** The Apache-2.0 VetLock CLI continues operating 100% standalone offline with zero control-plane dependency.
2. **Explicit Opt-In Consent:** Endpoints never enroll or transmit inventory bundles unless explicitly enrolled by an administrator or developer.
3. **Minimal Metadata Collection:** Only redacted inventory metadata (client, server names/transports, env/header **key names**, config/binary/skill SHA-256 digests, finding rule IDs) is transmitted — never source code, prompts, or secret values.
4. **Modular Monolith First:** Single deployable Python/FastAPI service + PostgreSQL (with optional object storage for large report archives); avoid premature microservices or Kafka until measured scale demands it.
