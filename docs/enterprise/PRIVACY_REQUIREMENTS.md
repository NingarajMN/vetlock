# VetLock Enterprise — Privacy & Compliance Requirements

**Status:** **PROPOSED ARCHITECTURE — NOT IMPLEMENTED**

---

## 1. Privacy-by-Design Requirements

| Requirement ID | Requirement | Verification Method |
|---|---|---|
| `PRV-01` | **Strict Data Minimization:** Ingestion API schema enforces `additionalProperties: false` and rejects payloads containing source code, prompt text, skill file bodies, or raw environment values. | Automated JSON Schema + negative fuzz tests on `/api/v1/inventory/ingest` |
| `PRV-02` | **Double-Barrier Secret Redaction:** Endpoint runs `vetlock.redaction.redact_json_value()` before leaving the laptop; Control Plane runs a second server-side redaction & secret-detection pass before writing to PostgreSQL. | End-to-end redaction regression suite using synthetic `ghp_`, `AKIA`, `sk-ant-`, JWT, and URL password fixtures |
| `PRV-03` | **Explicit Consent & Transparency:** Local users can run `vetlock inventory collect --json` at any time to inspect the exact byte-for-byte metadata payload transmitted when enrolled. | CLI inspection parity test |
| `PRV-04` | **Optional Username / Hostname Pseudonymization:** Orgs subject to strict EU works-council or GDPR rules can enable salted HMAC pseudonymization of `username` and `hostname` on the endpoint before upload (`--pseudonymize`). | Endpoint unit test confirming deterministic pseudonym without raw PII |
| `PRV-05` | **Configurable Data Retention & Hard Deletion:** Admins configure per-org snapshot retention (`7`–`365` days); expired records and offboarded/deleted orgs are permanently purged from PostgreSQL. | Scheduled retention worker integration test |
| `PRV-06` | **Zero Cross-Tenant Leakage:** Every query executes inside a PostgreSQL Row-Level Security (RLS) session bound to `app.current_org_id`; automated tests verify cross-tenant isolation on every endpoint. | Multi-tenant isolation security test suite |
| `PRV-07` | **Zero Subprocessor Exposure in Self-Hosted Mode:** Self-hosted Docker/Helm deployments make **zero** outbound internet requests (no telemetry, no license phone-home, no CDN assets). | Air-gapped container network audit (`--network=none` / egress block verification) |

---

## 2. Regulatory & Audit Alignment (Design Targets — Not Yet Certified)

> **Important:** VetLock holds **no formal certifications** (SOC 2, ISO 27001, ISO 42001, FedRAMP) today. The architecture is designed to *support* customer compliance programs and future vendor audits:

- **GDPR (Data Minimization & Right to Erasure):** Minimal technical metadata, optional endpoint PII pseudonymization, configurable retention, and per-device deletion endpoints.
- **SOC 2 Type II (Security & Availability):** SSO/RBAC enforcement, TLS 1.3 + encryption at rest, hash-chained audit logs, automated CI/CD provenance.
- **ISO/IEC 42001 (AI Management System) & EU AI Act Readiness:** Centralized inventory of AI coding tools/MCP integrations, documented policy controls, and historical drift evidence.
