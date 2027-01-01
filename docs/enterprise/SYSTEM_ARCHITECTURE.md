# VetLock Enterprise Control Plane — System Architecture

**Status:** **PROPOSED ARCHITECTURE — NOT IMPLEMENTED**

---

## 1. Architectural Strategy: Modular Monolith First

To maximize operational simplicity for self-hosted enterprises and minimize infrastructure cost before scale is proven, VetLock Enterprise starts as a **single-binary/single-container modular monolith** backed by **PostgreSQL 16**:

- **No microservices**, no service mesh, no Kafka, and no mandatory managed cloud services in MVP.
- **Background jobs** (inventory diffing, retention purges, Slack/webhook notifications) run via PostgreSQL-backed task queues (`SELECT ... FOR UPDATE SKIP LOCKED`) in an in-process or sidecar worker using the exact same container image.
- Horizontal scaling (multiple stateless API replicas behind an ingress/LB + dedicated worker replicas) is native once needed — without rewriting modules.

---

## 2. System Component Diagram

```mermaid
flowchart TB
    subgraph Endpoints["Developer Endpoints (macOS / Windows / Linux)"]
        CLI["VetLock CLI (Apache-2.0)\nOffline Scanner · Guard · Inventory"]
        MDM["MDM Profile (Jamf / Intune / GPO)\nPolicyPath · FailMode · Enrollment Token"]
    end

    subgraph ControlPlane["VetLock Enterprise Control Plane (Self-Hosted VPC or Managed Cloud)"]
        LB["TLS 1.3 Reverse Proxy / Ingress\n(mTLS or Bearer Device Token + Rate Limiting)"]
        subgraph App["Modular Monolith (FastAPI + Pydantic v2 + VetLock Core)"]
            AuthMod["Auth & IAM Module\n(OIDC/SAML SSO · RBAC · Device Tokens)"]
            IngestMod["Inventory Ingestion Module\n(Schema v1 Validation · HMAC Verify · Redaction Guard)"]
            PolicyMod["Policy Registry Module\n(Versioned vetlock.yaml · Ed25519 Signing · IDE Compile)"]
            DriftMod["Fleet Drift & Compliance Engine\n(Snapshot Diffing · Policy Evaluation)"]
            AuditMod["Audit & Notification Module\n(Hash-Chained Audit Log · Webhooks/SIEM)"]
            UI["Admin Web Console (React + TS)"]
        end
        PG[("PostgreSQL 16\n(Row-Level Org Isolation · Encrypted at Rest)")]
    end

    MDM -.->|"Deploys managed config"| CLI
    CLI -->|"Opt-in HTTPS POST /ingest\n(Redacted Metadata Only)"| LB
    CLI <-->|"Signed Policy Pull\nHTTPS GET /policies/active"| LB
    LB --> App
    App <--> PG
```

---

## 3. Core Internal Modules (Bounded Contexts)

| Module | Responsibilities | Shared Dependency |
|---|---|---|
| `enterprise.auth` | OIDC / SAML 2.0 SSO login, RBAC enforcement (`org_admin`, `policy_editor`, `auditor`, `viewer`), short-lived endpoint device tokens + revocation | PostgreSQL |
| `enterprise.devices` | Device enrollment, heartbeat tracking, OS/VetLock version inventory, deactivation/revocation | PostgreSQL |
| `enterprise.ingestion` | Receives redacted `inventory-v1` bundles, verifies HMAC-SHA256 / device auth, re-applies `vetlock.redaction` defense-in-depth, persists normalized device/server/skill snapshots | `vetlock.inventory.bundle`, `vetlock.redaction` |
| `enterprise.policies` | Stores versioned `vetlock.yaml` per org/workspace, validates via `vetlock.policy.schema`, compiles native IDE artifacts via `vetlock.policy.compiler`, signs active policy bundles with Ed25519 | `vetlock.policy.*` |
| `enterprise.drift` | Compares incoming device snapshot against prior snapshot to detect new Shadow MCP servers, removed/mutated tools, unapproved skills, and policy regressions | PostgreSQL |
| `enterprise.audit` | Append-only hash-chained admin & device event log, configurable retention purges, Slack/webhook/SIEM dispatchers | PostgreSQL |

---

## 4. Security Architecture

- **Transport Security:** TLS 1.3 mandatory (`HSTS`, modern cipher suites); optional mutual TLS (mTLS) for enrolled enterprise endpoints.
- **Policy Signing (Anti-Tamper):** Control plane signs published `vetlock.yaml` bundles using an organization-held Ed25519 signing key; enrolled VetLock CLIs verify the signature against a pinned public key before updating local managed policy.
- **Zero-Secret Defense-in-Depth:** Ingestion endpoints enforce strict JSON Schema validation (`additionalProperties: false`), size caps (`<= 5 MiB` per bundle), and server-side `vetlock.redaction` rejection/scrubbing if any unexpected secret pattern ever appears.
- **Tenant Isolation:** Every table carries `org_id` with PostgreSQL Row-Level Security (RLS) policies enforced per authenticated request context.
- **Graceful Disconnection:** If the control plane is unreachable or down, endpoints continue enforcing their last verified local signed `vetlock.yaml` and `pins.json` 100% offline with zero developer disruption.
