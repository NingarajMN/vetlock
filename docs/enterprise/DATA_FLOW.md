# VetLock Enterprise — Data Flow Specification

**Status:** **PROPOSED ARCHITECTURE — NOT IMPLEMENTED**

---

## 1. End-to-End Data Flows

```mermaid
sequenceDiagram
    participant Dev as Endpoint (VetLock CLI)
    participant MDM as Enterprise MDM (Jamf/Intune/GPO)
    participant API as Enterprise Control Plane
    participant DB as PostgreSQL 16
    participant Alert as Slack / Webhook / SIEM

    Note over MDM,Dev: 1. Enrollment & Managed Config
    MDM->>Dev: Deploy MDM profile (ControlPlaneURL, EnrollmentToken/Cert, PolicyPublicKey)
    Dev->>API: POST /api/v1/devices/enroll (hostname, OS, vetlock_version, bootstrap token)
    API->>DB: Issue short-lived device token + register device_id
    API-->>Dev: device_id + signed JWT/mTLS credentials

    Note over Dev,API: 2. Periodic Opt-In Inventory Sync (Metadata Only)
    Dev->>Dev: collect_fleet_inventory() + redact_json_value() (0 source, 0 prompts, 0 secret values)
    Dev->>API: POST /api/v1/inventory/ingest (TLS 1.3 + Device Auth + HMAC/SHA-256)
    API->>API: Strict schema validate + defense-in-depth redaction check
    API->>DB: Store normalized snapshot + compute diff vs previous snapshot
    opt High/Critical Drift or Policy Violation
        API->>Alert: Dispatch redacted alert payload (device_id, client, server_name, rule_id)
    end

    Note over Dev,API: 3. Signed Policy Distribution
    Dev->>API: GET /api/v1/policies/active?etag=<hash>
    API-->>Dev: 304 Not Modified OR signed vetlock.yaml + Ed25519 signature
    Dev->>Dev: Verify Ed25519 signature -> atomic_write_text() to managed PolicyPath
```

---

## 2. Explicit Data Classification Boundary

| Data Category | Collected on Endpoint? | Sent to Control Plane? | Stored in Control Plane DB? |
|---|---|---|---|
| Discovered AI client names (`cursor`, `claude-code`, etc.) | Yes | Yes (if enrolled) | Yes |
| MCP server names, transport (`stdio`/`http`), sanitized URLs (no userinfo/query secrets) | Yes | Yes (if enrolled) | Yes |
| MCP server env var **key names** & HTTP header **key names** | Yes | Yes (if enrolled) | Yes |
| Config file SHA-256, stdio binary SHA-256 & OS signer subject | Yes | Yes (if enrolled) | Yes |
| Skill/rule file relative path, SHA-256, byte size, companion count | Yes | Yes (if enrolled) | Yes |
| Finding rule IDs (`VL001`–`VL603`, `VL_DRIFT_*`), severities, redacted messages, fingerprints | Yes | Yes (if enrolled) | Yes |
| **Source code files** | **No** | **NEVER** | **NEVER** |
| **Prompt / chat / conversation history** | **No** | **NEVER** | **NEVER** |
| **`SKILL.md` / `.cursorrules` raw file content** | Local scan only | **NEVER** | **NEVER** |
| **Environment variable values / API keys / tokens / credentials** | **No (redacted locally)** | **NEVER** | **NEVER** |
| **User personal files outside AI client config paths** | **No** | **NEVER** | **NEVER** |

---

## 3. Data Lifecycle & Failure Modes

- **Offline Resilience:** Sync failures never block IDE execution, `vetlock scan`, or `vetlock guard eval`. Failed uploads retry with exponential backoff + jitter and drop cleanly once superseded by a newer snapshot.
- **Idempotency:** Inventory ingestion carries a deterministic `(device_id, bundle_sha256)` idempotency key so retries never duplicate snapshots or fire duplicate alerts.
- **Retention:** Historical device snapshots and audit logs expire automatically per organization retention policy (default `90` days for snapshots, `365` days for admin audit logs).
