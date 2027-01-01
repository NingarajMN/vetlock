# VetLock Enterprise — Endpoint Enrollment & Device Lifecycle

**Status:** **PROPOSED ARCHITECTURE — NOT IMPLEMENTED**

---

## 1. Enrollment Flows

### Flow A — Zero-Touch MDM Enrollment (Recommended for Enterprise Fleets)
1. Security Admin creates a time-bounded, workspace-scoped **Enrollment Token** (or configures an enterprise CA for mTLS client certificates) in the Control Plane.
2. IT Admin deploys the enrollment configuration via **Jamf Pro / Kandji** (`.mobileconfig`), **Microsoft Intune** (OMA-URI), or **Windows GPO** (`.reg`) alongside VetLock's managed `PolicyPath` and `FailMode`.
3. On first scheduled sync (`vetlock fleet sync`, opt-in), the endpoint exchanges the bootstrap token or presents its MDM-provisioned client certificate to `POST /api/v1/devices/enroll`.
4. The Control Plane binds a unique `device_id`, issues a renewable short-lived device credential (stored in OS Keychain / Windows DPAPI / `0o600` protected credential store), and records the enrollment in the audit log.

### Flow B — Explicit Developer CLI Enrollment (Small Teams / Pilot Rings)
1. Team Admin generates an invite/enrollment token valid for `24` hours.
2. Developer explicitly consents and runs:
   ```bash
   vetlock fleet enroll --server https://vetlock.internal.company.com --token-env VETLOCK_ENROLL_TOKEN
   ```
3. CLI prints the exact server URL, organization name, and metadata categories that will be shared, requiring explicit confirmation (`[y/N]`) unless `--yes` is passed by MDM automation.

---

## 2. Credential Security & Rotation

- **No raw tokens in CLI argv:** Enrollment tokens and signing keys are always read via environment variables (`--token-env`) or MDM-protected files (`0o600`), never raw CLI flags.
- **Short-lived rotating device tokens:** Issued device JWTs expire after `24` hours and rotate automatically using a refresh token bound to `device_id` (detecting replay via refresh-token family revocation).
- **Optional mTLS:** Regulated organizations can disable bearer tokens entirely and enforce X.509 client certificates issued by their existing internal PKI / SCEP / MDM CA.

---

## 3. Device Lifecycle States

```mermaid
stateDiagram-v2
    [*] --> Enrolled : Bootstrap Token / mTLS
    Enrolled --> Active : First Valid Bundle Ingested
    Active --> Stale : No Sync > 14 Days
    Stale --> Active : Resumed Valid Sync
    Active --> Suspended : Admin Quarantine / Policy Hold
    Suspended --> Active : Admin Reinstatement
    Active --> Revoked : Offboarding / Lost Laptop
    Stale --> Revoked : Auto-Expire / Decommission
    Revoked --> [*] : Token Revoked & Deleted
```

- **Instant Revocation:** Revoking a `device_id` immediately invalidates its refresh token and adds its active JWT `jti` to the short-lived revocation table.
- **Clean Unenrollment:** Running `vetlock fleet unenroll` notifies the Control Plane (best-effort), deletes local enrollment credentials, and leaves VetLock functioning seamlessly as a standalone offline CLI.
