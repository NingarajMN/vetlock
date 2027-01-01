# VetLock Enterprise — MVP Scope & Stage-Gate Criteria

**Status:** **PROPOSED ROADMAP — DO NOT BUILD UNTIL VALIDATION GATES PASS**

---

## 1. Strict Validation Gate Before Writing Enterprise Control-Plane Code

Per VetLock's product discipline, **zero lines of Enterprise Control Plane or billing code will be written** until:
1. Local Dashboard (`v1.3.0`) design is approved (or explicitly prioritized after Enterprise based on customer interviews).
2. At least **15–20 structured customer discovery interviews** are completed (see `docs/market/CUSTOMER_INTERVIEW_GUIDE.md`).
3. At least **3–5 design partners** commit in writing to test self-hosted inventory aggregation & policy distribution in a staging ring.

---

## 2. Enterprise MVP Scope (`v2.0.0` Candidate — Self-Hosted Modular Monolith)

### Included in MVP (Minimum Lovable Enterprise Product)
1. **Self-Hosted Container + PostgreSQL 16 (`docker compose` + Helm chart)** — 100% VPC/air-gap deployable.
2. **OIDC SSO (Okta / Microsoft Entra ID / Google Workspace) + 4-Role RBAC** (`Admin`, `PolicyEditor`, `Auditor`, `Viewer`).
3. **Endpoint Enrollment & Device Lifecycle** (MDM bootstrap token + short-lived rotating device JWTs + instant revocation).
4. **Centralized Fleet Inventory Ingestion** (consumes existing `vetlock inventory collect` `inventory-v1` redacted schema + hash-deduplicated snapshots).
5. **Versioned `vetlock.yaml` Policy Registry + Ed25519 Signed Pull** (compile previews for Claude Code/Copilot/Cursor + `vetlock policy sync` opt-in CLI).
6. **Fleet Drift Detection & Webhook/Slack Alerts** (new Shadow MCP server, unpinned/mutated tool, policy violation).
7. **Hash-Chained Admin Audit Log + Configurable Data Retention (`7`–`365` days)**.

### Explicitly Deferred Beyond MVP (`v2.1+`)
- SAML 2.0 (unless blocked by first paying design partner; OIDC covers >80% of modern IdPs)
- Automated SOC 2 / ISO 42001 PDF compliance report generator (`v2.1`)
- Native SIEM connectors — Splunk HEC, Microsoft Sentinel, Datadog OCSF (`v2.1`)
- Two-person policy approval workflows (`v2.2`)
- Managed multi-tenant SaaS + Stripe/self-serve billing (only after validating demand beyond self-hosted pilots)
- Active runtime semantic data-flow MCP proxy firewall (separate research track)

---

## 3. Estimated MVP Delivery Timeline (Post-Validation Approval)
- **Sprint 1–2 (4 weeks):** Modular monolith core, PostgreSQL RLS schema, OIDC SSO + RBAC, Device Enrollment + Audit Log.
- **Sprint 3–4 (4 weeks):** Inventory ingestion + diff engine, Policy Registry + Ed25519 signing, Slack/Webhook notifications, Admin Console (reusing Phase 4 React/TS components).
- **Sprint 5 (2 weeks):** Hardened Docker Compose + Helm packaging, air-gap network audit, multi-tenant isolation pentest, and 3-pilot staging rollout.
- **Total MVP Effort:** ~10 engineering weeks (1–2 engineers) *only after validation gates confirm real buyer pull*.
