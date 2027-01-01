# Open-Core Commercialization & Pricing Hypotheses

**Status:** **UNVALIDATED HYPOTHESES — ZERO BILLING IMPLEMENTED, ZERO PRICE POINTS VALIDATED WITH BUYERS**  
**Open-Source Commitment:** Existing Apache-2.0 features will **never** be removed, relicensed, or paywalled.

---

## 1. Proposed Open-Core Edition Structure

| Capability | **Community Edition** (Apache-2.0 — Free Forever) | **Team Edition** (Commercial — Proposed) | **Enterprise Edition** (Commercial — Proposed) |
|---|---|---|---|
| **Pricing Hypothesis** | **Free (\$0)** | **\$10 / user / month** *(unvalidated)* | **\$20–\$30 / user / month** *(unvalidated)* |
| **License** | Apache-2.0 | Commercial (source-available / proprietary add-on) | Commercial (annual contract / self-hosted license) |
| Local offline scanning (`vetlock scan`: `VL001`–`VL305`, `VL601`–`VL603`; `policy check`: `VL401`–`VL404`; `sandbox`: `VL501`–`VL505`; `observatory`: `VL_DRIFT_*`) | Included | Included | Included |
| CLI, `vetlock explain`, `vetlock pin`, SARIF & JSON reports | Included | Included | Included |
| Local cross-IDE policy compiler & CI `policy check` | Included | Included | Included |
| Local offline guard hooks (`vetlock guard`) | Included | Included | Included |
| Local fleet inventory collector & MDM templates | Included | Included | Included |
| Local-only Dashboard (`v1.3.0`, SQLite, `127.0.0.1`) | Included | Included | Included |
| Centralized multi-endpoint fleet inventory aggregation | — | Included | Included |
| Team workspace management & centralized policy sync | — | Included | Included |
| Historical fleet drift reporting & Slack/webhook notifications | — | Included | Included |
| Enterprise SSO (OIDC / SAML 2.0) & fine-grained RBAC | — | — | Included |
| Self-hosted Docker Compose / Kubernetes Helm (air-gap) | — | — | Included |
| Compliance reports (SOC 2 / ISO 42001 exports) & hash-chained audit logs | — | — | Included |
| SIEM integrations (Splunk / Microsoft Sentinel / Datadog / OCSF) | — | — | Included |
| Priority SLA support & MDM deployment assistance | — | — | Included |

---

## 2. Commercial Rationale Behind Pricing Hypotheses

- **Benchmark Context:** Snyk Team lists at `$25 / contributing developer / month` (with Enterprise AI/Evo custom credit-based quotes); Cisco AI Defense and Microsoft E5 security suites are custom enterprise contracts.
- **Hypothesis 1 (Team @ `$10 / user / month`):** Low enough for an Engineering Manager or AppSec Lead at a 50–150 engineer startup (`$500–$1,500/mo`) to expense or approve without a multi-quarter enterprise RFP.
- **Hypothesis 2 (Enterprise @ `$20–$30 / user / month`):** For a 300-engineer regulated org (`$72k–$108k ARR`), self-hosted VPC deployment + SSO/RBAC + SIEM + compliance reporting fits standard mid-market AppSec line-item budgets while remaining materially below bundled Fortune-500 AI defense suites.
- **Hypothesis 3 (Buyer-Aligned Value Metric):** Per-active-developer seat (matching Snyk/Cursor/Copilot seat mental models) is easier for security leaders to forecast than opaque credit/scan-volume metering.

---

## 3. Risks & Validation Questions for Pricing

1. **Will teams pay `$10/seat/mo` just for centralized inventory & policy sync if the Apache-2.0 CLI + GitHub Actions SARIF is already free?** Must validate whether fleet-wide laptop visibility + MDM policy sync + audit reporting clears the paid threshold.
2. **Self-hosted Team vs. Enterprise split:** Many 50–150 person security-conscious startups may insist on self-hosting even at the Team tier — interviews must test whether self-hosting belongs in Team or Enterprise.
3. **Seat definition edge cases:** Clarify active developers with enrolled endpoints vs. total Git committers vs. total company headcount.

---

## 4. Implementation Restraint
- Do **not** change the Apache-2.0 license on the core repository.
- Do **not** implement Stripe, license keys, or payment collection until at least 3 pilot deployments confirm buyer willingness to pay.
