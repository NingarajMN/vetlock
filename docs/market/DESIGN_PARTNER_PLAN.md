# Design Partner & Commercial Validation Plan

**Status:** **OPERATIONAL PLAYBOOK — NOT YET EXECUTED (ZERO OUTREACH WITHOUT MAINTAINER APPROVAL)**

This plan defines the concrete, disciplined funnel from **20 customer discovery interviews → 5 design partners → 3 pilot deployments → 1st paying customer**, with explicit exit gates at every stage.

---

## Stage 1 — 20 Customer Discovery Interviews (Weeks 1–4)

- **Target Pool:** 20 qualified ICP practitioners (10 Staff AppSec / DevSecOps Engineers, 6 Heads of Security / CISOs at 50–1,000 engineer companies, 4 IT / MDM Endpoint Leads).
- **Sourcing (Post-Launch / Approved Outreach Only):** Inbound GitHub/HN/LinkedIn responders, warm engineering & AppSec network introductions, DevSecOps Slack/Discord communities (strictly value-first, non-spam).
- **Execution:** Use `docs/market/CUSTOMER_INTERVIEW_GUIDE.md`; log structured anonymized findings after every call.
- **Stage Gate to Stage 2:**
  - `>= 12/20` confirm multi-IDE MCP/skill security is an active problem in their organization.
  - Clear convergence on top 3 must-have capabilities (validating or reprioritizing Phase 4 Local Dashboard vs. Phase 5 Enterprise Control Plane).

---

## Stage 2 — 5 Design Partners (Weeks 5–10)

- **Definition of a Design Partner:** An organization running VetLock (`v1.2+` Apache-2.0 CLI + staged features) inside a real internal staging environment with a named technical champion meeting bi-weekly for 30 minutes.
- **What Design Partners Provide:**
  1. Real-world validation against live proprietary IDEs (Claude Code, Cursor, Codex, GitHub Copilot) and real enterprise MDM staging rings (Jamf / Intune / GPO).
  2. Anonymized false-positive / false-negative triage feedback (helping lawfully build and validate `corpus_v2` rules without exporting proprietary code).
  3. Direct feedback on `vetlock.yaml` ergonomics, SARIF PR noise, and Enterprise MVP specs.
- **What VetLock Provides:**
  - Direct engineering responsiveness on bug fixes and IDE/MDM edge cases.
  - Early access to Local Dashboard (`v1.3.0`) and self-hosted Enterprise MVP (`v2.0.0`) with preferential founding-partner commercial terms if they later convert.
- **Stage Gate to Stage 3:**
  - At least **3 of 5** design partners actively run VetLock weekly in CI or staging MDM rings and explicitly request centralized fleet visibility / signed policy sync.

---

## Stage 3 — 3 Controlled Pilot Deployments (Weeks 11–18)

- **Scope:** Deploy the self-hosted Enterprise MVP (`docker compose` or Helm chart inside customer VPC) across **25–100 opted-in developer laptops per pilot** for a 30-day evaluation.
- **Mutual Success Criteria (Agreed in Writing Before Pilot Start):**
  1. Zero developer workflow breakages or secret leakage incidents.
  2. Accurate fleet inventory of all enrolled endpoints across `>= 2` AI coding clients within 48 hours.
  3. Successful end-to-end signed `vetlock.yaml` policy sync and at least one verified drift/policy alert routed to Slack or webhook.
  4. Security & IT sign-off on privacy/data-flow architecture (`docs/enterprise/PRIVACY_REQUIREMENTS.md`).

---

## Stage 4 — First Paying Customer (Weeks 19–24)

- **Conversion Path:** Present a clean annual self-hosted Team or Enterprise agreement to pilots that achieved all 4 mutual success criteria, testing our pricing hypotheses (`\$10/user/mo` Team vs `\$20–\$30/user/mo` Enterprise).
- **Commercial Validation Criteria:**
  - First signed paid invoice (or formal paid annual PO) without custom one-off consulting bloat.
  - Documented repeatable sales cycle length, security questionnaire blockers, and actual realized price per seat to calibrate subsequent scaling investments.
