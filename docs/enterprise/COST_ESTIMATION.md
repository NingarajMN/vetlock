# VetLock Enterprise — Infrastructure Cost Estimation

**Status:** **PLANNING ESTIMATES ONLY (UNVALIDATED HYPOTHESES)** — Based on typical 2026–2027 public cloud list pricing (AWS `us-east-1` / GCP / Hetzner reference equivalents). No billing or payment infrastructure is implemented yet.

---

## 1. Self-Hosted Customer Infrastructure Cost (Customer-Borne)

| Fleet Size | Typical Self-Hosted Footprint | Est. Monthly Infra Cost |
|---|---|---:|
| **Up to 500 seats (Docker Compose)** | 1× `t3.medium` / `c6i.large` VM + 50 GB gp3 EBS + automated DB snapshots | **\$45 – \$90 / month** |
| **1,000 – 5,000 seats (K8s + Managed Postgres)** | 2× API pods + 1× Worker pod + Managed Postgres Multi-AZ (`db.t4g.medium`, 100 GB) + ALB | **\$220 – \$450 / month** |
| **10,000 seats (HA Enterprise VPC)** | 4× API + 2× Worker + Managed Postgres Multi-AZ (`db.m6g.large`, 500 GB) + ALB + S3 backups | **\$650 – \$1,100 / month** |

---

## 2. Vendor-Hosted Multi-Tenant Cloud Cost Model (If/When Managed Team SaaS Launches)

Assuming **unvalidated pricing hypotheses** (`Team: \$10 / user / month`, `Enterprise: \$20–\$30 / user / month`):

| Stage | Active Paying Seats | Est. Monthly Infra Cost (Multi-AZ App + Managed PG + Logs + Backups + WAF) | Infra Cost / Seat / Month | Hypothetical Gross Revenue (at \$10–\$20/seat) | Est. Infra Margin |
|---|---:|---:|---:|---:|---:|
| **Pilot / Early Stage** | `150` seats (3 pilots × 50) | `\$180 – \$300` | `\$1.20 – \$2.00` | `\$1,500 – \$3,000` | `~80–90%` |
| **Early Growth** | `1,000` seats | `\$450 – \$750` | `\$0.45 – \$0.75` | `\$10,000 – \$20,000` | `~93–96%` |
| **Scale** | `10,000` seats | `\$1,800 – \$3,000` | `\$0.18 – \$0.30` | `\$100,000 – \$200,000` | `~97–98%` |

---

## 3. Non-Infrastructure Cost Drivers to Budget Realistically

Cloud compute is NOT the primary cost of an enterprise security business. Realistic commercial planning must account for:
1. **Security & Compliance Audits:** Initial SOC 2 Type I/II readiness + auditor fees (`~\$25k–\$50k/year` once managed SaaS is offered; avoided initially via self-hosted-first deployment).
2. **Enterprise Sales & Support Engineering:** MDM staging-ring troubleshooting (Jamf/Intune/GPO edge cases), security questionnaires, and procurement cycles (30–120 days for >500-seat orgs).
3. **Ongoing Threat Research & Rule Maintenance:** Curating the `1,000+` independent `eval` detection corpus, tracking IDE hook schema changes across Claude Code/Cursor/Codex/Copilot releases, and maintaining MCP protocol parity.
