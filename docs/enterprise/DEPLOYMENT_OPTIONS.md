# VetLock Enterprise — Deployment Options

**Status:** **PROPOSED ARCHITECTURE — NOT IMPLEMENTED**

VetLock's modular-monolith design supports four progressive deployment models without rewriting application code:

---

## 1. Deployment Matrix

| Option | Target Customer | Infrastructure | Air-Gap Capable? | Operational Overhead |
|---|---|---|---|---|
| **1. Local Offline CLI + Local Dashboard (Community)** | Individual developers, open-source projects, air-gapped teams | Developer laptop only (SQLite) | **Yes (100%)** | Zero |
| **2. Self-Hosted Docker Compose (Team / Small Enterprise)** | Startups & mid-market teams (25–500 seats) wanting data residency | 1 VM (4 vCPU, 8 GB RAM) + `vetlock-server` container + PostgreSQL 16 container + TLS reverse proxy (Caddy/Nginx) | **Yes (100%)** | Low (single `docker compose up -d`) |
| **3. Self-Hosted Kubernetes / Helm (Enterprise VPC)** | Enterprises (500–25,000+ seats), FinServ, Healthcare, Gov | Existing EKS/AKS/GKE/on-prem K8s + Helm chart (`>= 2` stateless API pods, `1–2` worker pods) + Managed Postgres (RDS/Cloud SQL/CNPG) | **Yes (with internal OCI mirror)** | Medium (standard K8s GitOps) |
| **4. Managed Multi-Tenant Cloud (Future Team SaaS)** | Fast-moving engineering orgs preferring zero infra ops | Vendor-managed multi-AZ containers + Managed PostgreSQL with Row-Level Security (RLS) | No | Zero for customer |

---

## 2. Self-Hosted First Rationale

Customer procurement in AI security faces severe data-residency scrutiny. Shipping **Self-Hosted Docker Compose & Helm FIRST** (using the exact same modular monolith image as any future Managed Cloud) achieves two goals simultaneously:
1. Unlocks security-conscious enterprise design partners immediately without waiting for SOC 2 Type II SaaS certification.
2. Keeps vendor hosting costs near zero while validating customer willingness to pay.

---

## 3. Hardened Container Defaults (Proposed)
- Non-root UID (`65532`), read-only root filesystem, `CAP_DROP: ALL`, distroless or minimal Python 3.12-slim base image pinned by digest.
- Signed OCI images (Cosign / Sigstore) with CycloneDX SBOM attached per release.
- Zero outbound internet requirement in self-hosted mode (all web console assets bundled inside the container).
