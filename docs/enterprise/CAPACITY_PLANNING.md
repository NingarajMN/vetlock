# VetLock Enterprise — Capacity Planning

**Status:** **ESTIMATED ENGINEERING MODEL — UNVALIDATED IN PRODUCTION** (all throughput/storage figures are derived from measured `v1.1.0` single-node benchmarks and conservative modeling assumptions; load testing is required before production sizing claims).

---

## 1. Workload Assumptions per Enrolled Endpoint

| Metric | Assumed Value | Rationale |
|---|---:|---|
| Sync frequency | `4` syncs / day (every 6 hours) + on-demand CI scans | Balances fresh shadow-MCP visibility against minimal endpoint/DB load |
| Average redacted inventory bundle size | `~20 KiB` JSON (`~4 KiB` gzipped) | Metadata only (no source code, prompts, or raw secrets); typical dev has 5–20 MCP servers & 5–15 skills |
| Retention window | `90` days for snapshots, `365` days for audit logs | Standard enterprise default |
| Active web UI concurrency | `2%` of total seat count | Security & platform admins review dashboards periodically |

---

## 2. Scaling Tiers (Modular Monolith + PostgreSQL 16)

| Fleet Size (Seats) | Daily Syncs | Peak Requests/sec (5× burst) | 90-Day Storage (Raw + Indexes, 3× overhead) | Recommended Compute (API + Worker) | Recommended PostgreSQL |
|---:|---:|---:|---:|---|---|
| **100 seats** | `400 / day` | `< 1 req/s` | `~2.2 GB` | `1×` container (`1 vCPU, 1 GB RAM`) | `1 vCPU, 2 GB RAM, 20 GB SSD` |
| **1,000 seats** | `4,000 / day` | `~2–5 req/s` | `~22 GB` | `2×` containers (`2 vCPU, 2 GB RAM` each) | `2 vCPU, 4 GB RAM, 100 GB SSD` |
| **10,000 seats** | `40,000 / day` | `~15–25 req/s` | `~220 GB` (or `~40 GB` with diff-only unchanged snapshot dedup) | `3–4×` API + `2×` Worker (`2 vCPU, 4 GB RAM`) | `4 vCPU, 16 GB RAM, 500 GB SSD` (monthly partitioned `device_snapshots`) |

---

## 3. Built-In Efficiency Levers

1. **Hash-Based Unchanged Snapshot Deduplication:** If `bundle_sha256` matches the endpoint's previous snapshot, record only a lightweight `last_seen_at` heartbeat update instead of writing duplicate server/skill rows — reducing storage by **~70–85%** in steady state.
2. **HTTP `ETag` / `304 Not Modified` for Policy Sync:** `GET /api/v1/policies/active` returns `304` (0-byte body) whenever the endpoint already holds the active policy digest.
3. **Monthly Range Partitioning (at `> 5,000` seats):** Partition `device_snapshots` and `audit_logs` by month so 90-day / 365-day retention purges execute as instant `DROP TABLE` operations rather than expensive `DELETE` + `VACUUM` sweeps.
4. **When to Split Services:** Do not split the modular monolith into microservices unless measured p95 ingestion latency exceeds `500 ms` at `> 50 req/s` after PostgreSQL read-replica & worker scaling.
