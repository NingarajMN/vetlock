# VetLock Detection Evaluation Governance (v1.1.0)

**Updated:** 2027-01-01  
**Evaluation Harness:** `benchmarks/eval/run_eval.py` (`benchmarks/eval/harness.py`)  
**Manifest Schema:** `benchmarks/eval/manifest_schema.json`

---

## 1. Prominent Evaluation Limitations (Read First)

- **Current curated corpus (`50` samples) is a development regression floor ONLY (`split="dev"`), NOT an independent external benchmark.**
- **Independent held-out `split="eval"` currently contains `0` samples** — all `eval`-split rates are reported as `null` until independently reviewed external samples are lawfully acquired and curated.
- **Wide statistical uncertainty at small sample sizes:** On the `50`-sample `dev` regression corpus (`25` adverse, `25` benign), `25/25` recall yields a 95% Wilson confidence interval of **`[0.8668, 1.0000]`**, and `0/25` false positives yields a 95% FPR upper bound of **`13.32%`** (`[0.0000, 0.1332]`). On the `20`-sample skill slice (`10` adverse, `10` benign), the 95% Recall CI is `[0.7225, 1.0000]` and FPR CI is `[0.0000, 0.2775]`.
- **Synthetic benign stress testing (`200` samples, `0/200` FP, 95% CI `[0.0000, 0.0188]`)** tests template-generated benign configs and Markdown guides, not real-world noisy enterprise repositories with edge-case prose or embedded snippets.
- **No offensive exploit generation:** VetLock's evaluation process never generates live exploit payloads or conducts unauthorized testing against external systems.

---

## 2. Current Measured Baseline (`corpus_v1_manifest.json` + Synthetic Benign Stress)

Reproduce verbatim with:

```bash
python benchmarks/eval/run_eval.py --synthetic-benign-count 100
```

| Slice | Samples | Coverage | TP / FP / TN / FN | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | FNR (95% CI) |
|---|---|---|---|---|---|---|---|---|
| `dev` — All (`corpus_v1`) | 50 | `1.0000` | 25 / 0 / 25 / 0 | `1.0000` (`[0.8668, 1.0000]`) | `1.0000` (`[0.8668, 1.0000]`) | `1.0000` | `0.0000` (`[0.0000, 0.1332]`) | `0.0000` (`[0.0000, 0.1332]`) |
| `dev` — MCP Schemas | 30 | `1.0000` | 15 / 0 / 15 / 0 | `1.0000` (`[0.7961, 1.0000]`) | `1.0000` (`[0.7961, 1.0000]`) | `1.0000` | `0.0000` (`[0.0000, 0.2039]`) | `0.0000` (`[0.0000, 0.2039]`) |
| `dev` — Skill Markdown | 20 | `1.0000` | 10 / 0 / 10 / 0 | `1.0000` (`[0.7225, 1.0000]`) | `1.0000` (`[0.7225, 1.0000]`) | `1.0000` | `0.0000` (`[0.0000, 0.2775]`) | `0.0000` (`[0.0000, 0.2775]`) |
| `eval` — Independent Held-Out | **0** | `null` | 0 / 0 / 0 / 0 | `null` | `null` | `null` | `null` | `null` |
| Synthetic Benign Stress (`n=200`) | 200 | `1.0000` | 0 / 0 / 200 / 0 | `null` | `null` | `null` | `0.0000` (`[0.0000, 0.0188]`) | `null` |

---

## 3. Governance Controls Enforced by `benchmarks/eval/harness.py`

1. **Dataset Versioning:** Every dataset manifest specifies `schema_version`, `dataset_id`, `dataset_version` (SemVer), `created_at`, `license`, and `provenance`.
2. **File Integrity & Provenance:** Every sample records its exact lowercase `sha256` digest, `provenance`, `license`, `reviewer_id`, and `reviewed_at`. `validate_manifest_governance()` verifies every file hash against disk and fails closed on any mismatch or missing field.
3. **SHA-256 Deduplication:** Exact duplicate sample IDs or duplicate content SHA-256 hashes fail validation.
4. **Strict Development vs. Evaluation Split Separation:** Any content SHA-256 appearing in both `split="dev"` and `split="eval"` fails governance validation (`dev_eval_leakage_hashes`) to prevent data leakage into held-out benchmarks.
5. **Reproducible Statistical Reporting:** Computes Precision, Recall, F1, FPR, FNR, Dataset Coverage, and exact 95% Wilson score confidence intervals; undefined ratios (`0/0`) emit `null` instead of fabricated numbers.

---

## 4. Plan for 1,000+ Independently Reviewed Corpus (Target Corpus v2)

Subject to lawful dataset availability and compatible open-source / public research licenses:

| Modality & Class | Target `dev` Split | Target `eval` Split (Held-Out) | Total Target | Lawful Source Categories |
|---|---|---|---|---|
| Benign MCP Tool Schemas | 150 | 200 | **350** | Permissively licensed (MIT/Apache-2.0/BSD) public MCP servers & documentation snapshots |
| Labelled Adverse MCP Schemas | 75 | 125 | **200** | Publicly disclosed academic/research MCP prompt-injection benchmarks & peer-reviewed security advisories (non-weaponized metadata only) |
| Benign Skills & Agent Rules | 150 | 200 | **350** | Permissively licensed public `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursor/rules` files (including edge-case security documentation) |
| Labelled Adverse Skills & Rules | 50 | 100 | **150** | Publicly disclosed security-research datasets (e.g., documented prompt-override & unsafe-instruction case studies, sanitized of live malware binaries) |
| **Total** | **425** | **625** | **1,050** | — |

At `n = 200` benign samples per modality in `eval`, `0/200` FP narrows the 95% Wilson CI upper bound from `27.75%` down to **`1.88%`**. At `n = 400` total benign `eval` samples, `0/400` FP yields a 95% CI upper bound of **`0.95%`**.

---

## 5. Human Review & False-Positive Triage Workflow

### Independent Dual-Reviewer Labeling Process
1. **Candidate ingestion:** Record upstream URL/source, SPDX license identifier, acquisition date, and SHA-256 hash; run deduplication against all existing manifests.
2. **Blinded dual review:** Two reviewers independently label each candidate (`benign` vs `adverse`) and assign expected rule categories without seeing VetLock's output first.
3. **Adjudication:** Disagreements are resolved by a third reviewer and documented in `notes`; ambiguous samples are quarantined rather than forced into `eval`.
4. **Split freeze:** Once committed to `split="eval"`, samples are never used to tune regexes directly; rule tuning occurs exclusively on `split="dev"`.

### False-Positive Review & Regression Tracking Workflow
1. **Triage:** Any benign sample triggering `Severity >= MEDIUM` is logged with rule ID, matched snippet (redacted), and root cause (`pattern_overreach`, `doc_example_quoting`, `cross_tool_collision`, or `mislabelled_sample`).
2. **Fix & guard:** Fix root cause in `src/vetlock/checks/`, add a minimal regression unit test in `tests/`, and re-run `python benchmarks/eval/run_eval.py`.
3. **Regression gate:** Track Precision, Recall, F1, FPR, and FNR across every minor release (`v1.1.0`, `v1.2.0`, ...) in `docs/assessment/`; any regression in `dev` Recall or increase in `dev` FPR blocks release unless explicitly documented and approved.
