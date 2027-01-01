# VetLock Local Dashboard — UX & Design Requirements

**Target Release:** `v1.3.0` (Design Specification — **NOT IMPLEMENTED**)

---

## 1. Design Philosophy

The dashboard targets security-conscious engineers and enterprise evaluators: **high information density, calm clinical clarity, zero marketing fluff, and zero fake data.**

- **Information Hierarchy:** Critical blockers (`CRITICAL`/`HIGH` findings, `Incomplete Scan` warnings, unpinned/mutated baselines) surface immediately above the fold on the Overview screen; detailed evidence and JSON/SARIF previews open on demand in slide-over drawers.
- **Honest Visual Semantics:** Never display a green "100% Secure" badge when `incomplete_scan` is `true`, when `0` targets were scanned, or when Trust Registry targets are `UNRATED` (`Grade U`).

---

## 2. Navigation & Layout

- **Left Persistent Sidebar (collapsible to icons on `< 1024px`, drawer on mobile `< 768px`):**
  1. Overview
  2. AI Inventory
  3. Scan Results
  4. Findings (with live `CRITICAL + HIGH` count badge when `> 0`)
  5. Policies
  6. Trust Registry
  7. Configuration History
  8. Guard Status
  9. Reports
  10. Settings
- **Top Utility Bar:**
  - Active workspace selector
  - Explicit **`Offline Mode · Local Only`** status pill (links to Privacy & Data Handling summary)
  - Primary CTA: **`Run Offline Scan`** (single-click trigger with subtle progress state)
  - Theme toggle (`Light` / `Dark` / `System`)

---

## 3. Themes, Color Semantics & Accessibility (WCAG 2.1 AA)

- **Light & Dark Modes:** Built with semantic CSS tokens (`--bg-canvas`, `--bg-surface`, `--text-primary`, `--text-muted`, `--border-subtle`) respecting `prefers-color-scheme` by default with manual override.
- **Contrast Minimums:** `>= 4.5:1` for body text, `>= 3:1` for large headings, badges, borders, and focus rings in both Light and Dark themes.
- **Severity Indicators (Never Color-Alone):** Every severity pill combines distinct color + explicit text label + distinct icon shape:
  - `CRITICAL`: Crimson + shield-alert icon
  - `HIGH`: Red-orange + octagon-alert icon
  - `MEDIUM`: Amber + triangle-alert icon
  - `LOW`: Slate-blue + info icon
  - `INFO` / `UNRATED (U)`: Neutral slate + circle icon
- **Keyboard Navigation:** Full Tab/Shift-Tab traversal, visible focus rings (`outline-offset: 2px`), Escape closes drawers/modals, `/` focuses table search input, arrow keys navigate sidebar & dropdown menus.

---

## 4. Table, Filter & Interaction Standards

Every list view (Inventory, Scans, Findings, Trust Registry, History) must support:
- **Instant text search** across target keys, rule IDs, server names, and paths
- **Multi-facet filters** (severity, client, transport, grade, freshness, completeness) persisted in URL query parameters so browser Back/Forward works cleanly
- **Deterministic column sorting** with explicit `aria-sort` attributes
- **Remediation Drawer (Findings):** Shows rule ID, title, severity, redacted evidence in a monospace code block, source path, fingerprint, built-in remediation steps (`RULE_CATALOG[rule_id]["remediation"]`), and a copyable CLI reproduction command (`vetlock explain <RULE_ID>`).

---

## 5. Required States (Every View)

1. **Empty State (Honest, Actionable):** e.g., before the first scan, Overview displays zeroed cards (`—` / `0`) with a clear primary button **`Run First Offline Scan`** and a secondary link to starter configs (`examples/mcp-sample.json`). Never populate fake demo findings.
2. **Loading State:** Accessible skeleton loaders with `aria-busy="true"` matching the final table/card geometry (no layout shift).
3. **Incomplete Scan / Degraded State:** Prominent amber banner displaying exact `CoverageStats` (`configs_failed`, `skills_failed`) and typed `VL_E001`–`VL_E009` explanations so users never mistake an errored scan for a clean bill of health.
4. **Error State:** Clear inline alert with redacted error message, concrete remediation hint, and **`Retry`** button.
