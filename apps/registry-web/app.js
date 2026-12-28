(function () {
  "use strict";

  const DETAIL_PATH_RE = /^targets\/[a-f0-9]{16}\.json$/;
  const VALID_GRADES = new Set(["A", "B", "C", "D", "F", "U"]);
  const GRADE_ORDER = { A: 5, B: 4, C: 3, D: 2, F: 1, U: 0 };
  const FRESHNESS_LABELS = {
    fresh: "Fresh",
    stale: "Stale",
    expired: "Expired",
    never_polled: "Never polled",
  };
  const CONFIDENCE_LABELS = {
    high: "High",
    medium: "Medium",
    low: "Low",
    none: "None",
  };

  const state = {
    targets: [],
    search: "",
    kind: "all",
    grade: "ALL",
    sortKey: "score",
    sortDir: "desc",
    feedBaseUrl: "./",
    lastFocusedElement: null,
    detailRequestSeq: 0,
  };

  const els = {
    feedUpdated: document.getElementById("feed-updated"),
    feedSchema: document.getElementById("feed-schema"),
    kpiTotal: document.getElementById("kpi-total"),
    kpiAb: document.getElementById("kpi-ab"),
    kpiDf: document.getElementById("kpi-df"),
    kpiUnrated: document.getElementById("kpi-unrated"),
    kpiDrifts: document.getElementById("kpi-drifts"),
    searchInput: document.getElementById("search-input"),
    kindFilter: document.getElementById("kind-filter"),
    gradePills: document.getElementById("grade-pills"),
    statusPanel: document.getElementById("status-panel"),
    tableSection: document.getElementById("table-section"),
    resultsCount: document.getElementById("results-count"),
    resetFiltersBtn: document.getElementById("reset-filters-btn"),
    tbody: document.getElementById("registry-tbody"),
    sortButtons: Array.from(document.querySelectorAll(".sort-btn")),
    drawerBackdrop: document.getElementById("detail-backdrop"),
    drawer: document.getElementById("detail-drawer"),
    drawerTitle: document.getElementById("drawer-title"),
    drawerSubtitle: document.getElementById("drawer-subtitle"),
    drawerBody: document.getElementById("drawer-body"),
    drawerCloseBtn: document.getElementById("drawer-close-btn"),
  };

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined && text !== null) {
      el.textContent = String(text);
    }
    return el;
  }

  function resolveSafeDataPath() {
    const params = new URLSearchParams(window.location.search);
    const raw = params.get("data");
    if (!raw) {
      return { ok: true, path: "./index.json", baseDir: "./" };
    }

    const trimmed = raw.trim();
    if (
      !trimmed ||
      trimmed.includes(":") ||
      trimmed.includes("//") ||
      trimmed.includes("..") ||
      trimmed.includes("\\") ||
      trimmed.startsWith("/") ||
      !/^[a-zA-Z0-9._/\-]+$/.test(trimmed)
    ) {
      return {
        ok: false,
        error: "Invalid ?data= parameter. Only same-origin relative paths without scheme, '//', or '..' are allowed.",
      };
    }

    try {
      const resolved = new URL(trimmed, window.location.href);
      if (resolved.origin !== window.location.origin) {
        return {
          ok: false,
          error: "Blocked cross-origin ?data= URL.",
        };
      }
    } catch (_err) {
      return {
        ok: false,
        error: "Malformed ?data= path.",
      };
    }

    const slashIdx = trimmed.lastIndexOf("/");
    const baseDir = slashIdx >= 0 ? trimmed.slice(0, slashIdx + 1) : "./";
    return { ok: true, path: trimmed, baseDir: baseDir };
  }

  function isSafeDetailPath(detailPath) {
    return typeof detailPath === "string" && DETAIL_PATH_RE.test(detailPath);
  }

  function sanitizeHttpUrl(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
      return null;
    }
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.href;
      }
    } catch (_err) {
      return null;
    }
    return null;
  }

  function formatTimestamp(isoString) {
    if (!isoString || typeof isoString !== "string") {
      return "—";
    }
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) {
      return isoString;
    }
    return parsed.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function normalizeGrade(grade) {
    const upper = typeof grade === "string" ? grade.toUpperCase() : "";
    return VALID_GRADES.has(upper) ? upper : "U";
  }

  function isUnratedTarget(grade, rawScore) {
    if (grade === "U" || rawScore === null || rawScore === undefined) {
      return true;
    }
    return !Number.isFinite(Number(rawScore));
  }

  function formatPollSuccessRate(rate) {
    if (rate === null || rate === undefined) {
      return "—";
    }
    const num = Number(rate);
    if (!Number.isFinite(num)) {
      return "—";
    }
    return (num * 100).toFixed(1).replace(/\.0$/, "") + "%";
  }

  function formatFreshness(status) {
    if (typeof status !== "string") {
      return "—";
    }
    return FRESHNESS_LABELS[status] || "—";
  }

  function formatConfidence(confidence) {
    if (typeof confidence !== "string") {
      return "—";
    }
    return CONFIDENCE_LABELS[confidence] || "—";
  }

  function formatSnapshotCount(rawCount) {
    if (rawCount === null || rawCount === undefined) {
      return "—";
    }
    const num = Number(rawCount);
    return Number.isFinite(num) && num >= 0 ? String(num) : "—";
  }

  function showStatusPanel(title, description, commandText, isError) {
    clearChildren(els.statusPanel);
    els.statusPanel.classList.toggle("is-error", Boolean(isError));

    const heading = createEl("h2", null, title);
    const body = createEl("p", null, description);
    els.statusPanel.appendChild(heading);
    els.statusPanel.appendChild(body);

    if (commandText) {
      const pre = createEl("code", "code-block", commandText);
      els.statusPanel.appendChild(pre);
    }

    els.statusPanel.hidden = false;
  }

  function hideStatusPanel() {
    clearChildren(els.statusPanel);
    els.statusPanel.hidden = true;
  }

  function updateKpis(targets) {
    const total = targets.length;
    let abCount = 0;
    let dfCount = 0;
    let unratedCount = 0;
    let driftTotal = 0;

    for (let i = 0; i < targets.length; i += 1) {
      const item = targets[i];
      const grade = normalizeGrade(item.grade);
      if (grade === "A" || grade === "B") {
        abCount += 1;
      } else if (grade === "D" || grade === "F") {
        dfCount += 1;
      } else if (grade === "U") {
        unratedCount += 1;
      }
      const drifts = Number(item.drift_count);
      if (Number.isFinite(drifts) && drifts > 0) {
        driftTotal += drifts;
      }
    }

    els.kpiTotal.textContent = String(total);
    els.kpiAb.textContent = String(abCount);
    els.kpiDf.textContent = String(dfCount);
    if (els.kpiUnrated) {
      els.kpiUnrated.textContent = String(unratedCount);
    }
    els.kpiDrifts.textContent = String(driftTotal);
  }

  function getFilteredAndSortedTargets() {
    const query = state.search.trim().toLowerCase();
    const filtered = state.targets.filter(function (target) {
      if (state.kind !== "all" && target.kind !== state.kind) {
        return false;
      }
      if (state.grade !== "ALL" && normalizeGrade(target.grade) !== state.grade) {
        return false;
      }
      if (query) {
        const hayName = String(target.display_name || "").toLowerCase();
        const hayId = String(target.canonical_id || "").toLowerCase();
        const hayKind = String(target.kind || "").toLowerCase();
        if (!hayName.includes(query) && !hayId.includes(query) && !hayKind.includes(query)) {
          return false;
        }
      }
      return true;
    });

    const dir = state.sortDir === "asc" ? 1 : -1;
    const key = state.sortKey;

    filtered.sort(function (a, b) {
      let cmp = 0;
      if (key === "score") {
        const ga = normalizeGrade(a.grade);
        const gb = normalizeGrade(b.grade);
        const sa = isUnratedTarget(ga, a.score) ? -1 : Number(a.score);
        const sb = isUnratedTarget(gb, b.score) ? -1 : Number(b.score);
        cmp = sa - sb;
      } else if (key === "drift_count") {
        cmp = (Number(a[key]) || 0) - (Number(b[key]) || 0);
      } else if (key === "grade") {
        const ga = GRADE_ORDER[normalizeGrade(a.grade)] || 0;
        const gb = GRADE_ORDER[normalizeGrade(b.grade)] || 0;
        cmp = ga - gb;
      } else if (key === "latest_snapshot_at") {
        const ta = a.latest_snapshot_at ? Date.parse(a.latest_snapshot_at) : 0;
        const tb = b.latest_snapshot_at ? Date.parse(b.latest_snapshot_at) : 0;
        cmp = (Number.isNaN(ta) ? 0 : ta) - (Number.isNaN(tb) ? 0 : tb);
      } else {
        cmp = String(a[key] || "").localeCompare(String(b[key] || ""));
      }

      if (cmp !== 0) {
        return cmp * dir;
      }
      return String(a.canonical_id || "").localeCompare(String(b.canonical_id || ""));
    });

    return filtered;
  }

  function updateSortHeaders() {
    for (let i = 0; i < els.sortButtons.length; i += 1) {
      const btn = els.sortButtons[i];
      const th = btn.closest("th");
      if (!th) {
        continue;
      }
      if (btn.dataset.sort === state.sortKey) {
        th.setAttribute("aria-sort", state.sortDir === "asc" ? "ascending" : "descending");
      } else {
        th.setAttribute("aria-sort", "none");
      }
    }
  }

  function renderTable() {
    const rows = getFilteredAndSortedTargets();
    const hasActiveFilter =
      state.search.trim() !== "" || state.kind !== "all" || state.grade !== "ALL";

    els.resultsCount.textContent =
      "Showing " + rows.length + " of " + state.targets.length + " targets";
    els.resetFiltersBtn.hidden = !hasActiveFilter;

    clearChildren(els.tbody);

    if (rows.length === 0) {
      const tr = createEl("tr");
      const td = createEl("td");
      td.colSpan = 6;
      td.className = "empty-note";
      td.textContent = hasActiveFilter
        ? "No targets match the current search and filter criteria."
        : "No targets exported yet. Run vetlock observatory export --out-dir apps/registry-web.";
      tr.appendChild(td);
      els.tbody.appendChild(tr);
      return;
    }

    for (let i = 0; i < rows.length; i += 1) {
      const target = rows[i];
      const grade = normalizeGrade(target.grade);
      const tr = createEl("tr");
      tr.tabIndex = 0;
      tr.setAttribute("role", "button");
      tr.setAttribute(
        "aria-label",
        "Inspect " + (target.display_name || target.canonical_id) + ", grade " + grade
      );

      // Server column
      const tdName = createEl("td");
      tdName.appendChild(createEl("span", "target-name", target.display_name || target.canonical_id));
      tdName.appendChild(createEl("span", "target-id", target.canonical_id || ""));
      tr.appendChild(tdName);

      // Kind column
      const tdKind = createEl("td");
      tdKind.appendChild(createEl("span", "kind-badge", target.kind || "unknown"));
      tr.appendChild(tdKind);

      // Grade column
      const tdGrade = createEl("td");
      tdGrade.appendChild(createEl("span", "grade-badge grade-" + grade, grade));
      tr.appendChild(tdGrade);

      // Score column
      const unrated = isUnratedTarget(grade, target.score);
      const tdScore = unrated
        ? createEl("td", "score-cell score-cell-unrated", "Unrated")
        : createEl("td", "score-cell", Number(target.score) + " / 100");
      tr.appendChild(tdScore);

      // Drift count column
      const driftVal = Number.isFinite(Number(target.drift_count)) ? Number(target.drift_count) : 0;
      const driftClass = driftVal > 0 ? "drift-cell drift-cell-nonzero" : "drift-cell";
      const tdDrift = createEl("td", driftClass, String(driftVal));
      tr.appendChild(tdDrift);

      // Latest snapshot column
      const tdSnap = createEl("td", "timestamp-cell", formatTimestamp(target.latest_snapshot_at));
      tr.appendChild(tdSnap);

      tr.addEventListener("click", function () {
        openTargetDetail(target, tr);
      });
      tr.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openTargetDetail(target, tr);
        }
      });

      els.tbody.appendChild(tr);
    }
  }

  function openDrawerShell(title, subtitle, triggerEl) {
    state.lastFocusedElement = triggerEl || document.activeElement;
    els.drawerTitle.textContent = title;
    els.drawerSubtitle.textContent = subtitle;
    clearChildren(els.drawerBody);

    els.drawerBackdrop.hidden = false;
    els.drawer.hidden = false;
    document.body.classList.add("drawer-open");
    els.drawerCloseBtn.focus();
  }

  function closeDrawer() {
    state.detailRequestSeq += 1;
    if (els.drawer.hidden) {
      return;
    }
    els.drawer.hidden = true;
    els.drawerBackdrop.hidden = true;
    document.body.classList.remove("drawer-open");
    if (state.lastFocusedElement && typeof state.lastFocusedElement.focus === "function") {
      state.lastFocusedElement.focus();
    }
    state.lastFocusedElement = null;
  }

  function renderDetailError(message) {
    clearChildren(els.drawerBody);
    const p = createEl("p", "empty-note", message);
    els.drawerBody.appendChild(p);
  }

  function renderDetailContent(detail) {
    clearChildren(els.drawerBody);

    const trust = detail.trust_score || {};
    const grade = normalizeGrade(trust.grade);
    const unrated = isUnratedTarget(grade, trust.score);
    const driftCount = Number.isFinite(Number(trust.drift_count)) ? Number(trust.drift_count) : 0;
    const driftLabel = trust.drifts_truncated ? driftCount + "+" : String(driftCount);

    // 1. Trust Score Breakdown
    const scoreSection = createEl("section", "detail-section");
    scoreSection.appendChild(createEl("h3", null, "Trust Score Breakdown"));

    const hero = createEl("div", "score-hero");
    hero.appendChild(createEl("span", "grade-badge grade-" + grade, grade));

    const heroNums = createEl("div", "score-hero-numbers");
    heroNums.appendChild(
      createEl("span", "score-hero-value", unrated ? "Unrated" : Number(trust.score) + " / 100")
    );
    heroNums.appendChild(
      createEl(
        "span",
        "score-hero-meta",
        "Drifts: " + driftLabel + " · Latest snapshot: " + formatTimestamp(trust.latest_snapshot_at)
      )
    );
    hero.appendChild(heroNums);
    scoreSection.appendChild(hero);

    const telemetryDl = createEl("dl", "meta-list");
    const addTelemetryRow = function (label, valueText) {
      telemetryDl.appendChild(createEl("dt", null, label));
      telemetryDl.appendChild(createEl("dd", null, valueText));
    };
    addTelemetryRow("Confidence", formatConfidence(trust.confidence));
    addTelemetryRow("Freshness", formatFreshness(trust.freshness_status));
    addTelemetryRow("Poll Success", formatPollSuccessRate(trust.poll_success_rate));
    addTelemetryRow("Snapshots", formatSnapshotCount(trust.snapshot_count));
    scoreSection.appendChild(telemetryDl);

    const reasons = Array.isArray(trust.reasons) ? trust.reasons : [];
    if (reasons.length === 0) {
      scoreSection.appendChild(
        createEl(
          "p",
          "empty-note",
          unrated
            ? "Unrated — no successful poll recorded yet."
            : "No trust penalties recorded on the latest snapshot or drift history."
        )
      );
    } else {
      const ul = createEl("ul", "reasons-list");
      for (let i = 0; i < reasons.length; i += 1) {
        ul.appendChild(createEl("li", null, String(reasons[i])));
      }
      scoreSection.appendChild(ul);
    }
    els.drawerBody.appendChild(scoreSection);

    // 2. Metadata
    const metaSection = createEl("section", "detail-section");
    metaSection.appendChild(createEl("h3", null, "Target Metadata"));

    const dl = createEl("dl", "meta-list");

    const addMetaRow = function (label, valueNodeOrText) {
      dl.appendChild(createEl("dt", null, label));
      const dd = createEl("dd");
      if (valueNodeOrText instanceof Node) {
        dd.appendChild(valueNodeOrText);
      } else {
        dd.textContent = valueNodeOrText;
      }
      dl.appendChild(dd);
    };

    addMetaRow("Canonical ID", detail.canonical_id || "—");
    addMetaRow("Kind", detail.kind || "—");
    addMetaRow("Endpoint / Pkg", detail.endpoint_or_pkg || "—");

    const safeRepo = sanitizeHttpUrl(detail.repo_url);
    if (safeRepo) {
      const link = createEl("a", null, safeRepo);
      link.href = safeRepo;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      addMetaRow("Repository", link);
    } else {
      addMetaRow("Repository", detail.repo_url ? String(detail.repo_url) : "—");
    }

    const sources = Array.isArray(detail.sources) ? detail.sources : [];
    if (sources.length > 0) {
      const tags = createEl("div", "source-tags");
      for (let i = 0; i < sources.length; i += 1) {
        tags.appendChild(createEl("span", "source-tag", String(sources[i])));
      }
      addMetaRow("Sources", tags);
    } else {
      addMetaRow("Sources", "—");
    }

    metaSection.appendChild(dl);
    els.drawerBody.appendChild(metaSection);

    // 3. Drift Timeline
    const driftSection = createEl("section", "detail-section");
    driftSection.appendChild(createEl("h3", null, "Drift Timeline"));

    const drifts = Array.isArray(detail.drifts)
      ? detail.drifts.filter(function (item) {
          return item !== null && typeof item === "object";
        })
      : [];
    if (drifts.length === 0) {
      driftSection.appendChild(createEl("p", "empty-note", "No drift events recorded for this target."));
    } else {
      const list = createEl("ol", "drift-timeline");
      for (let i = 0; i < drifts.length; i += 1) {
        const event = drifts[i];
        const tierRaw = typeof event.tier === "string" ? event.tier.toLowerCase() : "benign";
        const tier =
          tierRaw === "malicious" ||
          tierRaw === "suspicious" ||
          tierRaw === "benign" ||
          tierRaw === "noise"
            ? tierRaw
            : "benign";

        const li = createEl("li", "drift-item drift-item-" + tier);

        const header = createEl("div", "drift-item-header");
        header.appendChild(createEl("span", "drift-tool-name", event.tool_name || "unknown tool"));

        const badges = createEl("div", "drift-badges");
        badges.appendChild(createEl("span", "tier-badge tier-" + tier, tier));
        if (event.severity) {
          badges.appendChild(createEl("span", "tier-badge", String(event.severity)));
        }
        if (event.unversioned_mutation) {
          badges.appendChild(createEl("span", "mutation-badge", "Unversioned Mutation"));
        }
        header.appendChild(badges);
        li.appendChild(header);

        if (event.summary) {
          li.appendChild(createEl("p", "drift-summary", String(event.summary)));
        }

        const metaParts = [formatTimestamp(event.detected_at)];
        if (Array.isArray(event.rule_ids) && event.rule_ids.length > 0) {
          metaParts.push("Rules: " + event.rule_ids.join(", "));
        }
        li.appendChild(createEl("div", "drift-meta", metaParts.join(" · ")));

        if (event.added_text) {
          const code = createEl("code", "code-block", String(event.added_text));
          li.appendChild(code);
        }

        list.appendChild(li);
      }
      driftSection.appendChild(list);
    }

    els.drawerBody.appendChild(driftSection);
  }

  async function openTargetDetail(target, triggerEl) {
    const requestId = ++state.detailRequestSeq;
    openDrawerShell(
      target.display_name || target.canonical_id || "Target Details",
      target.canonical_id || "",
      triggerEl
    );

    if (!isSafeDetailPath(target.detail_path)) {
      renderDetailError("Refused to load target detail: invalid detail_path format.");
      return;
    }

    els.drawerBody.appendChild(createEl("p", "empty-note", "Loading target details…"));

    const detailUrl = state.feedBaseUrl + target.detail_path;
    try {
      const response = await fetch(detailUrl, { cache: "no-store" });
      if (requestId !== state.detailRequestSeq || els.drawer.hidden) {
        return;
      }
      if (!response.ok) {
        renderDetailError("Unable to load target detail (" + response.status + ").");
        return;
      }
      const detail = await response.json();
      if (requestId !== state.detailRequestSeq || els.drawer.hidden) {
        return;
      }
      if (!detail || typeof detail !== "object") {
        renderDetailError("Malformed target detail JSON.");
        return;
      }
      renderDetailContent(detail);
    } catch (_err) {
      if (requestId !== state.detailRequestSeq || els.drawer.hidden) {
        return;
      }
      renderDetailError("Failed to fetch target detail JSON.");
    }
  }

  function bindEvents() {
    els.searchInput.addEventListener("input", function (event) {
      state.search = event.target.value;
      renderTable();
    });

    els.kindFilter.addEventListener("change", function (event) {
      state.kind = event.target.value;
      renderTable();
    });

    els.gradePills.addEventListener("click", function (event) {
      const btn = event.target.closest("button[data-grade]");
      if (!btn) {
        return;
      }
      state.grade = btn.dataset.grade || "ALL";
      const allPills = els.gradePills.querySelectorAll("button[data-grade]");
      for (let i = 0; i < allPills.length; i += 1) {
        const active = allPills[i] === btn;
        allPills[i].classList.toggle("is-active", active);
        allPills[i].setAttribute("aria-pressed", active ? "true" : "false");
      }
      renderTable();
    });

    for (let i = 0; i < els.sortButtons.length; i += 1) {
      els.sortButtons[i].addEventListener("click", function () {
        const clickedKey = this.dataset.sort;
        if (!clickedKey) {
          return;
        }
        if (state.sortKey === clickedKey) {
          state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        } else {
          state.sortKey = clickedKey;
          state.sortDir =
            clickedKey === "score" ||
            clickedKey === "grade" ||
            clickedKey === "drift_count" ||
            clickedKey === "latest_snapshot_at"
              ? "desc"
              : "asc";
        }
        updateSortHeaders();
        renderTable();
      });
    }

    els.resetFiltersBtn.addEventListener("click", function () {
      state.search = "";
      state.kind = "all";
      state.grade = "ALL";
      els.searchInput.value = "";
      els.kindFilter.value = "all";
      const allPills = els.gradePills.querySelectorAll("button[data-grade]");
      for (let i = 0; i < allPills.length; i += 1) {
        const isAll = allPills[i].dataset.grade === "ALL";
        allPills[i].classList.toggle("is-active", isAll);
        allPills[i].setAttribute("aria-pressed", isAll ? "true" : "false");
      }
      renderTable();
    });

    els.drawerCloseBtn.addEventListener("click", closeDrawer);
    els.drawerBackdrop.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !els.drawer.hidden) {
        closeDrawer();
      }
    });
  }

  async function init() {
    bindEvents();
    updateSortHeaders();

    const dataSource = resolveSafeDataPath();
    if (!dataSource.ok) {
      els.feedUpdated.textContent = "Invalid data parameter";
      showStatusPanel("Invalid data feed path", dataSource.error, null, true);
      els.tableSection.hidden = true;
      return;
    }

    state.feedBaseUrl = dataSource.baseDir;

    try {
      const response = await fetch(dataSource.path, { cache: "no-store" });
      if (!response.ok) {
        els.feedUpdated.textContent = "Feed unavailable";
        showStatusPanel(
          "Registry data not found (" + response.status + ")",
          "Export the static registry JSON feed from your VetLock Observatory SQLite store, then reload this page:",
          "vetlock observatory export --out-dir apps/registry-web",
          false
        );
        els.tableSection.hidden = true;
        return;
      }

      const payload = await response.json();
      if (!payload || !Array.isArray(payload.targets)) {
        els.feedUpdated.textContent = "Malformed feed";
        showStatusPanel(
          "Malformed registry feed",
          "Expected an index.json object containing a 'targets' array. Re-generate the feed with:",
          "vetlock observatory export --out-dir apps/registry-web",
          true
        );
        els.tableSection.hidden = true;
        return;
      }

      hideStatusPanel();
      els.tableSection.hidden = false;
      state.targets = payload.targets.filter(function (item) {
        return item !== null && typeof item === "object";
      });

      els.feedUpdated.textContent = "Updated " + formatTimestamp(payload.generated_at);
      if (payload.schema_version !== undefined && payload.schema_version !== null) {
        let schemaText = "Schema v" + payload.schema_version;
        if (payload.scoring_version !== undefined && payload.scoring_version !== null) {
          schemaText += " · Scoring v" + payload.scoring_version;
        }
        els.feedSchema.textContent = schemaText;
        els.feedSchema.hidden = false;
      }

      updateKpis(state.targets);
      renderTable();
    } catch (_err) {
      els.feedUpdated.textContent = "Feed unavailable";
      showStatusPanel(
        "Unable to load registry feed",
        "Could not fetch " +
          dataSource.path +
          ". Export the registry feed and serve this directory over HTTP (for example, python -m http.server):",
        "vetlock observatory export --out-dir apps/registry-web",
        false
      );
      els.tableSection.hidden = true;
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
