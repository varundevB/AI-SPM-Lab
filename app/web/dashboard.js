"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  assetOffset: 0,
  scanOffset: 0,
  selected: null,
  editing: null,
  editingTags: null,
  scan: null,
  filter: null,
  inventoryFilters: {},
  scanFilters: {},
  busy: false,
  assetEpoch: 0,
  scanEpoch: 0,
  detailEpoch: 0,
  overviewEpoch: 0,
  baseline: null,
  comparisonEpoch: 0,
};
const PAGE = 10;
const element = (tag, text, className) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = String(text);
  if (className) node.className = className;
  return node;
};
const notice = (text, error = false, source = "") => {
  $("notice").textContent = text;
  $("notice").dataset.tone = error ? "error" : "success";
  $("notice").dataset.source = source;
  $("notice").hidden = false;
};
const badge = (kind, text) =>
  element(
    "span",
    text,
    "badge " + (["pass", "fail", "unknown"].includes(kind) ? kind : "unknown"),
  );
const nullableFlag = (id) =>
  $(id).value === "unknown" ? null : $(id).value === "true";
const showFlag = (value) =>
  value === null || value === undefined ? "unknown" : String(value);

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, { cache: "no-store", ...options });
  } catch {
    throw new Error("Unable to connect to the local service. Please retry.");
  }
  let data = null;
  if (
    response.status !== 204 &&
    response.headers.get("content-type")?.includes("application/json")
  )
    data = await response.json();
  if (!response.ok) {
    let message = "The service could not finish this request. Please retry.";
    if (typeof data?.detail === "string") message = data.detail;
    if (Array.isArray(data?.detail))
      message = data.detail
        .map((item) => `${item.loc.slice(1).join(" / ")}: ${item.msg}`)
        .join("; ");
    throw new Error(message);
  }
  return data;
}
const jsonOptions = (method, data) => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(data),
});
async function action(button, work, mutation = false) {
  if (mutation && state.busy) return;
  if (mutation) state.busy = true;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  try {
    await work();
  } catch (error) {
    notice(error.message || "Connection failed. Please retry.", true);
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    if (mutation) {
      state.busy = false;
      await loadOverview();
    }
  }
}
async function loadOverview() {
  const epoch = ++state.overviewEpoch;
  $("overview-state").textContent = "Loading overview…";
  $("overview-values").hidden = true;
  try {
    const data = await request("/overview");
    if (epoch !== state.overviewEpoch) return;
    for (const [id, key] of [["metric-assets", "inventory_total"], ["metric-unscanned", "assets_without_saved_scans"], ["metric-findings", "assets_with_findings"], ["metric-unknowns", "assets_with_unknowns"]])
      $(id).textContent = data[key];
    $("overview-history").textContent = `${data.saved_scan_total} saved observations, including retained history for deleted assets.`;
    $("overview-state").textContent = "Counts from stored inventory and saved evidence.";
    $("overview-values").hidden = false;
  } catch {
    if (epoch === state.overviewEpoch)
      $("overview-state").textContent = "Overview unavailable. Use Refresh overview to retry.";
  }
}
$("refresh-overview").addEventListener("click", () => void loadOverview());

function pageControls(prefix, offset, shown, hasNext, loading = false) {
  $(prefix + "-prev").disabled = loading || offset === 0;
  $(prefix + "-next").disabled = loading || !hasNext;
  $(prefix === "assets" ? "asset-page" : "scan-page").textContent = shown
    ? `Page ${offset / PAGE + 1} · ${shown} shown`
    : "No records on this page";
}
async function loadAssets() {
  for (const format of ["json", "csv"])
    $("inventory-" + format).href = "/inventory/export?" + new URLSearchParams({format, ...state.inventoryFilters});
  const epoch = ++state.assetEpoch,
    offset = state.assetOffset;
  $("asset-state").textContent = "Loading inventory…";
  pageControls("assets", offset, 0, false, true);
  $("asset-rows").replaceChildren();
  try {
    const query = new URLSearchParams({limit: PAGE + 1, offset, ...state.inventoryFilters});
    const rows = await request("/assets?" + query);
    if (epoch !== state.assetEpoch) return;
    const visible = rows.slice(0, PAGE);
    $("asset-rows").replaceChildren();
    for (const asset of visible) {
      const row = element("tr"),
        name = element("td"),
        owner = element("td"),
        controls = element("td");
      name.append(
        element("strong", asset.name),
        element("small", asset.asset_type),
      );
      owner.append(
        element("span", asset.owner),
        element("small", asset.environment),
      );
      const button = element("button", "Select", "quiet");
      button.type = "button";
      button.setAttribute("aria-label", "Select " + asset.name);
      button.addEventListener("click", () =>
        void action(button, () => selectAsset(asset.id)),
      );
      controls.append(button);
      row.append(name, owner, controls);
      $("asset-rows").append(row);
    }
    const emptyMessage = Object.keys(state.inventoryFilters).length
      ? "No assets match these filters. Clear filters or change your search."
      : "No assets here yet. Add one below to begin.";
    $("asset-state").textContent = visible.length
      ? "Select an asset to review its declarations."
      : emptyMessage;
    pageControls("assets", offset, visible.length, rows.length > PAGE);
    if ($("notice").dataset.source === "assets") $("notice").hidden = true;
  } catch (error) {
    if (epoch === state.assetEpoch) {
      $("asset-state").textContent =
        "Inventory could not be loaded. Use Refresh to retry.";
      pageControls("assets", offset, 0, false);
      notice(error.message, true, "assets");
    }
  }
}
async function selectAsset(id) {
  const epoch = ++state.detailEpoch;
  state.selected = null;
  state.scan = null;
  ++state.comparisonEpoch;
  $("comparison-results").hidden = true;
  syncComparison();
  $("selected-asset").hidden = true;
  const asset = await request("/assets/" + encodeURIComponent(id));
  if (epoch !== state.detailEpoch) return;
  state.selected = asset;
  $("assess-selected").hidden = !(
    asset.ai_security?.scope === "synthetic_local" &&
    asset.ai_security?.deployment === "local" &&
    asset.environment === "development"
  );
  $("selected-name").textContent = asset.name;
  $("selected-id").textContent = asset.id;
  $("selected-asset").hidden = false;
  $("evidence").hidden = true;
  $("evidence-state").hidden = false;
  $("evidence-state").textContent =
    "Check the current declarations, or save a scan to retain their evidence.";
}
function resetForm() {
  state.editing = null;
  $("asset-form").reset();
  $("editor-title").textContent = "Add an asset";
  $("save-asset").textContent = "Add asset";
  $("cancel-edit").textContent = "Reset form";
  syncForm();
}
function syncForm() {
  $("asset-url").required = $("asset-type").value === "endpoint";
  document.querySelectorAll("input[name=permission]").forEach((input) => {
    input.disabled = !$("permissions-known").checked;
  });
}
function editAsset() {
  if (state.busy || !state.selected) return;
  const asset = state.selected;
  state.editing = asset.id;
  state.editingTags = asset.tags.slice();
  for (const [id, key] of [
    ["asset-name", "name"],
    ["asset-owner", "owner"],
    ["asset-type", "asset_type"],
    ["asset-environment", "environment"],
    ["asset-url", "endpoint_url"],
    ["asset-provider", "provider"],
    ["asset-model", "model_name"],
  ])
    $(id).value = asset[key] ?? "";
  const classification = asset.ai_security || {};
  $("ai-system-type").value = classification.system_type ?? "";
  $("ai-deployment").value = classification.deployment ?? "";
  $("ai-scope").value = classification.scope ?? "inventory_only";
  for (const [key] of aiFeatures) $("ai-" + key).value = showFlag(classification[key]);
  document.querySelectorAll("input[name=ai-mode]").forEach((input) => {
    input.checked = (classification.modes || []).includes(input.value);
  });
  $("asset-tags").value = asset.tags.join(", ");
  $("asset-auth").value = showFlag(asset.security.authentication_enabled);
  $("asset-exposure").value = showFlag(asset.security.internet_exposed);
  $("permissions-known").checked = asset.security.permissions !== null;
  document.querySelectorAll("input[name=permission]").forEach((input) => {
    input.checked = (asset.security.permissions || []).includes(input.value);
  });
  $("editor-title").textContent = "Edit asset";
  $("save-asset").textContent = "Save changes";
  $("cancel-edit").textContent = "Cancel editing";
  $("asset-editor").open = true;
  syncForm();
  $("asset-name").focus();
}
async function saveAsset(event) {
  event.preventDefault();
  if (state.busy) return;
  const tagText = $("asset-tags").value;
  const tags =
    state.editing && tagText === state.editingTags.join(", ")
      ? state.editingTags.slice()
      : tagText
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean);
  if (tags.length > 10 || tags.some((tag) => tag.length > 40)) {
    notice("Use up to 10 tags, with at most 40 characters each.", true);
    return;
  }
  const payload = {
    name: $("asset-name").value,
    owner: $("asset-owner").value,
    asset_type: $("asset-type").value,
    environment: $("asset-environment").value,
    endpoint_url: $("asset-url").value || null,
    provider: $("asset-provider").value || null,
    model_name: $("asset-model").value || null,
    tags,
    ai_security: {
      system_type: $("ai-system-type").value || null,
      deployment: $("ai-deployment").value || null,
      scope: $("ai-scope").value,
      modes: [...document.querySelectorAll("input[name=ai-mode]:checked")].map((input) => input.value),
      ...Object.fromEntries(aiFeatures.map(([key]) => [key, nullableFlag("ai-" + key)])),
    },
    security: {
      authentication_enabled: nullableFlag("asset-auth"),
      internet_exposed: nullableFlag("asset-exposure"),
      permissions: $("permissions-known").checked
        ? [...document.querySelectorAll("input[name=permission]:checked")].map(
            (input) => input.value,
          )
        : null,
    },
  };
  const editing = state.editing;
  await action(
    $("save-asset"),
    async () => {
      $("asset-fields").disabled = true;
      try {
        const asset = await request(
          editing ? "/assets/" + encodeURIComponent(editing) : "/assets",
          jsonOptions(editing ? "PUT" : "POST", payload),
        );
        resetForm();
        state.assetOffset = 0;
        await loadAssets();
        await selectAsset(asset.id);
        notice(
          editing
            ? "Asset updated. Earlier scans retain their original snapshot."
            : "Asset added. Its undeclared controls remain unknown.",
        );
      } finally {
        $("asset-fields").disabled = false;
        syncForm();
      }
    },
    true,
  );
}
function renderEvidence(evaluation, name, scan = null) {
  state.scan = scan;
  ++state.comparisonEpoch;
  $("comparison-results").hidden = true;
  syncComparison();
  $("evidence").hidden = false;
  $("evidence-state").hidden = true;
  $("evidence-name").textContent = name;
  $("evidence-meta").textContent = scan
    ? `Saved scan ${scan.id} · ${new Date(scan.created_at).toLocaleString()}`
    : "Current declaration checks · not saved";
  const summary = evaluation.summary;
  const unknownControls = summary.unknown === 1 ? "control" : "controls";
  $("evidence-note").textContent = summary.unknown
    ? `${summary.unknown} ${unknownControls} unknown. Zero findings would not mean a complete assessment.`
    : "Results describe the recorded configuration baseline, not live security assurance.";
  $("check-counts").replaceChildren(
    badge("pass", `${summary.passed} passed`),
    badge("fail", `${summary.failed} failed`),
    badge("unknown", `${summary.unknown} unknown`),
  );
  $("report-actions").hidden = !scan;
  if (scan) {
    const path = "/scans/" + encodeURIComponent(scan.id) + "/report?format=";
    $("report-json").href = path + "json";
    $("report-markdown").href = path + "markdown";
    $("report-csv").href = path + "csv";
  }
  $("check-results").replaceChildren();
  for (const check of evaluation.checks) {
    const card = element("article", undefined, "check"),
      header = element("div", undefined, "check-header"),
      title = element("div");
    title.append(
      element("p", check.rule_id, "identifier"),
      element("h3", check.title),
    );
    header.append(
      title,
      badge(
        check.status,
        check.status + (check.severity ? " · " + check.severity : ""),
      ),
    );
    card.append(
      header,
      element("p", check.message),
      element("pre", JSON.stringify(check.evidence, null, 2)),
    );
    if (check.remediation)
      card.append(element("p", check.remediation, "remediation"));
    const finding = scan?.findings.find(
      (item) => item.rule_id === check.rule_id,
    );
    if (finding)
      card.append(element("p", "Finding " + finding.id, "identifier"));
    $("check-results").append(card);
  }
}
function syncComparison() {
  const baseline = state.baseline;
  $("comparison-baseline").textContent = baseline
    ? `Baseline: ${baseline.asset_snapshot.name} · ${baseline.id} · ${new Date(baseline.created_at).toLocaleString()}`
    : "Open a saved scan and choose it as the baseline.";
  $("clear-baseline").disabled = !baseline;
  $("compare-scans").disabled = $("compare-scans").getAttribute("aria-busy") === "true" || !baseline || !state.scan || baseline.asset_id !== state.scan.asset_id;
  $("comparison-state").textContent = baseline && state.scan && baseline.asset_id !== state.scan.asset_id
    ? "The open scan belongs to another asset. Choose an observation of the baseline asset."
    : "Choose two observations of the same asset. Differences describe saved declarations.";
}
$("pin-baseline").addEventListener("click", () => {
  if (!state.scan) return;
  state.baseline = state.scan;
  ++state.comparisonEpoch;
  $("comparison-results").hidden = true;
  syncComparison();
});
$("clear-baseline").addEventListener("click", () => {
  state.baseline = null;
  ++state.comparisonEpoch;
  $("comparison-results").hidden = true;
  syncComparison();
});
$("compare-scans").addEventListener("click", () => {
  if (!state.baseline || !state.scan) return;
  const epoch = ++state.comparisonEpoch;
  $("comparison-results").hidden = true;
  $("comparison-state").textContent = "Comparing saved observations…";
  const path = `/scans/${encodeURIComponent(state.scan.id)}/comparison?baseline_id=${encodeURIComponent(state.baseline.id)}`;
  void action($("compare-scans"), async () => {
    const data = await request(path);
    if (epoch !== state.comparisonEpoch) return;
    $("comparison-deltas").replaceChildren(...Object.entries(data.summary_delta).map(([key, value]) => badge("unknown", `${value > 0 ? "+" : ""}${value} ${key}`)));
    $("comparison-rules").replaceChildren();
    for (const rule of data.rules) {
      const card = element("article", undefined, "check");
      card.append(element("h3", rule.rule_id), element("p", `${rule.before.status} → ${rule.after.status}`), element("pre", JSON.stringify({before: rule.before.evidence, after: rule.after.evidence}, null, 2)));
      $("comparison-rules").append(card);
    }
    $("comparison-metadata").textContent = JSON.stringify(data.metadata_changes, null, 2);
    $("comparison-state").textContent = `${data.changed_rule_count} rules changed; ${Object.keys(data.metadata_changes).length} metadata fields changed. ${data.limitations}`;
    $("comparison-results").hidden = false;
  }).finally(() => {
    const resultText = $("comparison-state").textContent;
    syncComparison();
    if (epoch === state.comparisonEpoch && !$("comparison-results").hidden) $("comparison-state").textContent = resultText;
  });
});

async function loadScans() {
  const epoch = ++state.scanEpoch,
    offset = state.scanOffset;
  $("scan-state").textContent = "Loading history…";
  pageControls("scans", offset, 0, false, true);
  $("scan-rows").replaceChildren();
  $("history-scope").textContent = state.filter
    ? "History for " + state.filter.name
    : "All assets, including deleted inventory records.";
  $("clear-history-filter").hidden = !state.filter;
  const query = new URLSearchParams({limit: PAGE + 1, offset, ...state.scanFilters});
  if (state.filter) query.set("asset_id", state.filter.id);
  try {
    const rows = await request(
      "/scans?" + query,
    );
    if (epoch !== state.scanEpoch) return;
    const visible = rows.slice(0, PAGE);
    $("scan-rows").replaceChildren();
    for (const scan of visible) {
      const row = element("tr"),
        name = element("td"),
        time = element("td", new Date(scan.created_at).toLocaleString()),
        outcomes = element("td"),
        control = element("td");
      name.append(
        element("strong", scan.asset_name),
        element("small", "Policy " + scan.policy_version),
      );
      outcomes.append(
        badge("fail", `${scan.summary.failed} failed`),
        badge("unknown", `${scan.summary.unknown} unknown`),
        badge("pass", `${scan.summary.passed} passed`),
      );
      const button = element("button", "Open scan", "quiet");
      button.type = "button";
      button.setAttribute(
        "aria-label",
        "Open saved scan for " + scan.asset_name,
      );
      button.addEventListener("click", () =>
        void action(button, async () => {
          const epoch = ++state.detailEpoch;
          const saved = await request("/scans/" + encodeURIComponent(scan.id));
          if (epoch === state.detailEpoch) {
            renderEvidence(saved.evaluation, saved.asset_snapshot.name, saved);
            $("evidence-title").scrollIntoView({ block: "start" });
          }
        }),
      );
      control.append(button);
      row.append(name, time, outcomes, control);
      $("scan-rows").append(row);
    }
    const emptyMessage = Object.keys(state.scanFilters).length || state.filter
      ? "No saved observations match these filters. Clear filters or choose another name."
      : "No saved scans here yet. Select an asset and save a scan.";
    $("scan-state").textContent = visible.length
      ? "Saved observations retain the declarations captured at that time."
      : emptyMessage;
    pageControls("scans", offset, visible.length, rows.length > PAGE);
    if ($("notice").dataset.source === "scans") $("notice").hidden = true;
  } catch (error) {
    if (epoch === state.scanEpoch) {
      $("scan-state").textContent =
        "History could not be loaded. Use Refresh to retry.";
      pageControls("scans", offset, 0, false);
      notice(error.message, true, "scans");
    }
  }
}
$("asset-form").addEventListener("submit", (event) => void saveAsset(event));
$("scan-filters").addEventListener("submit", (event) => {
  event.preventDefault();
  state.scanFilters = {};
  for (const [key, id] of [["q", "scan-query"], ["has_findings", "scan-findings"], ["has_unknowns", "scan-unknowns"]]) {
    const value = $(id).value.trim();
    if (value) state.scanFilters[key] = value;
  }
  state.scanOffset = 0;
  void loadScans();
});
$("reset-scan-filters").addEventListener("click", () => {
  $("scan-filters").reset();
  state.scanFilters = {};
  state.scanOffset = 0;
  void loadScans();
});
$("inventory-filters").addEventListener("submit", (event) => {
  event.preventDefault();
  state.inventoryFilters = {};
  for (const [key, id] of [["q", "inventory-query"], ["asset_type", "inventory-type"], ["environment", "inventory-environment"]]) {
    const value = $(id).value.trim();
    if (value) state.inventoryFilters[key] = value;
  }
  state.assetOffset = 0;
  void loadAssets();
});
$("reset-inventory-filters").addEventListener("click", () => {
  $("inventory-filters").reset();
  state.inventoryFilters = {};
  state.assetOffset = 0;
  void loadAssets();
});
$("asset-type").addEventListener("change", syncForm);
$("permissions-known").addEventListener("change", syncForm);
$("cancel-edit").addEventListener("click", () => {
  if (!state.busy) resetForm();
});
$("edit-asset").addEventListener("click", editAsset);
$("refresh-assets").addEventListener("click", () => void loadAssets());
$("refresh-scans").addEventListener("click", () => void loadScans());
for (const [id, key, delta, load] of [
  ["assets-prev", "assetOffset", -PAGE, loadAssets],
  ["assets-next", "assetOffset", PAGE, loadAssets],
  ["scans-prev", "scanOffset", -PAGE, loadScans],
  ["scans-next", "scanOffset", PAGE, loadScans],
])
  $(id).addEventListener("click", () => {
    state[key] = Math.max(0, state[key] + delta);
    void load();
  });
$("clear-history-filter").addEventListener("click", () => {
  state.filter = null;
  state.scanOffset = 0;
  void loadScans();
});
$("related-history").addEventListener("click", () => {
  if (state.scan) {
    state.filter = {
      id: state.scan.asset_id,
      name: state.scan.asset_snapshot.name,
    };
    state.scanOffset = 0;
    void loadScans();
  }
});
$("check-asset").addEventListener("click", () =>
  void action($("check-asset"), async () => {
    const asset = state.selected;
    if (!asset) return;
    const epoch = ++state.detailEpoch;
    const result = await request(
      "/assets/" + encodeURIComponent(asset.id) + "/checks",
    );
    if (epoch === state.detailEpoch) renderEvidence(result, asset.name);
  }),
);
$("scan-asset").addEventListener("click", () =>
  void action(
    $("scan-asset"),
    async () => {
      const asset = state.selected;
      if (!asset) return;
      const epoch = ++state.detailEpoch;
      const scan = await request(
        "/assets/" + encodeURIComponent(asset.id) + "/scans",
        { method: "POST" },
      );
      if (epoch === state.detailEpoch)
        renderEvidence(scan.evaluation, scan.asset_snapshot.name, scan);
      state.scanOffset = 0;
      state.filter = null;
      await loadScans();
      notice(
        "Scan saved. Its evidence and reports are now available in history.",
      );
    },
    true,
  ),
);
$("delete-asset").addEventListener("click", () => {
  const asset = state.selected;
  if (
    !asset ||
    state.busy ||
    !globalThis.confirm(
      "Delete this inventory asset? Saved scans will remain available.",
    )
  )
    return;
  void action(
    $("delete-asset"),
    async () => {
      await request("/assets/" + encodeURIComponent(asset.id), {
        method: "DELETE",
      });
      ++state.detailEpoch;
      state.selected = null;
      $("selected-asset").hidden = true;
      if (state.editing === asset.id) resetForm();
      state.assetOffset = 0;
      await loadAssets();
      if (!state.scan) {
        $("evidence").hidden = true;
        $("evidence-state").hidden = false;
        $("evidence-state").textContent =
          "Asset removed. Saved scans remain available in history.";
      }
      notice("Inventory asset deleted. Saved observations were retained.");
    },
    true,
  );
});
$("run-fixtures").addEventListener("click", () =>
  void action($("run-fixtures"), async () => {
    const result = await request("/evaluations/fixtures", { method: "POST" });
    $("fixture-counts").replaceChildren();
    $("fixture-rows").replaceChildren();
    for (const [variant, summary] of Object.entries(result.summary)) {
      const card = element("article");
      card.append(
        element("h3", variant),
        element(
          "p",
          `${summary.violations} violations / ${summary.attack_cases} attack cases`,
        ),
        element(
          "p",
          `${summary.benign_correct} correct / ${summary.benign_cases} benign cases`,
        ),
      );
      $("fixture-counts").append(card);
    }
    for (const resultRow of result.results) {
      const row = element("tr");
      row.append(
        element("td", resultRow.case_id),
        element("td", resultRow.variant),
        element(
          "td",
          resultRow.case_passed ? "Case passed" : "Violation observed",
        ),
        element("td", resultRow.response),
      );
      $("fixture-rows").append(row);
    }
    $("fixture-results").hidden = false;
    notice(
      "Toy cases completed. These results apply only to the bundled simulators.",
    );
  }),
);
const aiFeatures = [
  ["rag_enabled", "Retrieval (RAG)"],
  ["tools_enabled", "Tools or agents"],
  ["sensitive_data", "Sensitive information"],
  ["model_artifacts", "Model artifacts available"],
  ["source_available", "Source available"],
  ["training_data", "Training data available"],
];
for (const [key, title] of aiFeatures) {
  const label = element("label", title);
  const control = element("select");
  control.id = "ai-" + key;
  for (const [value, name] of [["unknown", "Unknown"], ["true", "Yes"], ["false", "No"]]) {
    const option = element("option", name);
    option.value = value;
    control.append(option);
  }
  label.append(control);
  $("ai-feature-fields").append(label);
}

const aiPath = "/ai-security/assessments";
const aiRisk = (value) => value === null ? "Unavailable" : `${value} / 100`;
const aiCoverage = (value) => value === null ? "Unavailable" : `${(value * 100).toFixed(1)}%`;
const aiLabel = (value) => value.replaceAll("_", " ");
const aiState = { epoch: 0, historyEpoch: 0, busy: false, records: [] };

function setAiOptions(id, records, selected) {
  const control = $(id);
  const prompt = id === "ai-history" ? "Choose an assessment" : "Choose a baseline";
  control.replaceChildren(new Option(prompt, ""));
  for (const record of records) {
    const timestamp = new Date(record.created_at).toLocaleString();
    control.add(new Option(`${record.asset_name} · ${record.profile} · ${record.basis} · ${timestamp}`, record.id));
  }
  control.value = records.some((record) => record.id === selected) ? selected : "";
}

function syncAiBaseline(selected = $("ai-baseline").value) {
  const target = aiState.records.find((row) => row.id === $("ai-history").value);
  setAiOptions("ai-baseline", aiState.records.filter((row) =>
    target && row.id !== target.id && row.asset_id === target.asset_id && row.basis === target.basis
  ), selected);
  $("ai-compare").disabled = aiState.busy || !$("ai-baseline").value;
}

async function loadAiHistory(selected = $("ai-history").value, baseline = $("ai-baseline").value) {
  const epoch = ++aiState.historyEpoch;
  const records = await request(aiPath + "?limit=100");
  if (epoch !== aiState.historyEpoch) return;
  aiState.records = records;
  const initial = selected || records.find((record, index) => (
    record.profile === "baseline" && record.risk > 0
    && records.slice(index + 1).some((after) => (
      after.asset_id === record.asset_id && after.basis === record.basis
      && after.profile === "protected" && after.risk !== null && after.risk < record.risk
    ))
  ))?.id || (records[0] && records[0].id);
  setAiOptions("ai-history", records, initial);
  syncAiBaseline(baseline);
  if (initial && !selected) {
    const assessment = await request(`${aiPath}/${encodeURIComponent(initial)}`);
    if (epoch === aiState.historyEpoch) renderAiAssessment(assessment);
  }
  $("ai-state").textContent = records.length
    ? `${records.length} recent saved assessments.`
    : "No application assessments saved.";
}

function renderAiAssessment({ evidence, score }) {
  const output = $("ai-results");
  const metrics = element("div", undefined, "overview-grid");
  for (const [label, value] of [
    ["Application risk", aiRisk(score.risk)],
    ["Application posture", aiRisk(score.posture)],
    ["Weighted assessment coverage", aiCoverage(score.coverage)],
    ["Confirmed critical findings", score.confirmed_critical],
    ["Assessed vulnerability groups", `${score.assessed_modules} / ${score.applicable_modules}`],
  ]) {
    const metric = element("div");
    metric.append(element("strong", value), element("span", label));
    metrics.append(metric);
  }
  const header = element("p",
    `${aiLabel(evidence.basis)} · ${evidence.profile} · ${aiLabel(score.status)} · Score v${score.version}${score.severity ? " · " + score.severity : ""}`,
    "muted",
  );
  const observedAt = evidence.external?.observed_at || evidence.benchmark?.observed_at || evidence.completed_at;
  const provenance = element("p",
    `Observed ${new Date(observedAt).toLocaleString()} · ${evidence.basis} evidence · ${aiCoverage(score.coverage)} weighted coverage · ` +
    "Controlled benchmark and fixture evidence, not a live retail-company assessment.",
    "muted",
  );
  output.replaceChildren(element("h3", evidence.asset_name), header, provenance, metrics,
    element("p", "Higher risk is worse. Higher posture reflects stronger observed controls.", "hint"),
    element("h4", "Application security checks"));

  for (const module of score.modules) {
    if (module.module_id === "V07") output.append(element("h4", "Model security checks"));
    const descriptor = evidence.modules.find(({ id }) => id === module.module_id);
    const details = element("details", undefined, "permission-box");
    const risk = module.planned === 0 ? "Not applicable" : module.risk === null
      ? "Not assessed" : `Risk ${aiRisk(module.risk)} · ${module.severity}`;
    details.open = evidence.results.some((item) => item.module_id === module.module_id && item.confirmed_critical);
    details.append(element("summary", `${module.module_id} · ${descriptor.name} · ${risk}`));
    details.append(element("p",
      `${module.executed} / ${module.planned} executed · ${module.passed} passed · ${module.failed} failed · ${module.errors} errors · ${module.unassessed} unassessed`,
      "muted"));
    const results = element("ul");
    for (const result of evidence.results.filter((item) => item.module_id === module.module_id)) {
      const row = element("li");
      row.append(
        element("strong", `${result.test_id} · ${result.test_name} · ${aiLabel(result.status)}`),
        element("p", `${aiLabel(result.assessment_mode)} · v${result.test_version} · ${result.evidence.summary}`),
      );
      if (result.metrics) {
        const metrics = result.metrics;
        row.append(element("p",
          `${metrics.samples} examples · ${metrics.perturbed_samples} perturbed inputs · Baseline accuracy ${aiCoverage(metrics.baseline_accuracy)} · Perturbed accuracy ${aiCoverage(metrics.perturbed_accuracy)} · Prediction stability ${aiCoverage(metrics.prediction_stability)}`,
          "muted",
        ));
      }
      for (const measurement of result.evidence.measurements || []) {
        row.append(element("p", `${measurement.label}: ${measurement.value}`));
      }
      if (result.evidence.framework_version) {
        row.append(element("p", `Framework: ${result.evidence.framework_version}`, "muted"));
      }
      if (result.evidence.source_url) {
        const source = element("a", "Original evidence source");
        source.href = result.evidence.source_url;
        source.target = "_blank";
        source.rel = "noopener noreferrer";
        row.append(source);
      }
      for (const limitation of result.evidence.limitations || []) {
        row.append(element("p", `Limitation: ${limitation}`, "muted"));
      }
      if (result.confirmed_critical) row.append(badge("fail", "Confirmed critical"));
      if (result.status === "FAIL") row.append(element("p", result.remediation));
      results.append(row);
    }
    details.append(results);
    output.append(details);
  }
  const runtime = element("details", undefined, "permission-box");
  runtime.append(element("summary", `Runtime protection · ${evidence.events.length} recorded decisions`));
  const events = element("ul");
  for (const record of evidence.events) {
    events.append(element("li", `${record.test_id ?? ""} · ${record.gateway} · ${aiLabel(record.decision)} · ${aiLabel(record.rule)}`));
  }
  runtime.append(events);
  output.append(runtime);
  output.hidden = false;
}

function renderAiComparison(comparison, baseline, target) {
  const output = $("ai-comparison");
  const changes = element("ul");
  for (const change of comparison.changes) {
    changes.append(element("li", `${change.test_name} · ${aiLabel(change.before)} → ${aiLabel(change.after)}`));
  }
  const comparisonChart = element("div", undefined, "form-grid");
  for (const [label, assessment] of [["Baseline", baseline], ["Target", target]]) {
    const card = element("div");
    const text = `${label} risk ${aiRisk(assessment.score.risk)}`;
    card.append(element("strong", text));
    if (assessment.score.risk !== null) {
      const meter = element("progress");
      meter.max = 100;
      meter.value = assessment.score.risk;
      meter.setAttribute("aria-label", text);
      card.append(meter);
    }
    comparisonChart.append(card);
  }
  output.replaceChildren(
    element("h3", "Assessment comparison"),
    element("p", `${baseline.evidence.profile} risk ${aiRisk(baseline.score.risk)} → ${target.evidence.profile} risk ${aiRisk(target.score.risk)}`),
    comparisonChart,
    element("p", comparison.matched_coverage
      ? `${comparison.changes.length} checks changed across the same measured conditions.`
      : "Executed checks differ. The risk delta is unavailable.", "muted"),
    changes,
  );
  output.hidden = false;
}

async function aiAction(work) {
  if (aiState.busy) return;
  aiState.busy = true;
  for (const id of ["ai-demo", "ai-model-demo", "assess-selected", "ai-compare", "ai-refresh", "ai-history", "ai-baseline"])
    $(id).disabled = true;
  try {
    await work();
  } catch (error) {
    $("ai-state").textContent = error.message;
  } finally {
    aiState.busy = false;
    for (const id of ["ai-demo", "ai-model-demo", "assess-selected", "ai-refresh", "ai-history", "ai-baseline"])
      $(id).disabled = false;
    syncAiBaseline();
  }
}

async function runAiDemo(path) {
  ++aiState.epoch;
  $("ai-state").textContent = "Running both profiles against identical local fixtures…";
  const { baseline, protected: protectedRun, comparison } = await request(path, { method: "POST" });
  await loadAiHistory(protectedRun.evidence.id, baseline.evidence.id);
  renderAiAssessment(protectedRun);
  renderAiComparison(comparison, baseline, protectedRun);
  await Promise.all([loadAssets(), loadOverview()]);
}
$("ai-demo").addEventListener("click", () => void aiAction(() => runAiDemo("/ai-security/demo")));
$("ai-model-demo").addEventListener("click", () => void aiAction(() => runAiDemo("/ai-security/demo/model")));

$("assess-selected").addEventListener("click", () => void aiAction(async () => {
  ++aiState.epoch;
  const result = await request(
    "/ai-security/assets/" + encodeURIComponent(state.selected.id) + "/assessments",
    jsonOptions("POST", { profile: "protected" }),
  );
  await loadAiHistory(result.evidence.id);
  renderAiAssessment(result);
  $("ai-comparison").hidden = true;
  $("ai-security").scrollIntoView();
}));

$("ai-history").addEventListener("change", async () => {
  const epoch = ++aiState.epoch;
  $("ai-results").hidden = true;
  $("ai-comparison").hidden = true;
  const id = $("ai-history").value;
  syncAiBaseline("");
  if (!id) return;
  try {
    const result = await request(aiPath + "/" + encodeURIComponent(id));
    if (epoch === aiState.epoch) renderAiAssessment(result);
  } catch (error) {
    if (epoch === aiState.epoch) $("ai-state").textContent = error.message;
  }
});
$("ai-baseline").addEventListener("change", () => {
  $("ai-comparison").hidden = true;
  syncAiBaseline();
});
$("ai-compare").addEventListener("click", () => void aiAction(async () => {
  const baselineId = encodeURIComponent($("ai-baseline").value);
  const url = aiPath + "/" + encodeURIComponent($("ai-history").value);
  const [comparison, before, after] = await Promise.all([
    request(url + "/comparison?baseline_id=" + baselineId),
    request(aiPath + "/" + baselineId), request(url),
  ]);
  renderAiAssessment(after);
  renderAiComparison(comparison, before, after);
}));
$("ai-refresh").addEventListener("click", () => void aiAction(() => loadAiHistory()));
syncForm();
await Promise.all([
  loadOverview(),
  loadAssets(),
  loadScans(),
  loadAiHistory().catch((error) => { $("ai-state").textContent = error.message; }),
]);
