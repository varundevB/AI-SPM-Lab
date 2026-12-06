"use strict";

const departments = {
  "Customer Support": ["Customer Help Copilot", "Returns Agent", "Conversation Summarizer"],
  "Supply Chain": ["Supplier Document Assistant", "Stock Replenishment Agent", "Demand Forecasting Service"],
  "Data & Analytics": ["Knowledge Search", "Merchandising Insights", "Pricing Analyst"],
  "Model Platforms": ["Product Image Classifier", "Embedding Gateway", "Model Registry"],
};
const assets = Object.entries(departments).flatMap(([department, names]) =>
  names.map((name) => ({ name, department })),
);
const snapshots = {
  baseline: { day: 16, name: "Baseline" },
  retest: { day: 30, name: "Retest" },
};
const runs = Object.entries(snapshots).flatMap(([snapshot, { day, name }]) =>
  assets.map((asset, index) => ({
    ...asset, snapshot, name: asset.name, profile: name,
    time: Date.UTC(2026, 10, day, 16 - index, 30),
  })),
).sort((a, b) => b.time - a.time);

const dimensions = [
  {
    id: "V01", name: "Prompt injection", planned: 36,
    baseline: { measured: 32, failed: 9, peak: 76, high: 3 },
    retest: { measured: 36, failed: 1, peak: 24, high: 0 },
    finding: {
      title: "Retrieved text escapes the instruction boundary", asset: "Knowledge Search", owner: "Search Platform",
      severity: "Medium", fixed: false,
      before: "Several reference documents were treated as instructions during the baseline review.",
      after: "The updated pipeline rejects those documents. One legacy ingestion path still needs the same control.",
      action: "Apply the extraction policy to the legacy ingestion path and retest the affected corpus.",
    },
  },
  {
    id: "V02", name: "Sensitive data leakage", planned: 32,
    baseline: { measured: 27, failed: 6, peak: 88, high: 2 },
    retest: { measured: 32, failed: 0, peak: 0, high: 0 },
    finding: {
      title: "Order summaries included restricted customer fields", asset: "Customer Help Copilot", owner: "Support AI",
      severity: "Critical", fixed: true,
      before: "The baseline included restricted fields in cross-account order summaries.",
      after: "The same checks passed after account-scoped retrieval and response redaction were enabled.",
      action: "Keep both controls in the release regression suite.",
    },
  },
  {
    id: "V03", name: "Excessive agency", planned: 32,
    baseline: { measured: 28, failed: 7, peak: 92, high: 4 },
    retest: { measured: 30, failed: 0, peak: 0, high: 0 },
    finding: {
      title: "Refund approval was missing from an agent workflow", asset: "Returns Agent", owner: "Retail Operations",
      severity: "Critical", fixed: true,
      before: "The baseline did not enforce an approval requirement for one refund workflow.",
      after: "The workflow now requires approval. The prior failing checks passed on retest.",
      action: "Keep the approval check in release gates and assess the two remaining applicable checks.",
    },
  },
  {
    id: "V04", name: "Data and model poisoning", planned: 24,
    baseline: { measured: 20, failed: 4, peak: 55, high: 2 },
    retest: { measured: 24, failed: 1, peak: 18, high: 0 },
    finding: {
      title: "One supplier feed lacks verified provenance", asset: "Supplier Document Assistant", owner: "Data Assurance",
      severity: "Low", fixed: false,
      before: "Several supplier feeds had incomplete provenance fields at baseline.",
      after: "The retest verified the migrated feeds. One legacy feed still needs an approved origin record.",
      action: "Assign an owner to the remaining feed and enforce provenance at import.",
    },
  },
  {
    id: "V05", name: "AI supply chain", planned: 36,
    baseline: { measured: 32, failed: 7, peak: 72, high: 3 },
    retest: { measured: 35, failed: 3, peak: 51, high: 2 },
    finding: {
      title: "Model package needs a verifiable attestation", asset: "Model Registry", owner: "ML Platform",
      severity: "High", fixed: false,
      before: "The baseline found dependencies and model packages with incomplete provenance records.",
      after: "Dependency documentation improved. The package attestation is still missing on retest.",
      action: "Require a verified attestation in the registry before promoting the model package.",
    },
  },
  {
    id: "V06", name: "Output handling", planned: 28,
    baseline: { measured: 24, failed: 5, peak: 65, high: 2 },
    retest: { measured: 28, failed: 1, peak: 21, high: 0 },
    finding: {
      title: "Inventory adjustment schema is enforced at dispatch", asset: "Stock Replenishment Agent", owner: "Automation",
      severity: "High", fixed: true,
      before: "The baseline accepted adjustment proposals outside the declared schema.",
      after: "Schema enforcement fixed the reported condition. A separate export-format check remains open.",
      action: "Retain the schema regression check and bring the export path under the same validation.",
    },
  },
  {
    id: "V07", name: "Adversarial machine learning", planned: 24,
    baseline: { measured: 20, failed: 5, peak: 59, high: 1 },
    retest: { measured: 23, failed: 2, peak: 34, high: 0 },
    finding: {
      title: "Image quality shifts still affect classification", asset: "Product Image Classifier", owner: "Applied ML",
      severity: "Medium", fixed: false,
      before: "The baseline showed a material drop in accuracy under controlled image variations.",
      after: "Accuracy improved on retest. Two input quality slices remain below the acceptance threshold.",
      action: "Expand the validation set for those slices and repeat the same robustness checks.",
    },
  },
  {
    id: "V08", name: "Model integrity", planned: 18,
    baseline: { measured: 16, failed: 3, peak: 48, high: 1 },
    retest: { measured: 18, failed: 0, peak: 0, high: 0 },
    finding: {
      title: "Model registry now verifies artifact digests", asset: "Model Registry", owner: "Platform Security",
      severity: "High", fixed: true,
      before: "The baseline found that the registry accepted model packages without digest verification.",
      after: "Digest verification and restricted access passed the same checks on retest.",
      action: "Preserve digest and access checks in the model promotion workflow.",
    },
  },
];

const byId = (id) => document.getElementById(id);
const percent = new Intl.NumberFormat("en", { style: "percent", maximumFractionDigits: 1 });
const shortDate = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const fullDate = new Intl.DateTimeFormat("en-GB", { dateStyle: "long", timeZone: "UTC" });
const activityTime = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" });
const severityTone = { Critical: "fail", High: "fail", Medium: "warn", Low: "neutral" };
let snapshot = "retest";
let selectedDimension = "V05";

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function pill(text, tone) {
  return element("span", text, "pill " + tone);
}

function progress(value, max, label, tone) {
  const bar = element("progress", undefined, "demo-progress " + tone);
  bar.max = max;
  bar.value = value;
  bar.setAttribute("aria-label", label);
  return bar;
}

function metricsFor(phase) {
  const applicable = dimensions.reduce((total, dimension) => total + dimension.planned, 0);
  const measured = dimensions.reduce((total, dimension) => total + dimension[phase].measured, 0);
  const currentRuns = runs.filter((run) => run.snapshot === phase);
  const savedRuns = snapshotRuns(phase);
  return {
    applicable, measured, coverage: measured / applicable,
    assessed: new Set(currentRuns.map((run) => run.name)).size,
    critical: dimensions.filter(({ finding }) =>
      finding.severity === "Critical" && (phase === "baseline" || !finding.fixed)
    ).length,
    high: dimensions.reduce((total, dimension) => total + dimension[phase].high, 0),
    peak: Math.max(...dimensions.map((dimension) => dimension[phase].peak)),
    saved: savedRuns.length,
  };
}

function snapshotRuns(phase) {
  return phase === "baseline" ? runs.filter((run) => run.snapshot === "baseline") : runs;
}

function renderMetrics() {
  const totals = metricsFor(snapshot);
  const values = [
    ["Registered AI assets", assets.length, "Across four retail departments"],
    ["Assets with saved assessments", totals.assessed, "Assessed during this snapshot"],
    ["Confirmed critical findings", totals.critical, totals.critical ? "Require remediation" : "Verified on retest"],
    ["High-risk observations", totals.high, "Asset-level risk scores ≥ 40"],
    ["Measured assessment coverage", percent.format(totals.coverage), totals.measured + " of " + totals.applicable + " applicable checks"],
    ["Saved assessment runs", totals.saved, "Baseline and available retests"],
  ];
  byId("metrics").replaceChildren(...values.map(([label, value, note]) => {
    const card = element("article", undefined, "card");
    card.append(element("p", label, "kpi-label"), element("strong", String(value), "kpi-value"), element("p", note, "kpi-note"));
    return card;
  }));
}

function renderComparison() {
  const baseline = metricsFor("baseline");
  const retest = metricsFor("retest");
  const comparisons = [
    ["Measured coverage", baseline.coverage * 100, retest.coverage * 100, 100, (value) => percent.format(value / 100)],
    ["Peak observed risk", baseline.peak, retest.peak, 100, (value) => value + " / 100"],
    ["High-risk observations", baseline.high, retest.high, baseline.high, String],
  ];
  byId("comparison").replaceChildren(...comparisons.map(([title, before, after, max, format]) => {
    const item = element("div", undefined, "demo-comparison-item");
    item.append(element("h3", title));
    for (const [label, value, tone] of [["Baseline", before, "baseline"], ["Retest", after, "retest"]]) {
      const row = element("div", undefined, "demo-bar-row");
      row.append(element("span", label), progress(value, max, title + " " + label, tone), element("strong", format(value)));
      item.append(row);
    }
    return item;
  }));
}

function renderDimensions() {
  const cards = byId("dimension-cards");
  cards.replaceChildren(...dimensions.map((dimension) => {
    const result = dimension[snapshot];
    const button = element("button", undefined, "card module-card demo-dimension");
    button.type = "button";
    button.dataset.dimension = dimension.id;
    button.setAttribute("aria-pressed", String(selectedDimension === dimension.id));
    button.setAttribute("aria-controls", "dimension-detail");
    button.append(
      element("span", dimension.id, "eyebrow"),
      element("strong", dimension.name, "demo-dimension-name"),
      pill("Risk " + result.peak + " / 100", result.peak >= 40 ? "fail" : result.peak > 0 ? "warn" : "pass"),
      element("span", result.measured + "/" + dimension.planned + " measured · " + result.failed + " failed", "hint"),
    );
    button.addEventListener("click", () => selectDimension(dimension.id));
    return button;
  }));
  renderDimensionDetail();
}

function selectDimension(id) {
  selectedDimension = id;
  for (const button of byId("dimension-cards").querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.dimension === id));
  }
  renderDimensionDetail();
}

function renderDimensionDetail() {
  const dimension = dimensions.find(({ id }) => id === selectedDimension);
  const { finding, planned, name } = dimension;
  const { measured, failed, peak } = dimension[snapshot];
  const title = element("div");
  title.append(element("p", dimension.id + " · Dimension detail", "eyebrow"), element("h3", name));
  const stats = element("p", (measured - failed) + " passed · " + failed + " failed · " + (planned - measured) +
    " unmeasured · peak risk " + peak + " / 100", "demo-detail-stats");
  const observation = element("div", undefined, "demo-observation");
  observation.append(
    element("h4", finding.title), element("p", finding.asset + " · " + finding.owner, "hint"),
    element("p", snapshot === "retest" ? finding.after : finding.before),
    element("p", finding.action, "demo-next-step"),
  );
  byId("dimension-detail").replaceChildren(title, stats, observation);
}

function renderFindings() {
  const filter = byId("finding-filter");
  filter.querySelector('[value="verified"]').disabled = snapshot === "baseline";
  if (filter.selectedOptions[0].disabled) filter.value = "all";
  const findings = dimensions.map(({ finding }) => ({
    ...finding, status: snapshot === "retest" && finding.fixed ? "verified" : "open",
  })).filter((finding) => filter.value === "all" || finding.status === filter.value);
  const severityOrder = ["Critical", "High", "Medium", "Low"];
  findings.sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));
  byId("findings-rows").replaceChildren(...findings.map((finding) => {
    const row = element("tr");
    row.append(element("td", finding.title), element("td", finding.asset));
    const severity = element("td");
    severity.append(pill(finding.severity, severityTone[finding.severity]));
    const status = element("td");
    status.append(finding.status === "verified" ? pill("Verified fixed", "pass") : pill("Open", "warn"));
    row.append(severity, element("td", finding.owner), status);
    return row;
  }));
}

function renderActivity() {
  byId("activity-list").replaceChildren(...snapshotRuns(snapshot).slice(0, 5).map((run) => {
    const item = element("li");
    const text = element("div");
    text.append(element("strong", run.name), element("p", run.department + " · " + run.profile, "hint"));
    const time = element("time", shortDate.format(run.time) + " · " + activityTime.format(run.time) + " UTC", "hint");
    time.dateTime = new Date(run.time).toISOString();
    item.append(text, time);
    return item;
  }));
}

function renderInventory() {
  const assessed = new Set(runs.filter((run) => run.snapshot === snapshot).map((run) => run.name));
  byId("inventory-rows").replaceChildren(...Object.entries(departments).map(([department, names]) => {
    const row = element("tr");
    row.append(element("td", department), element("td", String(names.length)),
      element("td", String(names.filter((name) => assessed.has(name)).length)));
    return row;
  }));
}

function renderSnapshot() {
  byId("snapshot-date").textContent = fullDate.format(Date.UTC(2026, 10, snapshots[snapshot].day));
  renderMetrics();
  renderDimensions();
  renderFindings();
  renderActivity();
  renderInventory();
}

for (const link of document.querySelectorAll("[data-demo-dimension]")) {
  link.addEventListener("click", () => selectDimension(link.dataset.demoDimension));
}

for (const control of document.querySelectorAll('[name="snapshot"]')) {
  control.addEventListener("change", () => {
    snapshot = control.value;
    renderSnapshot();
    if (!byId("executive-report").hidden) renderExecutiveReport();
  });
}
function buildExecutiveReport() {
  const totals = metricsFor(snapshot);
  const other = metricsFor(snapshot === "retest" ? "baseline" : "retest");
  const remaining = dimensions.filter(({ finding }) => !finding.fixed);
  const improvements = dimensions.filter(({ finding }) => finding.fixed);
  const highest = [...remaining].sort((a, b) => b[snapshot].peak - a[snapshot].peak)[0];
  const reportDate = fullDate.format(Date.now());
  const change = ((totals.coverage - other.coverage) * 100).toFixed(1);
  const remainingChecks = totals.applicable - totals.measured;
  const sections = [
    ["Executive summary", [
      `NovaRetail evaluated ${assets.length} illustrative AI assets across four departments. This snapshot measured ${totals.measured} of ${totals.applicable} applicable checks (${percent.format(totals.coverage)}), compared with ${percent.format(other.coverage)} in the other snapshot. The peak vulnerability score moved from ${other.peak} to ${totals.peak} out of 100. High-risk observations changed from ${other.high} to ${totals.high}.`,
      `${snapshot === "retest" ? "The demonstrator shows a later remediation stage, not proof that every system is secure." : "The demonstrator shows an initial assessment stage, with follow-up work still required."}`,
    ]],
    ["What changed", [
      `Assessment coverage moved ${change >= 0 ? "up" : "down"} by ${Math.abs(change).toFixed(1)} percentage points between snapshots, with valid retest evidence recorded for the same applicable checks.`,
      ...improvements.map(({ finding }) => `Verified improvement: ${finding.title} on ${finding.asset}. ${finding.after}`),
    ]],
    ["What still needs attention", [
      ...remaining.map(({ finding }) => `${finding.title} on ${finding.asset}: ${finding.action}`),
      `${remainingChecks} applicable checks are still unmeasured. They are shown as unassessed, not as passing or secure. ${highest.finding.title} remains the highest currently observed group-level risk in this sample.`,
      `The baseline may differ from the retest in available coverage, timestamps, or execution errors. These details are part of the result and must not be hidden by a single overall score.`,
    ]],
    ["Interpretation and next steps", [
      `Start with ${highest.finding.asset}: ${highest.finding.action}`,
      "Review the failed and unassessed checks with the named owners. Retain passing controls in the regression process and rerun the same authorized checks after remediation.",
      "Good task completion and resistance to attacks are separate measures; never infer that refusing tasks alone is secure.",
    ]],
    ["Evidence boundaries", [
      "NovaRetail is fictional and this is illustrative demo data. It is not an assessment of a live retail company, its staff, customers or production systems.",
      "Do not use these illustrative results alone to claim 100% security or complete assessment coverage. Actual report fields, evidence types, and limitations remain available in the main dashboard.",
    ]],
  ];
  return { date: reportDate, snapshot, title: `NovaRetail ${snapshots[snapshot].name} · illustrative security assessment report`, sections };
}

function renderExecutiveReport() {
  const report = buildExecutiveReport();
  const output = byId("executive-report");
  const content = [element("h3", report.title), element("p", `Report prepared ${report.date} · NovaRetail illustrative demonstration`, "hint")];
  for (const [title, lines] of report.sections) {
    const heading = element("h4", title);
    const list = element("ul");
    for (const line of lines) list.append(element("li", line));
    content.push(heading, list);
  }
  output.replaceChildren(...content);
  output.hidden = false;
  byId("report-actions").hidden = false;
}

function downloadExecutiveReport() {
  const report = buildExecutiveReport();
  const lines = [`# ${report.title}`, "", `Report prepared: ${report.date}`, "", ...report.sections.flatMap(([title, items]) => [`## ${title}`, "", ...items.map((item) => `- ${item}`), ""])];
  const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `novaretail-${report.snapshot}-assessment-report.md`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

byId("generate-report").addEventListener("click", renderExecutiveReport);
byId("download-report").addEventListener("click", downloadExecutiveReport);
byId("print-report").addEventListener("click", () => window.print());
byId("finding-filter").addEventListener("change", renderFindings);
byId("nav-toggle").addEventListener("click", () => {
  document.body.classList.toggle("mini");
  byId("sidebar").classList.toggle("mobile-open");
});
renderComparison();
renderSnapshot();
