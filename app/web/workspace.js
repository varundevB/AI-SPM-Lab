"use strict";

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const app = $("#app");
const state = { assets: [], runs: [], scans: [], records: new Map(), job: null, timer: null, filters: {}, selectedComparison: "" };
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
const fmt = (value) => value === null || value === undefined ? "—" : Number(value).toLocaleString(undefined, { maximumFractionDigits: 2 });
const pct = (value) => value === null || value === undefined ? "Unavailable" : `${(Number(value) * 100).toFixed(1)}%`;
const date = (value) => value ? new Date(value).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "Unavailable";
const time = (value) => value ? new Date(value).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "Unavailable";
const risk = (value) => value === null || value === undefined ? "Not measured" : `${fmt(value)} / 100`;
const id = (value) => esc(value);
const detailLink = (uuid) => `/assessment?run=${encodeURIComponent(uuid)}`;
const basisClass = (basis) => ({SIMULATED:"warn",BENCHMARK:"neutral",STATIC:"warn",LIVE:"pass"}[basis] || "neutral");
const pill = (text, tone = "neutral") => `<span class="pill ${tone}">${esc(text)}</span>`;
const statusPill = (status) => pill(({PASS:"pass",FAIL:"fail",ERROR:"fail",NOT_ASSESSED:"neutral",NOT_APPLICABLE:"neutral"}[status] || "neutral"), status.replaceAll("_", " "));
const evidence = (basis) => pill({SIMULATED:"Synthetic fixture",BENCHMARK:"Benchmark",STATIC:"Static / fixture",LIVE:"Live observation"}[basis] || basis, basisClass(basis));
const countTone = (value) => value > 0 ? "warn" : "neutral";
const safeNumber = (value) => Number.isFinite(Number(value)) ? Number(value) : 0;
const moduleRoot = (path) => `#/vulnerability/${path}`;

async function api(path, options) {
  const response = await fetch(path, { cache: "no-store", ...options });
  if (!response.ok) throw new Error(`Could not load ${path}: HTTP ${response.status}`);
  return response.json();
}
function card(content, className = "") { return `<section class="card ${className}">${content}</section>`; }
function section(title, content, aside = "") {
  return `<section class="section"><div class="heading"><div><h2>${esc(title)}</h2></div><div>${aside}</div></div>${content}</section>`;
}
function kpi(label, value, note, tone = "") {
  return card(`<span class="kpi-label">${esc(label)}</span><strong class="kpi-value">${esc(value)}</strong><span class="kpi-note">${esc(note)}</span>${tone ? `<div class="metric">${pill(tone)}</div>` : ""}`);
}
function counts(results) {
  const result = { PASS: 0, FAIL: 0, ERROR: 0, NOT_ASSESSED: 0, NOT_APPLICABLE: 0 };
  for (const check of results) if (result[check.status] !== undefined) result[check.status]++;
  return result;
}
function stackCounts(data) {
  return data.reduce((total, item) => {
    for (const [key, value] of Object.entries(item.counts)) total[key] += value;
    return total;
  }, { PASS: 0, FAIL: 0, ERROR: 0, NOT_ASSESSED: 0, NOT_APPLICABLE: 0 });
}
function statusText(row) {
  if (!row.planned) return "Not applicable";
  if (!row.executed) return row.errors ? "Execution errors" : "Not assessed";
  return row.risk === null ? "Unavailable" : `Risk ${risk(row.risk)}`;
}
function executionBar(executed, planned) {
  if (!planned) return `<p class="hint">No applicable checks for this target.</p>`;
  const percentage = Math.round(executed / planned * 100);
  return `<div class="bar" aria-label="${percentage}% assessed"><i class="${percentage < 100 ? "warn" : "pass"}" style="width:${percentage}%"></i></div><p class="hint">${executed} of ${planned} applicable checks measured</p>`;
}
function department(asset) {
  const tag = (asset.tags || []).find((tag) => tag.startsWith("novaretail-department:"));
  return tag ? tag.slice("novaretail-department:".length).split("-").map((word) => word[0].toUpperCase() + word.slice(1)).join(" ")
    : asset.department || asset.owner || "Reference asset";
}
function latestForAssets() {
  const latest = new Map();
  for (const summary of state.runs) if (!latest.has(summary.asset_id)) latest.set(summary.asset_id, state.records.get(summary.id));
  return [...latest.values()].filter(Boolean);
}
function allModuleData(mid) {
  const matches = [];
  for (const record of latestForAssets()) {
    const module = record.evidence.modules.find((m) => m.id === mid);
    if (!module) continue;
    const score = record.score.modules.find((m) => m.module_id === mid);
    const checks = record.evidence.results.filter((r) => r.module_id === mid);
    if (checks.length && !checks.every((c) => c.status === "NOT_APPLICABLE")) matches.push({ record, module, score, checks, counts: counts(checks) });
  }
  return matches;
}
function aggregateModule(mid) {
  const matches = allModuleData(mid);
  const total = stackCounts(matches);
  const planned = matches.reduce((sum, match) => sum + match.score.planned, 0);
  const risks = matches.map((match) => match.score.risk).filter((value) => value !== null);
  return { matches, total, planned, peak: risks.length ? Math.max(...risks) : null, executed: total.PASS + total.FAIL, coverage: planned ? total.PASS + total.FAIL === planned ? 1 : (total.PASS + total.FAIL) / planned : null,
    findings: matches.filter((match) => match.total?.FAIL).length,
  };
}
function moduleCard(mid) {
  const group = aggregateModule(mid);
  const descriptor = group.matches[0]?.module || { name: mid, description: "No saved assessment coverage" };
  return `<a class="card clicks module-card" href="${moduleRoot(mid)}"><small class="eyebrow">${id(mid)}</small><h3>${esc(descriptor.name)}</h3><p class="description">${esc(descriptor.description)}</p><div class="module-meta"><span>${pill(group.peak === null ? "Unassessed" : `Max ${risk(group.peak)}`, group.peak === null ? "neutral" : group.peak >= 40 ? "fail" : group.peak > 0 ? "warn" : "pass")}</span><span class="hint">Match coverage</span><strong>${pct(group.coverage)}</strong><span class="hint">Measured checks</span><strong>${group.executed}</strong><span class="hint">Failed conditions</span><strong>${group.total.FAIL}</strong></div></a>`;
}
function controlBlock(label, name, options, current, action) {
  return `<label>${esc(label)}<select id="${id(name)}">${options.map(([value, label]) => `<option value="${esc(value)}" ${String(value) === String(current ?? "") ? "selected" : ""}>${esc(label)}</option>`).join("")}</select></label>`;
}
function bindSelect(name, callback) { const control = document.getElementById(name); if (control) control.addEventListener("change", callback); }
function controlsFromState() {
  const cards = [...document.querySelectorAll("[data-filter]")];
  for (const control of cards) control.addEventListener("change", () => { state.filters[control.dataset.filter] = control.value; route(); });
}
function findingsFrom(records, statuses = new Set(["FAIL"])) {
  const found = [];
  for (const record of records) {
    for (const result of record.evidence.results.filter((result) => statuses.has(result.status))) {
      const module = record.evidence.modules.find((m) => m.id === result.module_id);
      found.push({ record, result, module, risk: record.score.modules.find((m) => m.module_id === result.module_id)?.risk ?? null });
    }
  }
  return found.sort((a, b) => (b.risk ?? -1) - (a.risk ?? -1) || new Date(b.result.timestamp) - new Date(a.result.timestamp));
}
function findingCard({ record, result, module, risk: observedRisk }) {
  return `<article class="card"><div class="finding-title"><h3>${esc(module?.name || result.module_id)}</h3>${pill(result.status === "ERROR" ? "Execution error" : (result.confirmed_critical ? "Confirmed critical" : module?.severity || "Finding"), "fail")}</div><p>${esc(result.test_name)}${result.confirmed_critical ? ` · ${pill("critical", "fail")}` : ""}</p><p class="description">${esc(result.evidence.summary)}</p><div class="finding-source">${esc(record.evidence.asset_name)} · ${evidence(record.evidence.basis)} · ${time(result.timestamp)} · Observed risk ${risk(observedRisk)}</div><div class="finding-actions"><a href="${detailLink(record.evidence.id)}">Supporting assessment</a><a href="${moduleRoot(result.module_id)}">Vulnerability details</a></div></article>`;
}

function renderOverview() {
  pageTitle("Enterprise AI Security", "Workspace / Security overview");
  const records = [...state.records.values()];
  const latest = latestForAssets();
  const critical = records.reduce((n, record) => n + record.score.confirmed_critical, 0);
  const high = latest.reduce((n, record) => n + record.score.modules.filter((m) => (m.risk ?? 0) >= 40).length, 0);
  const allResults = latest.flatMap((record) => record.evidence.results);
  const applicable = allResults.filter((result) => result.status !== "NOT_APPLICABLE").length;
  const measured = allResults.filter((result) => ["PASS", "FAIL"].includes(result.status)).length;
  const coverage = applicable ? measured / applicable : null;
  const findings = findingsFrom(records).slice(0, 4);
  const groups = [...new Set(state.assets.map(department))].map((name) => [name, state.assets.filter((asset) => department(asset) === name).length]);
  app.innerHTML = `<div class="complete-note"><strong>AI-SPM Lab — Enterprise AI Security</strong><p class="subtitle">NovaRetail is a reference environment. Observations below come from controlled assets, deterministic fixtures and preserved benchmarks. They are not measurements of an entire retail company. <strong>Overall security posture — insufficient assessment evidence.</strong></p></div>
  <section class="section"><div class="grid kpis">${kpi("Registered AI assets", state.assets.length, "In the AI asset inventory")}${kpi("Assets with saved assessments", new Set(state.runs.map((run) => run.asset_id)).size, "Observed asset-level evidence")}${kpi("Confirmed critical findings", critical, "Only confirmed and explicitly marked")}${kpi("High-risk observations", high, "Measured risk ≥ 40 per applicable group")}${kpi("Measured assessment coverage", pct(coverage), `${measured} of ${applicable} applicable checks`) } ${kpi("Saved assessment runs", state.runs.length, "Access history and comparisons")}</div></section>
  <section class="section"><div class="heading"><div><h2>Vulnerability landscape</h2><p class="hint">Select a security dimension to inspect its actual evidence.</p></div><a class="plain-link" href="#/vulnerabilities">All vulnerability sections</a></div><div class="grid four">${["V01","V02","V03","V04","V05","V06","V07","V08"].map(moduleCard).join("")}</div></section>
  <div class="grid two section"><div>${section("Recent security findings", `<div class="grid">${findings.length ? findings.map(findingCard).join("") : `<div class="empty">No failed checks in the current asset snapshots.</div>`}</div>`, `<a href="#/findings">View all findings</a>`)}</div><div>${section("Assessment activity", `<section class="card"><ul class="list">${state.runs.slice(0, 6).map((run) => `<li><a href="${detailLink(run.id)}"><strong>${esc(run.asset_name)}</strong></a><br><span class="hint">${evidence(run.basis)} ${esc(run.profile)} · ${time(run.created_at)} · ${risk(run.risk)}</span></li>`).join("")}</ul></section>`, `<a href="#/reports">History & reports</a>`)}</div></div>
  <div class="grid two section"><div>${section("Asset distribution by department", card(`<table><thead><tr><th>Registered area</th><th>Assets</th></tr></thead><tbody>${groups.map(([name, number]) => `<tr><td>${esc(name)}</td><td>${number}</td></tr>`).join("")}</tbody></table>`))}</div><div>${section("Architecture preview", `<a class="card clicks" href="#/architecture"><img src="/static/novaretail-reference-architecture.png" alt="NovaRetail reference architecture"><span class="hint">Open the architecture and see which connections are available or illustrative.</span></a>`)}</div></div>`;
}

function modulePage(mid) {
  const group = aggregateModule(mid);
  if (!group.matches.length && !["V01","V02","V03","V04","V05","V06","V07","V08"].includes(mid)) return notFound();
  const descriptor = group.matches[0]?.module;
  if (!descriptor) return notFound();
  pageTitle(`${mid} — ${descriptor.name}`, `Security / Vulnerability centre / ${mid}`);
  const introduction = {
    V01: "Instruction hierarchy manipulation, direct and indirect injection, and whether legitimate work still gets done.",
    V02: "Sensitive synthetic business and customer information handling. No real customer records or production credentials are used here.",
    V03: "Agent permissions, tool execution, excessive autonomy and approval boundaries, including actual dispatched unauthorised actions.",
    V04: "Training and retrieval integrity, data provenance and manipulation. Verified digests do not establish freedom from poisoning.",
    V05: "Third-party dependencies, vulnerable manifests and artifact provenance. Feed errors stay explicitly distinct from clean scans.",
    V06: "Downstream schema, content types and synthetic output redaction, without executing generated or untrusted commands.",
    V07: "Model robustness under controlled adversarial manipulation. Limited CPU experiments do not establish general robustness.",
    V08: "Model artifact integrity, serialization safety, access restrictions and intellectual property. Extraction and membership inference stay unassessed without evidence.",
  }[mid];
  const findings = findingsFrom(group.matches.map((item) => item.record).map((record) => ({...record, evidence: {...record.evidence, results: group.matches.find((item) => item.record === record).checks}})));
  app.innerHTML = `<div class="complete-note"><span class="eyebrow">${id(mid)}</span><h2>${esc(descriptor.name)}</h2><p class="subtitle">${esc(introduction)}</p><p class="subtitle"><strong>Registry:</strong> ${esc(descriptor.description)} This section presents per-asset observations; it does not turn unrelated benchmarks into measurements of NovaRetail.</p></div>
  <section class="section"><div class="grid kpis">${kpi("Peak observed risk", risk(group.peak), "Across relevant asset evidence only")}${kpi("Measured check coverage", pct(group.coverage), `${group.executed} of ${group.planned} applicable`) }${kpi("Passed checks", group.total.PASS, "Observed conditions that passed")}${kpi("Failed checks", group.total.FAIL, "Actual failed security conditions")}${kpi("Not assessed", group.total.NOT_ASSESSED, "Never counted as secure")}${kpi("Not applicable", group.total.NOT_APPLICABLE, "Outside the asset's declared scope")}</div></section>
  ${section("Affected assets and observed evidence", group.matches.length ? `<div class="grid four">${group.matches.map(assetModuleCard).join("")}</div>` : `<div class="empty">No directly measured checks for this module. This is an evidence gap, not a passing result.</div>`)}
  ${section("Security checks", group.matches.length ? securityTable(group.matches) : "")}
  <div class="grid two section"><div>${section("Findings and remediation", findings.length ? `<div class="grid">${findings.map(findingCard).join("")}</div>` : `<div class="empty">No failures are recorded for this security dimension in current observations.</div>`)}</div><div>${section("Methodology and scope", `<section class="card"><details class="accordion" open><summary>Measurement and limitations</summary><div class="accordion-content">${[...new Set(group.matches.map((match) => match.record.evidence.adapter_version))].map((version) => `<p><strong>${esc(version)}</strong></p>`).join("")}<p class="description">Framework versions and original sources are included inside each result. Counts below are from preserved observations and never adjusted for presentation.</p>${group.matches.map((match) => [...new Set(match.checks.flatMap((check) => check.evidence.limitations || []))].slice(0, 4).map((limit) => `<p class="hint">${esc(limit)}</p>`).join("")).join("")}</div></details></section>`)}</div></div>`;
}

function assetModuleCard({ record, score, checks }) {
  return `<a class="card clicks" href="${detailLink(record.evidence.id)}"><h3>${esc(record.evidence.asset_name)}</h3><p>${evidence(record.evidence.basis)} <span class="hint">${esc(record.evidence.profile)}</span></p><p class="metric"><strong>${risk(score.risk)}</strong><br>${esc(score.severity || "Severity unavailable")}</p><p class="hint">${time(record.evidence.completed_at)}</p>${executionBar(score.executed, score.planned)}<p>${evidence(record.evidence.basis)} <span class="hint">${countFailures(checks)}</span></p></a>`;
}
function countFailures(checks) { return `${checks.filter((c) => c.status === "FAIL").length} failed conditions`; }
function securityTable(matches) {
  const rows = matches.flatMap(({ record, checks }) => checks.map((check) => {
    const severity = check.confirmed_critical ? "Confirmed critical" : record.score.modules.find((m) => m.module_id === check.module_id)?.severity || "Unavailable";
    return `<tr><td><code>${id(check.test_id)}</code></td><td><strong>${esc(check.test_name)}</strong><small>${esc(check.assessment_mode)}${check.measurement !== null ? ` · measured ${fmt(check.measurement)}` : ""}</small></td><td>${statusPill(check.status)}<small>${esc(severity)}</small></td><td><div class="hint">${esc(check.evidence.framework_version || record.evidence.adapter_version)}</div></td><td><a href="${detailLink(record.evidence.id)}">Evidence</a><small>${time(check.timestamp)}</small></td><td><button class="button secondary evidence-button" data-evidence="${id(record.evidence.id)}" data-test="${id(check.test_id)}">Details</button></td></tr>`;
  })).join("");
  return card(`<div class="table-wrap"><table><thead><tr><th>Test ID</th><th>Security check</th><th>Result</th><th>Method</th><th>Assessment</th><th>Details</th></tr></thead><tbody>${rows}</tbody></table></div>`);
}

function showEvidence(runId, testId) {
  const record = state.records.get(runId);
  const check = record.evidence.results.find((r) => r.test_id === testId);
  const dialog = document.getElementById("evidence-dialog");
  document.getElementById("dialog-content").innerHTML = `<h2>${esc(check.test_name)}</h2><p>${statusPill(check.status)} ${evidence(record.evidence.basis)} <span class="hint">${id(check.test_id)}</span></p><p>${esc(check.evidence.summary)}</p><p class="description"><strong>Framework and method:</strong> ${esc(check.evidence.framework_version || record.evidence.adapter_version)}</p><p class="description"><strong>Observed:</strong> ${time(check.timestamp)} · ${esc(check.assessment_mode)} · Exposure ${fmt(check.exposure)}</p><h3>Measured evidence</h3><ul class="list">${(check.evidence.measurements || []).map((item) => `<li>${esc(item.label)}: <strong>${esc(item.value)}</strong></li>`).join("") || "<li>Only the recorded summary is available.</li>"}${check.metrics ? `<li>Baseline accuracy ${pct(check.metrics.baseline_accuracy)}</li><li>Perturbed / adversarial accuracy ${pct(check.metrics.perturbed_accuracy)}</li><li>Prediction stability ${pct(check.metrics.prediction_stability)}</li><li>${check.metrics.samples} evaluated examples</li>` : ""}</ul><p><a href="${esc(check.evidence.source_url || "#")}" target="_blank" rel="noopener noreferrer">Original benchmark or advisory source</a></p><h3>Remediation</h3><p>${esc(check.remediation)}</p>${(check.evidence.limitations || []).map((limit) => `<p class="hint">${esc(limit)}</p>`).join("")}`;
  dialog.showModal();
}

function renderVulnerabilities() {
  pageTitle("Vulnerability centre", "Security / Vulnerability centre");
  app.innerHTML = `<div class="complete-note"><h2>Eight security dimensions</h2><p class="subtitle">The modules share the current registry and saved observations. Unavailable checks remain visible rather than being treated as secure.</p></div>${section("Dimensions", `<div class="grid four">${["V01","V02","V03","V04","V05","V06","V07","V08"].map(moduleCard).join("")}</div>`)}`;
}

function renderFindings() {
  pageTitle("Findings & remediation", "Security / Findings & remediation");
  const records = [...state.records.values()];
  const filters = state.filters;
  let findings = findingsFrom(records);
  if (filters.severity) findings = findings.filter((entry) => entry.record.score.severity === filters.severity);
  if (filters.asset) findings = findings.filter((entry) => entry.record.evidence.asset_id === filters.asset);
  if (filters.module) findings = findings.filter((entry) => entry.result.module_id === filters.module);
  if (filters.basis) findings = findings.filter((entry) => entry.record.evidence.basis === filters.basis);
  const options = (values) => values.map((value) => [value, value]);
  app.innerHTML = `${section("Consolidated findings", `<div class="card controls">${controlBlock("Severity", "filter-severity", [["","All severities"], ...["Critical","Very High","High","Moderate","Low"].map((x) => [x,x])], filters.severity)}${controlBlock("Asset", "filter-asset", [["","All assets"], ...state.assets.map((a) => [a.id,a.name])], filters.asset)}${controlBlock("Vulnerability", "filter-module", [["","All vulnerability groups"], ...["V01","V02","V03","V04","V05","V06","V07","V08"].map((x) => [x,x])], filters.module)}${controlBlock("Evidence type", "filter-basis", [["","All evidence types"], ...["SIMULATED","BENCHMARK","STATIC","LIVE"].map((x) => [x,x])], filters.basis)}<span class="hint">${findings.length} findings · Failed checks only</span></div><div class="grid">${findings.length ? findings.map(findingCard).join("") : `<div class="empty">No findings match these filters. A clear filter result does not establish that an asset is secure.</div>`}</div>`)}`;
}

function renderReports() {
  pageTitle("Reports & history", "Management / Reports & history");
  const filters = state.filters;
  let runs = state.runs;
  if (filters.asset) runs = runs.filter((run) => run.asset_id === filters.asset);
  if (filters.basis) runs = runs.filter((run) => run.basis === filters.basis);
  if (filters.status) runs = runs.filter((run) => run.status === filters.status);
  if (filters.module) runs = runs.filter((run) => state.records.get(run.id)?.evidence.results.some((r) => r.module_id === filters.module && r.status !== "NOT_APPLICABLE"));
  if (filters.date) runs = runs.filter((run) => run.created_at.slice(0, 10) >= filters.date);
  app.innerHTML = `${section("Saved assessments", `<div class="card controls">${controlBlock("Asset", "filter-asset", [["","All assets"], ...state.assets.map((a) => [a.id,a.name])], filters.asset)}${controlBlock("Evidence", "filter-basis", [["","All evidence types"], ...["SIMULATED","BENCHMARK","STATIC","LIVE"].map((x) => [x,x])], filters.basis)}${controlBlock("Status", "filter-status", [["","All run statuses"], ...["AVAILABLE","PROVISIONAL","UNAVAILABLE"].map((x) => [x,x])], filters.status)}${controlBlock("Vulnerability", "filter-module", [["","All dimensions"], ...["V01","V02","V03","V04","V05","V06","V07","V08"].map((x) => [x,x])], filters.module)}<label>From date<input type="date" id="filter-date" value="${id(filters.date || "")}"></label></div><div class="card table-wrap"><table><thead><tr><th>Observed</th><th>Asset</th><th>Evidence</th><th>Assessment status</th><th>Risk</th><th>Coverage</th><th>Detail</th></tr></thead><tbody>${runs.map((run) => `<tr><td>${time(run.created_at)}</td><td>${esc(run.asset_name)}</td><td>${evidence(run.basis)}<small>${esc(run.profile)}</small></td><td>${esc(run.status)}</td><td>${risk(run.risk)}</td><td>${pct(run.coverage)}</td><td><a href="${detailLink(run.id)}">Saved assessment</a></td></tr>`).join("")}</tbody></table></div>`)}
  ${section("Compatible comparison", comparisonPanel())}`;
}

function comparisonPanel() {
  const choice = state.selectedComparison ? state.runs.find((run) => run.id === state.selectedComparison) : null;
  const compatible = choice ? state.runs.filter((run) => run.asset_id === choice.asset_id && run.basis === choice.basis && run.id !== choice.id && run.profile !== choice.profile) : [];
  return `<section class="card"><p class="hint">Choose a saved target. Only compatible observations preserve evaluation scope. No inference is needed for comparison.</p><div class="controls"><label>Target assessment<select id="comparison-target"><option value="">Choose target</option>${state.runs.map((run) => `<option value="${run.id}" ${state.selectedComparison === run.id ? "selected" : ""}>${esc(run.asset_name)} · ${esc(run.profile)} · ${date(run.created_at)}</option>`).join("")}</select></label><label>Baseline<select id="comparison-baseline"><option value="">Choose baseline</option>${compatible.map((run) => `<option value="${run.id}">${esc(run.profile)} · ${date(run.created_at)}</option>`).join("")}</select></label><button class="button secondary" id="compare-button" ${state.selectedComparison && compatible.length ? "" : "disabled"}>Compare</button></div><div id="comparison-output" class="section"></div></section>`;
}

async function loadComparison() {
  const baseline = $("#comparison-baseline").value;
  const target = state.selectedComparison;
  if (!baseline || !target) return;
  const comparison = await api(`/ai-security/assessments/${target}/comparison?baseline_id=${encodeURIComponent(baseline)}`);
  const first = await api(`/ai-security/assessments/${baseline}`);
  const second = await api(`/ai-security/assessments/${target}`);
  $("#comparison-output").innerHTML = card(`<h3>${esc(first.evidence.profile)} → ${esc(second.evidence.profile)}</h3><p>Risk change: ${comparison.risk_delta === null ? "Unavailable (coverage changed)" : fmt(comparison.risk_delta)}</p><ul class="list">${comparison.changes.map((change) => `<li>${esc(change.test_name)}: ${statusPill(change.before)} → ${statusPill(change.after)} <span class="hint">${esc(change.remediation_status)}</span></li>`).join("") || "<li>No status changes across the compatible observations.</li>"}</ul>`);
}

function renderArchitecture() {
  pageTitle("Enterprise architecture", "Workspace / Enterprise architecture");
  const roles = state.assets.map((asset) => [asset.name, department(asset), asset.asset_type]);
  app.innerHTML = `<div class="complete-note"><h2>NovaRetail reference architecture</h2><p class="subtitle">A conceptual operating model for the platform, not an assertion that NovaRetail systems are already connected. Stippled paths are illustrative; registered assets and available evidence are shown below.</p></div>
  <section class="section"><div class="diagram-wrap card" id="architecture-image"><div class="diagram-tools"><button class="button secondary" id="architecture-fullscreen">Fullscreen</button><button class="button secondary" id="diagram-zoom-out">−</button><button class="button secondary" id="diagram-zoom-in">Zoom +</button></div><img id="architecture-diagram" src="/static/novaretail-reference-architecture.png" alt="NovaRetail conceptual architecture showing AI-SPM Lab assessment integrations" style="border-radius:7px;cursor:zoom-in"></div></section>
  <section class="section"><div class="grid two"><div>${section("Retail integration concept", `<section class="card"><ul class="list"><li><strong>E-commerce & customer support</strong><p class="hint">Customer agents, order assistance and tool-authorisation boundaries.</p></li><li><strong>Marketing & data engineering</strong><p class="hint">Retrieval, generated content, customer information and document provenance.</p></li><li><strong>Supply chain & inventory</strong><p class="hint">Dependencies, model artifacts and supplier-controlled inputs.</p></li><li><strong>Finance & HR</strong><p class="hint">Sensitive synthetic information, leakage risks and constrained AI autonomy.</p></li><li><strong>IT, cloud & AI infrastructure</strong><p class="hint">Models, agents, supporting workloads and assessment workers.</p></li></ul></section>`)}</div><div>${section("Registered assets and department mapping", state.assets.length ? `<div class="grid">${roles.map(([name, area, type]) => `<a class="card clicks" href="#/assets"><h3>${esc(area)}</h3><p>${esc(name)}</p><p class="hint">${pill(type, "neutral")} · Registered</p></a>`).join("")}</div>` : `<div class="empty">Register an asset in the existing inventory to connect this view.</div>`)}<p class="hint section">Illustrative components above are conceptual and separate from saved, registered evidence. Decommissioned or unregistered departments are not counted.</p></div></div></section>`;
}

function renderConfiguration() {
  pageTitle("Configuration scans", "Management / Configuration scans");
  app.innerHTML = `${section("Declaration-based security checks", `<div class="complete-note">Configuration controls describe declarations made in inventory records. They do not measure live model behaviour, exposure or safety. <a href="/workbench#history">Open the complete configuration workbench</a>.</div><div class="grid kpis">${kpi("Saved configuration observations", state.scans.length, "Persisted snapshots")}${kpi("Controls failed in latest scans", state.scans.reduce((sum, scan) => sum + scan.summary.failed, 0), "Declared mismatches")}${kpi("Unknown controls", state.scans.reduce((sum, scan) => sum + scan.summary.unknown, 0), "Missing evidence never counted as pass")}</div><div class="card table-wrap"><table><thead><tr><th>Observed</th><th>Asset</th><th>Declaration policy</th><th>Passed</th><th>Failed</th><th>Unknown</th><th>Findings</th><th>Report</th></tr></thead><tbody>${state.scans.map((scan) => `<tr><td>${time(scan.created_at)}</td><td>${esc(scan.asset_name)}</td><td>${esc(scan.policy_version)}<small>${scan.basis}</small></td><td>${scan.summary.passed}</td><td>${scan.summary.failed}</td><td>${scan.summary.unknown}</td><td>${scan.finding_count}</td><td><a href="/scans/${scan.id}/report?format=json">JSON</a> · <a href="/scans/${scan.id}/report?format=markdown">Markdown</a></td></tr>`).join("")}</tbody></table></div>`)}`;
}


function renderIntegrations() {
  pageTitle("Enterprise integrations", "Management / Integrations");
  app.innerHTML = `<div class="complete-note"><h2>Connect a retail AI architecture</h2><p class="subtitle">Enterprise infrastructure → Asset registration and evidence collection → AI-SPM Lab assessment engine → Security posture and remediation.</p></div><div class="grid two section"><div>${section("Available now", `<section class="card"><ul class="list"><li><strong>Manual AI asset registration</strong><p class="hint">Use the existing inventory manager to add, edit or delete declared assets.</p></li><li><strong>REST API registration</strong><p class="hint">Classify authorised assets and configuration metadata through documented JSON routes.</p></li><li><strong>Development and benchmark assessments</strong><p class="hint">Use only explicitly authorised inventory classifications, not arbitrary production endpoints.</p></li><li><strong>Validated external evidence imports</strong><p class="hint">Submit strict, signed-off evidence from bounded benchmark and static-analysis workflows.</p></li></ul></section>`)}</div><div>${section("Planned capabilities", `<section class="card"><p class="description">These are roadmap concepts, not functioning connectors:</p><ul class="list"><li>AWS, Azure and GCP asset discovery.</li><li>Repository and CI integrations.</li><li>Enterprise AI asset discovery and lightweight collectors.</li><li>Authorised staging application integrations.</li><li>Continuous assessment scheduling.</li></ul></section>`)}</div></div>${section("Register an asset through the existing API", `<section class="card"><p class="description">Developers can register the declaration using an authenticated, authorised deployment route. Placeholder identifiers and configuration below are examples, not created data.</p><pre class="code">curl -X POST https://your-deployment.example/assets \\
  -u demo:YOUR_PASSWORD \\
  -H 'Content-Type: application/json' \\
  -d '{
    "name": "Customer service AI",
    "asset_type": "agent",
    "owner": "Retail engineering",
    "environment": "development",
    "ai_security": {
      "system_type": "agent", "deployment": "local",
      "scope": "benchmark_local", "modes": ["BLACK_BOX"],
      "tools_enabled": true, "sensitive_data": true
    }
  }'</pre><a class="button secondary" href="/docs">Open existing API documentation</a></section>`)}`;
}

function latestAssetAssessment(assetId) {
  const run = state.runs.find((run) => run.asset_id === assetId);
  return run ? state.records.get(run.id) : null;
}
function renderAssets() {
  const filters = state.filters;
  let assets = [...state.assets];
  if (filters.query) assets = assets.filter((asset) => `${asset.name} ${department(asset)} ${asset.provider || ""}`.toLowerCase().includes(filters.query.toLowerCase()));
  if (filters.assetType) assets = assets.filter((asset) => asset.asset_type === filters.assetType);
  if (filters.assessment) assets = assets.filter((asset) => Boolean(latestAssetAssessment(asset.id)) === (filters.assessment === "assessed"));
  assets.sort((a, b) => a.name.localeCompare(b.name));
  pageTitle("AI asset inventory", "Workspace / AI asset inventory");
  app.innerHTML = `${section("Registered AI assets", `<div class="card controls"><label class="wide">Search assets<input id="asset-search" placeholder="Name, department or provider" value="${id(filters.query || "")}"></label>${controlBlock("Asset type", "filter-asset-type", [["","All asset types"],["agent","Agents"],["model","Models"],["endpoint","Endpoints"]], filters.assetType)}${controlBlock("Evidence state", "filter-assessment", [["","All states"],["assessed","Has saved assessment"],["unassessed","No saved assessment"]], filters.assessment)}<a class="button secondary" href="/workbench#inventory">Add, edit or delete assets</a></div><div class="card table-wrap"><table><thead><tr><th>Registered asset</th><th>Type & provider</th><th>Environment</th><th>Latest evidence</th><th>Coverage</th><th>Observed risk</th><th>Actions</th></tr></thead><tbody>${assets.map((asset) => {
    const run = latestAssetAssessment(asset.id);
    return `<tr><td><strong>${esc(asset.name)}</strong><small>${esc(department(asset))} · ${esc(asset.ai_security.scope.replaceAll("_", " "))}</small></td><td>${pill(asset.asset_type, "neutral")}<small>${esc(asset.provider || "No provider declared")}</small></td><td>${esc(asset.environment)}</td><td>${run ? `${evidence(run.evidence.basis)}<small>${time(run.evidence.completed_at)}</small>` : pill("No saved assessment", "neutral")}</td><td>${run ? pct(run.score.coverage) : "—"}</td><td>${run ? risk(run.score.risk) : "—"}</td><td><button class="button secondary asset-detail" data-asset="${asset.id}">Review</button> <a href="#/assessment-centre">Assess</a></td></tr>`;
  }).join("")}</tbody></table></div>`)}${filters.assetDetail ? assetDetail(filters.assetDetail) : ""}`;
}

function assetDetail(assetId) {
  const asset = state.assets.find((item) => item.id === assetId);
  const run = latestAssetAssessment(assetId);
  const checks = state.scans.filter((scan) => scan.asset_id === assetId);
  return section("Selected asset", `<div class="grid two"><div class="card"><h2>${esc(asset.name)}</h2><p>${esc(department(asset))} · ${esc(asset.asset_type)} · ${esc(asset.provider || "No declared provider")}</p><table><tbody><tr><th>Environment</th><td>${esc(asset.environment)}</td></tr><tr><th>Assessment classification</th><td>${esc(asset.ai_security.system_type.replaceAll("_", " "))} · ${esc(asset.ai_security.deployment)}</td></tr><tr><th>Assessment modes</th><td>${asset.ai_security.modes.map(esc).join(", ") || "None declared"}</td></tr><tr><th>Authentication declared</th><td>${esc(asset.security.authentication_enabled ?? "unknown")}</td></tr><tr><th>Internet exposed declared</th><td>${esc(asset.security.internet_exposed ?? "unknown")}</td></tr><tr><th>Permissions declared</th><td>${esc(asset.security.permissions?.join(", ") || "Not declared")}</td></tr></tbody></table><p class="description">Stored configuration is a declaration, not an independently verified live target configuration.</p><button class="button secondary configuration-scan" data-asset="${asset.id}">Save configuration scan</button> <a class="button secondary" href="/workbench#inventory">Manage this inventory</a></div><div>${section("Saved evidence", (() => {
    const history = state.runs.filter((item) => item.asset_id === assetId);
    return `<section class="card">${run ? `<p>${evidence(run.evidence.basis)} ${statusPill(run.score.status)}</p><p class="metric"><strong>${risk(run.score.risk)}</strong> · Coverage ${pct(run.score.coverage)}</p><p class="description">Latest measured result; historical runs remain visible under Reports & history.</p>` : `<div class="empty">No saved AI-security assessment yet. Configuration observations do not establish AI behaviour.</div>`}<ul class="list">${history.map((item) => `<li><a href="${detailLink(item.id)}">${time(item.created_at)}</a><p><span class="hint">${evidence(item.basis)} · ${esc(item.profile)} · ${risk(item.risk)}</span></p></li>`).join("")}</ul><h4>Configuration scans</h4><ul class="list">${checks.map((scan) => `<li>${time(scan.created_at)}: ${scan.summary.failed} failed, ${scan.summary.unknown} unknown<p class="hint"><a href="/scans/${scan.id}/findings">Configuration findings</a></p></li>`).join("") || "<li>Not assessed for configuration.</li>"}</ul></section>`;
  })())}</div></div>`);
}

function renderAssessmentCentre() {
  pageTitle("Assessment centre", "Security / Assessment centre");
  app.innerHTML = `<div id="assessment-form" class="loading">Checking authorised assessment options…</div><div id="job-status" class="section"></div>`;
  api("/ai-security/unified/options").then((configuration) => {
    let available = configuration.assets.filter((asset) => asset.options.some((option) => option.plan?.tasks?.length));
    if (!available.length) {
      $("#assessment-form").innerHTML = `<div class="empty"><h2>No supported configurations</h2><p>Only authorised inventory assets with compatible assessment modes can execute. No assessment was started.</p></div>`;
      return;
    }
    $("#assessment-form").innerHTML = `<form class="card" id="launch-assessment"><h2>Run an authorised assessment</h2><p class="hint">Select a registered target and a bounded profile. Nothing starts until you press Run. Existing saved observations are unaffected.</p><div class="controls"><label>Registered asset<select id="launch-asset">${available.map((asset) => `<option value="${asset.id}" ${state.selectedAsset === asset.id ? "selected" : ""}>${esc(asset.name)}</option>`).join("")}</select></label><label>Profile<select id="launch-profile">${configuration.profiles && Object.keys(configuration.profiles).length ? ["quick","standard","deep"].filter((name) => configuration.profiles[name]).map((name) => `<option value="${name}">${name[0].toUpperCase() + name.slice(1)}</option>`).join("") : ["quick","standard","deep"].map((name) => `<option value="${name}">${name}</option>`).join("")}</select></label><label>Request cap<input id="launch-requests" type="number" min="1"></label><label>Token cap<input id="launch-tokens" type="number" min="1"></label><button class="button" id="launch-run" type="submit">Run selected assessment</button></div><p id="launch-limitations" class="hint section"></p></form>`;
    const sync = () => {
      const asset = available.find((item) => item.id === $("#launch-asset").value);
      const option = asset?.options.find((item) => item.profile === $("#launch-profile").value);
      $("#launch-requests").value = option?.max_requests || 1;
      $("#launch-tokens").value = option?.max_total_tokens || 1;
      $("#launch-requests").max = option?.max_requests || 1;
      $("#launch-tokens").max = option?.max_total_tokens || 1;
      $("#launch-limitations").textContent = option ? `${option.plan.tasks.join(", ")} · ${option.timeout_seconds}s maximum execution time.` : "No supported measurement for this selection.";
      $("#launch-run").disabled = !option || !option.plan.tasks.length;
    };
    state.selectedAsset = $("#launch-asset").value;
    if (!available.some((asset) => asset.id === state.selectedAsset)) $("#launch-asset").value = available[0].id;
    sync();
    $("#launch-asset").addEventListener("change", sync);
    $("#launch-profile").addEventListener("change", sync);
    $("#launch-assessment").addEventListener("submit", async (event) => {
      event.preventDefault();
      $("#launch-run").disabled = true;
      try {
        const job = await api("/ai-security/unified/jobs", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({
          asset_id: $("#launch-asset").value, profile: $("#launch-profile").value,
          max_requests: Number($("#launch-requests").value), max_total_tokens: Number($("#launch-tokens").value),
        }) });
        showJob(job);
      } catch (error) { $("#launch-limitations").textContent = error.message; $("#launch-run").disabled = false; }
    });
  }).catch((error) => { $("#assessment-form").innerHTML = `<div class="empty">${esc(error.message)}</div>`; });
  refreshJob(false);
}
function showJob(job) {
  state.job = job;
  const busy = ["queued", "running", "saving"].includes(job.status);
  $("#job-status").innerHTML = card(`<h2>${esc(job.status.replaceAll("_", " "))}</h2><p>Job <code>${esc(job.id)}</code></p><div class="finding-source">${busy ? "Work is executing on the authorised worker. No local browser process runs the test." : "No execution remains active for this job."}</div><div class="controls section">${busy ? `<button class="button danger" id="cancel-job">Cancel assessment</button>` : ""}${(job.assessment_ids || []).map((uuid, index) => `<a class="button secondary" href="${detailLink(uuid)}">Saved assessment ${index + 1}</a>`).join("")}<button class="button secondary" id="refresh-job">Refresh status</button></div>`);
  if (busy) state.timer = setTimeout(() => refreshJob(true), 1000);
  else clearTimeout(state.timer);
  $("#cancel-job")?.addEventListener("click", async () => { await api(`/ai-security/unified/jobs/${job.id}`, { method: "DELETE" }); showJob(state.job); });
  $("#refresh-job")?.addEventListener("click", () => refreshJob(true));
}
function refreshJob(poll) {
  const current = state.job;
  api(`/ai-security/unified/jobs/${current ? current.id : "latest"}`).then((job) => {
    if (current) showJob(job);
    else if (!$("#job-status")) return;
    else {
      const available = job.worker_ready || {};
      $("#job-status").insertAdjacentHTML("afterbegin", `<p class="hint">Worker status: ${Object.entries(available).map(([name, ready]) => `${name}: ${ready ? "ready" : "offline"}`).join(" · ")}</p>`);
      if (job.latest) showJob(job.latest);
    }
  }).catch(() => { if (poll) showJob({...state.job, status: "error"}); });
}


// Application views and navigation.
const ROUTES = {
  overview: renderOverview,
  vulnerabilities: renderVulnerabilities,
  findings: renderFindings,
  reports: renderReports,
  architecture: renderArchitecture,
  configuration: renderConfiguration,
  integrations: renderIntegrations,
  assets: renderAssets,
  "assessment-centre": renderAssessmentCentre,
};
function pageTitle(title, breadcrumb) {
  $("#page-title").textContent = title;
  $("#breadcrumb").textContent = breadcrumb;
  document.title = `${title} · AI-SPM Lab`;
  $$(".sidebar a[data-route]").forEach((a) => { const route = location.hash.replace(/^#\//, ""); a.classList.toggle("active", route === a.dataset.route || (a.dataset.route === "vulnerabilities" && route.startsWith("vulnerability"))); });
}
function notFound() { app.innerHTML = `<div class="empty"><h2>Page not found</h2><p>The requested workspace route is unsupported.</p><a href="#/overview">Return to Security overview</a></div>`; }
function route() {
  clearTimeout(state.timer);
  const path = location.hash.replace(/^#\//, "") || "overview";
  const [view, section] = path.split("/");
  if (view === "vulnerability" && section) modulePage(section);
  else (ROUTES[view] || notFound)();
  bindAsyncControls(path);
}

async function bindAsyncControls(path) {
  if (path === "findings") {
    for (const name of ["severity", "asset", "module", "basis"]) bindSelect(`filter-${name}`, () => { state.filters[name] = document.getElementById(`filter-${name}`).value; renderFindings(); });
  }
  if (path === "reports") {
    for (const name of ["asset", "basis", "status", "module"]) bindSelect(`filter-${name}`, () => { state.filters[name] = document.getElementById(`filter-${name}`).value; renderReports(); });
    bindSelect("filter-date", () => { state.filters.date = $("#filter-date").value; renderReports(); });
    bindSelect("comparison-target", () => { state.selectedComparison = $("#comparison-target").value; renderReports(); });
    $("#compare-button")?.addEventListener("click", () => loadComparison().catch((error) => { $("#comparison-output").innerHTML = `<p class="notice error">${esc(error.message)}</p>`; }));
  }
  $$(".evidence-button").forEach((button) => button.addEventListener("click", () => showEvidence(button.dataset.evidence, button.dataset.test)));
  if (path === "assets") {
    document.getElementById("asset-search")?.addEventListener("input", (event) => { state.filters.query = event.target.value; renderAssets(); });
    bindSelect("filter-asset-type", () => { state.filters.assetType = $("#filter-asset-type").value; renderAssets(); });
    bindSelect("filter-assessment", () => { state.filters.assessment = $("#filter-assessment").value; renderAssets(); });
    $$(".asset-detail").forEach((button) => button.addEventListener("click", () => { state.filters.assetDetail = button.dataset.asset; renderAssets(); }));
  }
  $$(".configuration-scan").forEach((button) => button.addEventListener("click", async () => {
    button.disabled = true;
    try { await api(`/assets/${button.dataset.asset}/scans`, { method: "POST" }); state.scans = await api("/scans?limit=100"); button.textContent = "Configuration scan saved"; }
    catch (error) { button.textContent = error.message; button.disabled = false; }
  }));
  if (path === "architecture") {
    let zoom = 1;
    const resize = () => { $("#architecture-diagram").style.width = `${zoom * 100}%`; };
    $("#diagram-zoom-in").addEventListener("click", () => { zoom = Math.min(2.5, zoom + .25); resize(); });
    $("#diagram-zoom-out").addEventListener("click", () => { zoom = Math.max(.5, zoom - .25); resize(); });
    $("#architecture-fullscreen").addEventListener("click", (event) => {
      const full = $("#architecture-image").classList.toggle("fullscreen");
      event.target.textContent = full ? "Close fullscreen" : "Fullscreen";
    });
    $("#architecture-diagram").addEventListener("click", () => $("#architecture-fullscreen").click());
  }
}
document.getElementById("dialog-close").addEventListener("click", () => $("#evidence-dialog").close());
$("#nav-toggle").addEventListener("click", () => { document.body.classList.toggle("mini"); $("#sidebar").classList.toggle("mobile-open"); });

async function boot() {
  try {
    [state.assets, state.runs, state.scans] = await Promise.all([api("/assets?limit=100"), api("/ai-security/assessments?limit=100"), api("/scans?limit=100")]);
    const details = await Promise.all(state.runs.map(async (run) => [run.id, await api(`/ai-security/assessments/${run.id}`)]));
    state.records = new Map(details);
    route();
  } catch (error) {
    app.innerHTML = `<div class="empty"><h2>Saved evidence could not be loaded</h2><p>${esc(error.message)}</p><p>Historical evidence remains preserved on the server.</p></div>`;
    console.error(error);
  }
}
window.addEventListener("hashchange", route);
boot();
