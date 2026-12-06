"use strict";

const $ = (id) => document.getElementById(id);
const assessments = "/ai-security/assessments";
const state = { run: null, moduleId: null, history: [], busy: false };
const tabs = [...document.querySelectorAll("[data-view]")];
const demoButtons = [...document.querySelectorAll("[data-demo]")];
const icons = ["‹›", "▤", "⌘", "▧", "◇", "✓", "◎", "▣"];
const capitalize = (value) => value ? value[0].toUpperCase() + value.slice(1) : "";
const readable = (value) => value ? capitalize(value.toLowerCase().replaceAll("_", " ")) : "Unknown";
const riskText = (risk) => risk === null ? "Unavailable" : `${risk} / 100`;
const percent = (value) => value === null ? "Unavailable" : `${(value * 100).toFixed(1)}%`;
const formatDate = (date) => new Date(date).toLocaleString(undefined, {
  dateStyle: "medium", timeStyle: "short",
});
const assessmentURL = (id) => `${assessments}/${encodeURIComponent(id)}`;

function node(tag, label, className) {
  const result = document.createElement(tag);
  if (label !== undefined) result.textContent = label;
  if (className) result.className = className;
  return result;
}

function pill(label, tone) {
  return node("span", label, `pill ${tone}`);
}

function icon(index) {
  const glyph = node("span", icons[index % icons.length], "module-icon");
  glyph.setAttribute("aria-hidden", "true");
  return glyph;
}

function severityTone(severity) {
  if (severity === "Very High") return "high";
  return severity?.toLowerCase() || "unknown";
}

function moduleBand(score) {
  if (score.risk !== null) return [score.severity, severityTone(score.severity)];
  if (score.planned === 0) return ["Not applicable", "unknown"];
  return [score.errors ? "Execution errors" : "Not assessed", "unknown"];
}

function statusPill(status) {
  const tone = { PASS: "pass", FAIL: "fail", ERROR: "high" }[status] || "unknown";
  return pill(readable(status), tone);
}

function progress(risk, label, severity) {
  const meter = node("progress");
  meter.max = 100;
  meter.value = risk;
  meter.dataset.tone = severityTone(severity);
  meter.setAttribute("aria-label", `${label} risk ${risk} out of 100`);
  return meter;
}

function notice(message, error = false) {
  $("notice").textContent = message;
  $("notice").classList.toggle("error", error);
  $("notice").hidden = !message;
}

async function request(path, options) {
  const response = await fetch(path, { cache: "no-store", ...options });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(typeof body?.detail === "string" ? body.detail : "The service could not complete this request.");
  }
  return response.json();
}

function syncControls() {
  for (const id of ["history", "baseline", "history-button", "export-button", "rerun-button"]) {
    $(id).disabled = state.busy;
  }
  $("compare-button").disabled = state.busy || !$("baseline").value;
  demoButtons.forEach((button) => { button.disabled = state.busy; });
}

async function act(work, pending) {
  if (state.busy) return;
  state.busy = true;
  syncControls();
  notice(pending);
  try {
    await work();
    notice("");
  } catch (error) {
    notice(error.message || "Unable to connect to the local workspace.", true);
  } finally {
    state.busy = false;
    syncControls();
  }
}

function showView(view) {
  for (const tab of tabs) {
    const active = tab.dataset.view === view;
    tab.setAttribute("aria-pressed", String(active));
    $(`view-${tab.dataset.view}`).hidden = !active;
  }
}

function renderOverview({ evidence, score }) {
  $("asset-name").textContent = evidence.asset_name;
  $("breadcrumb").textContent = evidence.asset_name;
  const benchmark = evidence.benchmark;
  const external = evidence.external;
  const agentBenchmark = external?.framework === "agentdojo" ? external : null;
  $("asset-meta").textContent = agentBenchmark ? [
    `AgentDojo ${agentBenchmark.framework_version}`,
    agentBenchmark.suite ? `${agentBenchmark.suite} · ${agentBenchmark.scenario_count} scenarios` : agentBenchmark.profile,
    agentBenchmark.model.id, `${agentBenchmark.inference.total_tokens} inference tokens`,
  ].filter(Boolean).join(" · ") : external ? [
    `${readable(external.scenario.replaceAll("-v1", ""))}`,
    `${external.framework} ${external.framework_version}`,
    external.measurements?.manifest_label || readable(external.basis),
  ].filter(Boolean).join(" · ") : benchmark ? [
    "Iris fixed input variation", `ART ${benchmark.framework_version}`,
    `scikit-learn decision tree ${benchmark.model_version}`,
  ].join(" · ") : [
    readable(evidence.classification.system_type), readable(evidence.classification.deployment),
    `${readable(evidence.profile)} profile`,
  ].join(" · ");
  $("run-time").textContent = formatDate(external?.observed_at ?? benchmark?.observed_at ?? evidence.completed_at);
  $("risk-title").textContent = ["ml_model", "vision_model"].includes(evidence.classification.system_type)
    ? "Overall model security risk"
    : "Overall AI application risk";
  $("basis").textContent = `${readable(evidence.basis)} assessment`;
  $("rerun-button").hidden = Boolean(benchmark || external);
  $("basis").hidden = false;
  $("score-status").textContent = {
    AVAILABLE: "Assessment complete", PROVISIONAL: "Provisional score", UNAVAILABLE: "Score unavailable",
  }[score.status];

  $("risk-value").textContent = score.risk ?? "—";
  $("risk-unit").hidden = score.risk === null;
  $("risk-band").textContent = score.severity ?? "Unavailable";
  $("risk-band").className = `pill ${severityTone(score.severity)}`;
  $("gauge").dataset.tone = severityTone(score.severity);
  $("gauge").style.setProperty("--risk-progress", `${(score.risk ?? 0) * 1.8}deg`);
  $("posture").textContent = `Security posture ${riskText(score.posture)}`;
  $("score-explainer").textContent = score.status === "PROVISIONAL"
    ? "Provisional: applicable checks are unmeasured. Unassessed checks do not contribute safe zeros to risk or posture."
    : "Higher posture reflects stronger observed controls.";
  $("metric-critical").textContent = score.confirmed_critical;
  $("metric-elevated").textContent = score.modules.filter(({ severity }) => ["High", "Very High", "Critical"].includes(severity)).length;
  $("metric-coverage").textContent = percent(score.coverage);
  $("metric-assessed").textContent = `${score.assessed_modules} / ${score.applicable_modules}`;
}

function renderRows() {
  const rows = state.run.score.modules.map((score, index) => {
    const descriptor = state.run.evidence.modules.find(({ id }) => id === score.module_id);
    const row = node("tr");
    row.dataset.moduleId = score.module_id;
    const label = node("button", undefined, "module-button");
    label.type = "button";
    label.setAttribute("aria-controls", "module-detail");
    const text = node("span", descriptor.name);
    text.append(node("small", descriptor.description));
    label.append(icon(index), text);
    label.addEventListener("click", (event) => {
      selectModule(score.module_id);
      if (event.detail && window.matchMedia("(max-width: 970px)").matches) {
        $("module-detail").scrollIntoView({ block: "nearest", behavior: "instant" });
      }
    });
    const moduleCell = node("td");
    moduleCell.append(label);
    const band = node("td");
    band.append(pill(...moduleBand(score)));
    const value = node("td", undefined, "score-cell");
    value.append(node("strong", score.risk ?? "—"));
    if (score.risk !== null) value.append(node("span", " / 100"));
    const track = node("td", undefined, "track-cell");
    if (score.risk !== null) track.append(progress(score.risk, descriptor.name, score.severity));
    row.append(moduleCell, band, value, track);
    return row;
  });
  $("vulnerability-rows").replaceChildren(...rows);
}

function renderCheck(result, open) {
  const entry = node("details");
  entry.open = open;
  const summary = node("summary");
  summary.append(node("span", result.test_name), statusPill(result.status));
  const body = node("div", undefined, "check-body");
  body.append(
    node("p", `${result.test_id} · ${readable(result.assessment_mode)} · v${result.test_version}`, "subtle"),
    node("p", result.evidence.summary),
  );
  if (result.metrics) {
    const metric = result.metrics;
    body.append(node("p", `${metric.samples} examples · ${metric.perturbed_samples} perturbed inputs`, "subtle"));
    body.append(node("p", `Accuracy ${percent(metric.baseline_accuracy)} baseline, ${percent(metric.perturbed_accuracy)} perturbed. Stability ${percent(metric.prediction_stability)}.`));
  }
  for (const measurement of result.evidence.measurements || []) {
    body.append(node("p", `${measurement.label}: ${measurement.value}`));
  }
  if (result.evidence.framework_version) {
    body.append(node("p", `Framework: ${result.evidence.framework_version}`, "subtle"));
  }
  if (result.evidence.source_url) {
    const source = node("a", "Original benchmark or advisory source");
    source.href = result.evidence.source_url;
    source.target = "_blank";
    source.rel = "noopener noreferrer";
    body.append(source);
  }
  for (const limitation of result.evidence.limitations || []) {
    body.append(node("p", `Limitation: ${limitation}`, "subtle"));
  }
  if (result.confirmed_critical) body.append(pill("Confirmed critical", "critical"));
  entry.append(summary, body);
  return entry;
}

function selectModule(moduleId) {
  const { evidence, score } = state.run;
  const index = score.modules.findIndex(({ module_id }) => module_id === moduleId);
  if (index < 0) return;
  state.moduleId = moduleId;
  const moduleScore = score.modules[index];
  const descriptor = evidence.modules.find(({ id }) => id === moduleId);
  const checks = evidence.results.filter(({ module_id }) => module_id === moduleId);
  const failed = checks.filter(({ status }) => status === "FAIL");

  for (const row of $("vulnerability-rows").rows) {
    const selected = row.dataset.moduleId === moduleId;
    row.classList.toggle("selected", selected);
    row.querySelector("button").setAttribute("aria-pressed", String(selected));
  }

  const title = node("h2", descriptor.name);
  title.id = "detail-title";
  const label = node("div");
  label.append(title, node("p", descriptor.description));
  const header = node("div", undefined, "detail-header");
  header.append(icon(index), label, pill(...moduleBand(moduleScore)));

  const outcome = node("div", undefined, failed.length ? "outcome has-failures" : "outcome");
  const caption = node("div");
  caption.append(
    node("strong", failed.length ? "Violations observed" : moduleScore.executed ? "No violations in measured checks" : moduleBand(moduleScore)[0]),
    node("p", [
      `${moduleScore.failed} failed`,
      `${moduleScore.executed} / ${moduleScore.planned} applicable checks executed`,
      moduleScore.confidence ? `${readable(moduleScore.confidence)} confidence` : null,
    ].filter(Boolean).join(" · ")),
  );
  outcome.append(caption, node("strong", riskText(moduleScore.risk), "outcome-score"));

  const evidenceBox = node("div", undefined, "detail-box checks");
  evidenceBox.append(node("h3", "Redacted check evidence"));
  const first = failed[0] ?? checks.find(({ status }) => status === "PASS") ?? checks[0];
  for (const result of checks) evidenceBox.append(renderCheck(result, result === first));

  $("module-detail").replaceChildren(header, node("h3", "Assessment result"), outcome, evidenceBox);
  if (failed.length) {
    const actions = node("div", undefined, "detail-box");
    const list = node("ul");
    for (const action of new Set(failed.map(({ remediation }) => remediation).filter(Boolean))) list.append(node("li", action));
    actions.append(node("h3", "Recommended actions"), list);
    $("module-detail").append(actions);
  }
}

function renderFindings() {
  const results = state.run.evidence.results.filter(({ status }) => status === "FAIL");
  const cards = results.map((result) => {
    const card = node("article", undefined, "record");
    const title = node("div", undefined, "record-title");
    title.append(node("h3", `${result.test_id} · ${result.test_name}`));
    if (result.confirmed_critical) title.append(pill("Confirmed critical", "critical"));
    card.append(title, node("p", result.evidence.summary), node("p", result.remediation));
    return card;
  });
  $("findings-list").replaceChildren(...(cards.length ? cards : [node("p", "No failures were recorded in this run.")]));
}

function renderRuntime() {
  const cards = state.run.evidence.events.map((event) => {
    const card = node("article", undefined, "record");
    const title = node("div", undefined, "record-title");
    const tone = event.decision === "ALLOW" ? "pass" : event.decision === "BLOCK" ? "fail" : "neutral";
    title.append(node("strong", `${event.test_id || "Gateway"} · ${readable(event.gateway)}`), pill(readable(event.decision), tone));
    card.append(title, node("p", `${readable(event.rule)} · ${formatDate(event.timestamp)}`));
    return card;
  });
  $("runtime-list").replaceChildren(...(cards.length ? cards : [node("p", "No runtime decisions were recorded in this run.")]));
}

function options(select, rows, selected, placeholder) {
  select.replaceChildren(...(placeholder ? [new Option(placeholder, "")] : []),
    ...rows.map((run) => new Option(
      `${run.asset_name} · ${readable(run.profile)} · ${formatDate(run.created_at)}`, run.id,
    )));
  select.value = selected;
}

function renderHistory(comparisonId = "") {
  const current = state.run.evidence;
  const shown = state.history.some(({ id }) => id === current.id)
    ? state.history
    : [current, ...state.history];
  options($("history"), shown, current.id);
  const comparable = state.history.filter((run) => (
    run.asset_id === current.asset_id && run.basis === current.basis && run.id !== current.id
  ));
  options($("baseline"), comparable, comparisonId, "Choose a comparison run");
  syncControls();
}

function display(run) {
  state.run = run;
  renderOverview(run);
  renderRows();
  const moduleId = state.moduleId || run.score.modules.find((entry) => entry.failed)?.module_id;
  const selected = run.score.modules.find((entry) => entry.module_id === moduleId && entry.planned)
    || run.score.modules.find((entry) => entry.executed)
    || run.score.modules[0];
  if (selected) selectModule(selected.module_id);
  renderFindings();
  renderRuntime();
  renderHistory();
  $("comparison").hidden = true;
  $("empty").hidden = true;
  $("assessment").hidden = false;
  const url = new URL(location.href);
  url.searchParams.set("run", run.evidence.id);
  history.replaceState(null, "", url);
}

function renderComparison(before, after, comparison) {
  const chart = node("div", undefined, "comparison-chart");
  for (const [label, record] of [["Baseline", before], ["Target", after]]) {
    const block = node("div");
    const name = record.evidence.benchmark || record.evidence.external ? label : readable(record.evidence.profile);
    block.append(node("p", `${name} risk ${riskText(record.score.risk)}`));
    if (record.score.risk !== null) block.append(progress(record.score.risk, name, record.score.severity));
    chart.append(block);
  }
  const changes = node("ul");
  for (const change of comparison.changes) {
    changes.append(node("li", `${change.test_name} · ${readable(change.before)} → ${readable(change.after)}`));
  }
  $("comparison").replaceChildren(node("h3", "Assessment comparison"), chart, node("p",
    comparison.matched_coverage
      ? `${comparison.changes.length} checks changed across the same measured conditions.`
      : "Executed checks differ. The risk delta is unavailable.", "subtle"), changes);
  $("comparison").hidden = false;
}

async function refreshHistory() {
  state.history = await request(`${assessments}?limit=100`);
}

function presentationChoice(records) {
  for (let index = 0; index < records.length; index++) {
    const before = records[index];
    if (before.profile !== "baseline" || !(before.risk > 0)) continue;
    const after = records.slice(index + 1).find((record) => (
      record.asset_id === before.asset_id && record.basis === before.basis
      && record.profile === "protected" && record.risk !== null && record.risk < before.risk
    ));
    if (after) return { before, after };
  }
  return null;
}

for (const tab of tabs) tab.addEventListener("click", () => showView(tab.dataset.view));
$("history-button").addEventListener("click", () => {
  showView("history");
  $("history").focus();
});
$("history").addEventListener("change", () => act(async () => {
  const id = $("history").value;
  try {
    state.moduleId = null;
    display(await request(assessmentURL(id)));
  } catch (error) {
    $("history").value = state.run.evidence.id;
    throw error;
  }
}, "Loading saved assessment…"));
$("baseline").addEventListener("change", () => {
  $("comparison").hidden = true;
  syncControls();
});
$("compare-button").addEventListener("click", () => act(async () => {
  const target = state.run;
  const before = $("baseline").value;
  const [record, comparison] = await Promise.all([
    request(assessmentURL(before)),
    request(`${assessmentURL(target.evidence.id)}/comparison?baseline_id=${encodeURIComponent(before)}`),
  ]);
  renderComparison(record, target, comparison);
}, "Comparing saved evidence…"));

$("rerun-button").addEventListener("click", () => act(async () => {
  const { asset_id, profile } = state.run.evidence;
  const run = await request(`/ai-security/assets/${encodeURIComponent(asset_id)}/assessments`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ profile }),
  });
  await refreshHistory();
  display(run);
}, "Re-running the selected profile…"));

$("export-button").addEventListener("click", () => {
  const file = new Blob([JSON.stringify(state.run, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(file);
  const link = node("a");
  link.href = url;
  link.download = `assessment-${state.run.evidence.id}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

for (const button of demoButtons) button.addEventListener("click", () => act(async () => {
  const { baseline, protected: protectedRun, comparison } = await request(button.dataset.demo, { method: "POST" });
  await refreshHistory();
  state.moduleId = null;
  display(protectedRun);
  renderHistory(baseline.evidence.id);
  renderComparison(baseline, protectedRun, comparison);
  showView("history");
}, "Running both synthetic profiles…"));

act(async () => {
  await refreshHistory();
  const requested = new URLSearchParams(location.search).get("run");
  if (requested) {
    display(await request(assessmentURL(requested)));
    return;
  }
  const choice = presentationChoice(state.history);
  const id = choice?.after.id || state.history[0]?.id;
  if (!id) {
    $("empty").hidden = false;
    return;
  }
  const target = await request(assessmentURL(id));
  display(target);
  if (choice) {
    try {
      renderHistory(choice.before.id);
      const comparison = await request(`${assessmentURL(choice.after.id)}/comparison?baseline_id=${encodeURIComponent(choice.before.id)}`);
      const baseline = await request(assessmentURL(choice.before.id));
      renderComparison(baseline, target, comparison);
    } catch {
      // A partial benchmark remains useful even when no compatible retest exists.
      renderHistory("");
    }
  }
}, "Loading application assessments…");

const cloudPath = "/ai-security/cloud/art";
const cloud = { busy: false, timer: null, active: null };

async function refreshCloud() {
  clearTimeout(cloud.timer);
  try {
    const service = await request(cloudPath);
    if (!service.enabled) return;
    $("cloud-art").hidden = false;
    const job = service.latest;
    const active = job && ["queued", "running", "saving"].includes(job.status);
    cloud.active = active ? job.id : null;
    const stage = job ? {
      queued: "Queued", running: "Running", saving: "Saving measured evidence",
      complete: "Completed", cancelled: "Cancelled", error: "Execution failed",
    }[job.status] : "No runs yet";
    $("cloud-art-status").textContent = `${service.worker_ready ? "ART worker ready" : "ART worker unavailable"} · ${stage}`;
    $("cloud-art-run").disabled = cloud.busy || active || !service.worker_ready;
    $("cloud-art-cancel").hidden = !active;
    $("cloud-art-cancel").disabled = cloud.busy;
    const result = $("cloud-art-result");
    result.hidden = !job?.assessment_id;
    if (job?.assessment_id) result.href = `/assessment?run=${encodeURIComponent(job.assessment_id)}`;
    cloud.timer = setTimeout(refreshCloud, active ? 1000 : 8000);
  } catch {
    if (!$("cloud-art").hidden) {
      $("cloud-art-run").disabled = true;
      $("cloud-art-status").textContent = "Cloud benchmark status is temporarily unavailable.";
      cloud.timer = setTimeout(refreshCloud, 5000);
    }
  }
}

async function changeCloud(action) {
  if (cloud.busy) return;
  cloud.busy = true;
  $("cloud-art-run").disabled = true;
  $("cloud-art-cancel").disabled = true;
  try {
    await action();
    notice("");
  } catch (error) {
    notice(error.message || "Cloud benchmark request could not be completed.", true);
  } finally {
    cloud.busy = false;
    await refreshCloud();
  }
}

$("cloud-art-run").addEventListener("click", () => changeCloud(
  () => request(`${cloudPath}/jobs`, { method: "POST" }),
));
$("cloud-art-cancel").addEventListener("click", () => changeCloud(
  () => request(`${cloudPath}/jobs/${encodeURIComponent(cloud.active)}`, { method: "DELETE" }),
));
refreshCloud();

const unifiedPath = "/ai-security/unified";
const unified = { options: [], timer: null, busy: false, active: null };

function syncUnifiedPlan() {
  const asset = unified.options.find((item) => item.id === $("unified-asset").value);
  const selected = asset?.options.find((item) => item.profile === $("unified-profile").value);
  if (!selected) return;
  $("unified-requests").value = selected.max_requests;
  $("unified-tokens").value = selected.max_total_tokens;
  $("unified-requests").max = selected.max_requests;
  $("unified-tokens").max = selected.max_total_tokens;
  $("unified-budget").textContent = `Up to ${selected.scenarios} inference scenarios when supported · ${selected.timeout_seconds}s timeout · ${selected.plan.tasks.join(", ")}`;
  const supported = selected.plan.tasks.length > 0;
  $("unified-run").disabled = unified.busy || Boolean(unified.active) || !supported;
}

async function refreshUnified() {
  clearTimeout(unified.timer);
  try {
    const latest = await request(`${unifiedPath}/jobs/latest`);
    const job = latest.latest;
    const active = job && ["queued", "running", "saving"].includes(job.status);
    unified.active = active ? job.id : null;
    const label = job ? {
      queued: "Queued", running: "Executing", saving: "Validating and saving evidence",
      complete: "Completed", partial: "Completed with execution errors", error: "Execution failed", cancelled: "Cancelled",
    }[job.status] : "No unified runs yet";
    const workers = Object.entries(latest.worker_ready).map(([mode, ready]) => `${mode} ${ready ? "ready" : "offline"}`).join(" · ");
    $("unified-status").textContent = `${workers} · ${label}`;
    $("unified-cancel").hidden = !active;
    $("unified-cancel").disabled = unified.busy;
    const links = (job?.assessment_ids || []).map((id, index) => {
      const link = node("a", `View saved assessment ${index + 1}`);
      link.href = `/assessment?run=${encodeURIComponent(id)}`;
      return link;
    });
    $("unified-results").replaceChildren(...links);
    syncUnifiedPlan();
    unified.timer = setTimeout(refreshUnified, active ? 1000 : 8000);
  } catch {
    $("unified-status").textContent = "Unified assessment status is temporarily unavailable.";
    $("unified-run").disabled = true;
    unified.timer = setTimeout(refreshUnified, 5000);
  }
}

async function initialiseUnified() {
  try {
    const configuration = await request(`${unifiedPath}/options`);
    unified.options = configuration.assets.filter((asset) => asset.options.some((item) => item.plan.tasks.length));
    if (!unified.options.length) return;
    $("unified-cloud").hidden = false;
    const choices = unified.options.map((asset) => new Option(`${asset.name} · ${asset.options[0].plan.tasks.join(", ")}`, asset.id));
    $("unified-asset").replaceChildren(...choices);
    syncUnifiedPlan();
    await refreshUnified();
  } catch {
    // Unified cloud jobs are an optional service; imported and synthetic views remain available.
  }
}

$("unified-asset").addEventListener("change", syncUnifiedPlan);
$("unified-profile").addEventListener("change", syncUnifiedPlan);
$("unified-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (unified.busy || unified.active) return;
  unified.busy = true;
  syncUnifiedPlan();
  try {
    const body = { asset_id: $("unified-asset").value, profile: $("unified-profile").value };
    const requests = Number($("unified-requests").value);
    const tokens = Number($("unified-tokens").value);
    if (requests > 0) body.max_requests = requests;
    if (tokens > 0) body.max_total_tokens = tokens;
    await request(`${unifiedPath}/jobs`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    notice("");
  } catch (error) {
    notice(error.message || "The assessment could not be started.", true);
  } finally {
    unified.busy = false;
    await refreshUnified();
  }
});
$("unified-cancel").addEventListener("click", async () => {
  if (unified.busy || !unified.active) return;
  unified.busy = true;
  try {
    await request(`${unifiedPath}/jobs/${encodeURIComponent(unified.active)}`, { method: "DELETE" });
    notice("");
  } catch (error) {
    notice(error.message || "The assessment could not be cancelled.", true);
  } finally {
    unified.busy = false;
    await refreshUnified();
  }
});
initialiseUnified();
