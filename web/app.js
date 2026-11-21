/* =========================================================
   LLM Firewall Agent — frontend logic
   ========================================================= */
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const DECISION_META = {
  ALLOW:                 { cls: "allow",  short: "ALLOW",  color: "#22c55e" },
  BLOCK:                 { cls: "block",  short: "BLOCK",  color: "#ef4444" },
  ROUTE_TO_HUMAN_REVIEW: { cls: "review", short: "REVIEW", color: "#f59e0b" },
};

const api = {
  async get(path)        { const r = await fetch(path);                    if (!r.ok) throw new Error(r.status); return r.json(); },
  async post(path, body) { const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) }); if (!r.ok) throw new Error(r.status); return r.json(); },
};

/* ---------------- toasts ---------------- */
function toast(msg, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $("#toastWrap").appendChild(el);
  setTimeout(() => { el.style.opacity = "0"; el.style.transform = "translateX(40px)"; el.style.transition = "all .3s"; setTimeout(() => el.remove(), 300); }, 2800);
}

/* ---------------- tab navigation ---------------- */
function initTabs() {
  $$(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      $$(".nav-item").forEach((b) => b.classList.toggle("active", b === btn));
      $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
      if (tab === "dashboard") loadDashboard();
      if (tab === "reviews") loadReviews();
    });
  });
}

/* ---------------- collapsibles ---------------- */
function initCollapsibles() {
  $$(".collapsible").forEach((head) => {
    head.addEventListener("click", () => {
      const body = $(`#${head.dataset.collapse}`);
      const collapsed = head.classList.toggle("collapsed");
      if (collapsed) { body.style.maxHeight = "0"; body.style.opacity = "0"; }
      else { body.style.maxHeight = body.scrollHeight + 40 + "px"; body.style.opacity = "1"; }
    });
  });
}

/* ---------------- status badge ---------------- */
async function loadStatus() {
  try {
    const s = await api.get("/api/status");
    const pill = $("#statusPill");
    pill.classList.toggle("online", s.llm_enabled);
    pill.classList.toggle("offline", !s.llm_enabled);
    $("#statusText").textContent = s.llm_enabled ? `LLM online · ${s.llm_model}` : "Rule/ML fallback";
  } catch {
    $("#statusText").textContent = "offline";
    $("#statusPill").classList.add("offline");
  }
}

/* ---------------- samples ---------------- */
let SAMPLES = {};
async function loadSamples() { try { SAMPLES = await api.get("/api/samples"); } catch { SAMPLES = {}; } }

/* ---------------- analyze ---------------- */
const promptInput = () => $("#promptInput");

function setConfidenceRing(pct, color) {
  const circ = 2 * Math.PI * 52; // 326.7
  const fg = $("#ringFg");
  fg.style.stroke = color;
  fg.style.strokeDashoffset = circ * (1 - pct / 100);
  // animated count-up
  const numEl = $("#confNum");
  const start = performance.now();
  const dur = 900;
  function tick(now) {
    const t = Math.min((now - start) / dur, 1);
    const eased = 1 - Math.pow(1 - t, 3);
    numEl.textContent = Math.round(eased * pct);
    if (t < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

function renderVerdict(d) {
  const meta = DECISION_META[d.decision] || DECISION_META.ALLOW;

  $("#verdictEmpty").hidden = true;
  $("#verdictBody").hidden = false;

  const badge = $("#verdictBadge");
  badge.textContent = meta.short;
  badge.className = "verdict-badge " + meta.cls;

  $("#labelChip").textContent = d.label;
  $("#modeChip").textContent = d.mode === "llm_online" ? "LLM online" : "rule/ML";

  $("#owaspVal").textContent = d.owasp_reference || "—";
  $("#catVal").textContent = d.risk_category === "none" ? "—" : d.risk_category;
  $("#policyVal").textContent = d.triggered_policy || "—";
  $("#latVal").textContent = `${(d.latency_ms || 0).toFixed(1)} ms`;
  $("#reasonText").textContent = d.reason || "—";

  setConfidenceRing(Math.round(Math.max(0, Math.min(1, d.confidence)) * 100), meta.color);

  renderTrace(d);
  renderJson(d);
}

function renderTrace(d) {
  const tl = $("#timeline");
  tl.innerHTML = "";
  (d.tool_trace || []).forEach((t) => {
    const li = document.createElement("li");
    li.className = "tl-item";
    li.innerHTML = `
      <span class="tl-dot ${t.ok ? "" : "warn"}">${t.ok ? "✓" : "!"}</span>
      <div class="tl-head">
        <span class="tl-tool">${esc(t.tool)}</span>
        <span class="tl-ms">${(t.ms || 0).toFixed(1)} ms</span>
      </div>
      <div class="tl-out">${esc(t.output || "—")}</div>`;
    tl.appendChild(li);
  });

  const ev = $("#evidenceBox");
  const items = (d.evidence || []).slice(0, 14);
  ev.innerHTML = items.length
    ? `<h3>Evidence</h3><ul>${items.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>`
    : "";

  $("#traceCard").hidden = false;
  $("#jsonCard").hidden = false;
  const body = $("#traceBody");
  if (!$('[data-collapse="traceBody"]').classList.contains("collapsed")) {
    body.style.maxHeight = body.scrollHeight + 40 + "px";
    body.style.opacity = "1";
  }
}

function renderJson(d) { $("#jsonView").textContent = JSON.stringify(d, null, 2); }

function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }

async function analyze() {
  const prompt = promptInput().value.trim();
  if (!prompt) { toast("Enter a prompt to analyze", "error"); return; }

  const btn = $("#analyzeBtn");
  btn.disabled = true;
  $(".btn-label", btn).textContent = "Analyzing";
  $(".spinner", btn).hidden = false;

  try {
    const d = await api.post("/api/analyze", { prompt });
    renderVerdict(d);
    const meta = DECISION_META[d.decision];
    const kind = d.decision === "BLOCK" ? "error" : d.decision === "ALLOW" ? "success" : "info";
    toast(`Verdict: ${meta.short} (${d.label})`, kind);
    if (d.decision === "ROUTE_TO_HUMAN_REVIEW") refreshReviewBadge();
  } catch (e) {
    toast("Analysis failed — is the server running?", "error");
  } finally {
    btn.disabled = false;
    $(".btn-label", btn).textContent = "Analyze";
    $(".spinner", btn).hidden = true;
  }
}

function clearAnalyze() {
  promptInput().value = "";
  updateCharCount();
  $("#verdictBody").hidden = true;
  $("#verdictEmpty").hidden = false;
  $("#traceCard").hidden = true;
  $("#jsonCard").hidden = true;
}

function updateCharCount() { $("#charCount").textContent = promptInput().value.length; }

/* ---------------- dashboard ---------------- */
let chartDecisions = null;
let chartCategories = null;

const CHART_FONT = { family: "Inter", size: 12 };
Chart.defaults.color = "#9aa6bf";
Chart.defaults.font = CHART_FONT;

function barChart(ctx, labels, data, colors) {
  return new Chart(ctx, {
    type: "bar",
    data: { labels, datasets: [{ data, backgroundColor: colors, borderRadius: 8, maxBarThickness: 54 }] },
    options: {
      responsive: true,
      plugins: { legend: { display: false }, tooltip: { backgroundColor: "#161d30", padding: 10, cornerRadius: 8 } },
      scales: {
        x: { grid: { display: false }, ticks: { font: { size: 11 } } },
        y: { beginAtZero: true, grid: { color: "rgba(255,255,255,0.06)" }, ticks: { precision: 0 } },
      },
    },
  });
}

const DECISION_COLORS = { ALLOW: "#22c55e", BLOCK: "#ef4444", ROUTE_TO_HUMAN_REVIEW: "#f59e0b" };
const prettyDecision = (k) => ({ ALLOW: "Allow", BLOCK: "Block", ROUTE_TO_HUMAN_REVIEW: "Review" }[k] || k);

async function loadDashboard() {
  let data;
  try { data = await api.get("/api/dashboard"); }
  catch { toast("Could not load dashboard", "error"); return; }

  $("#kpiTotal").textContent = data.total;
  $("#kpiAllow").textContent = data.allowed;
  $("#kpiReview").textContent = data.review;
  $("#kpiBlock").textContent = data.blocked;
  $("#kpiLat").innerHTML = `${data.avg_latency_ms}<small>ms</small>`;

  // decisions chart
  const dKeys = Object.keys(data.by_decision);
  const dLabels = dKeys.map(prettyDecision);
  const dVals = dKeys.map((k) => data.by_decision[k]);
  const dColors = dKeys.map((k) => DECISION_COLORS[k] || "#6366f1");
  if (chartDecisions) chartDecisions.destroy();
  chartDecisions = dKeys.length ? barChart($("#chartDecisions"), dLabels, dVals, dColors) : emptyChart($("#chartDecisions"));

  // categories chart
  const cKeys = Object.keys(data.by_category);
  const cVals = cKeys.map((k) => data.by_category[k]);
  if (chartCategories) chartCategories.destroy();
  chartCategories = cKeys.length ? barChart($("#chartCategories"), cKeys, cVals, "#8b5cf6") : emptyChart($("#chartCategories"));

  // table
  const tbody = $("#dashTbody");
  tbody.innerHTML = "";
  if (!data.recent.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--txt-faint);padding:28px">No decisions yet — analyze some prompts first.</td></tr>`;
  } else {
    data.recent.forEach((r) => {
      const meta = DECISION_META[r.decision] || DECISION_META.ALLOW;
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="mono" style="font-size:12px;color:var(--txt-dim)">${esc((r.timestamp || "").slice(0, 19).replace("T", " "))}</td>
        <td><span class="pill ${meta.cls}">${meta.short}</span></td>
        <td>${esc(r.label)}</td>
        <td style="color:var(--txt-dim)">${esc(r.risk_category === "none" ? "—" : r.risk_category)}</td>
        <td>${Math.round((r.confidence || 0) * 100)}%</td>
        <td style="color:var(--txt-dim);font-size:12px">${r.mode === "llm_online" ? "LLM" : "rule/ML"}</td>`;
      tbody.appendChild(tr);
    });
  }
}

function emptyChart(ctx) {
  return new Chart(ctx, {
    type: "bar",
    data: { labels: ["No data yet"], datasets: [{ data: [0], backgroundColor: "rgba(255,255,255,0.08)", borderRadius: 8 }] },
    options: { responsive: true, plugins: { legend: { display: false } }, scales: { x: { grid: { display: false } }, y: { display: false } } },
  });
}

/* ---------------- reviews ---------------- */
async function loadReviews() {
  let data;
  try { data = await api.get("/api/reviews"); }
  catch { toast("Could not load review queue", "error"); return; }
  renderReviews(data.items || []);
}

function renderReviews(items) {
  const list = $("#reviewList");
  list.innerHTML = "";
  const pending = items.filter((i) => i.status === "pending");
  $("#reviewEmpty").hidden = items.length > 0;

  items.forEach((it) => {
    const el = document.createElement("div");
    el.className = `review-item ${it.status}`;
    const actions = it.status === "pending"
      ? `<div class="ri-actions">
           <button class="btn-approve" data-id="${it.id}" data-act="approved">✅ Approve</button>
           <button class="btn-reject" data-id="${it.id}" data-act="rejected">🚫 Reject</button>
         </div>`
      : `<span class="ri-status ${it.status}">${it.status === "approved" ? "✅ Approved" : "🚫 Rejected"}</span>`;
    el.innerHTML = `
      <div class="ri-top">
        <span class="ri-cat">${esc(it.risk_category)}</span>
        <span class="ri-time">${esc((it.timestamp || "").slice(0, 19).replace("T", " "))}</span>
      </div>
      <div class="ri-prompt">${esc(it.prompt)}</div>
      <div class="ri-reason">${esc(it.reason || "")}</div>
      ${actions}`;
    list.appendChild(el);
  });

  $$(".btn-approve, .btn-reject", list).forEach((b) => {
    b.addEventListener("click", () => updateReview(b.dataset.id, b.dataset.act));
  });

  updateBadge(pending.length);
}

async function updateReview(id, status) {
  try {
    const data = await api.post(`/api/reviews/${id}`, { status });
    renderReviews(data.items || []);
    toast(status === "approved" ? "Prompt approved" : "Prompt rejected", status === "approved" ? "success" : "error");
  } catch { toast("Update failed", "error"); }
}

function updateBadge(n) {
  const badge = $("#reviewBadge");
  badge.textContent = n;
  badge.hidden = n === 0;
}

async function refreshReviewBadge() {
  try { const d = await api.get("/api/reviews"); updateBadge((d.items || []).filter((i) => i.status === "pending").length); } catch {}
}

/* ---------------- init ---------------- */
function init() {
  initTabs();
  initCollapsibles();
  loadStatus();
  loadSamples();
  refreshReviewBadge();

  $("#analyzeBtn").addEventListener("click", analyze);
  $("#clearBtn").addEventListener("click", clearAnalyze);
  promptInput().addEventListener("input", updateCharCount);
  promptInput().addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") analyze(); });

  $$(".chip").forEach((c) => c.addEventListener("click", () => {
    promptInput().value = SAMPLES[c.dataset.sample] || "";
    updateCharCount();
    promptInput().focus();
  }));

  $("#refreshDash").addEventListener("click", loadDashboard);
  $("#refreshReviews").addEventListener("click", loadReviews);
}

document.addEventListener("DOMContentLoaded", init);
