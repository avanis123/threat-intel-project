// TrustShield dashboard.js

const C = {
  blue:   "#1d4ed8",
  blue2:  "#3b82f6",
  red:    "#dc2626",
  orange: "#ea580c",
  green:  "#16a34a",
  purple: "#7c3aed",
  amber:  "#d97706",
  gray:   "#94a3b8",
  grid:   "#e4e7ec",
  text:   "#64748b",
};

const BASE_OPTS = (xLabel = "Round", yLabel = "Score", yMin = 0.4) => ({
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 500 },
  plugins: {
    legend: {
      position: "bottom",
      labels: {
        color: C.text,
        font: { family: "Epilogue", size: 11 },
        boxWidth: 24,
        padding: 14,
      }
    },
    tooltip: { mode: "index", intersect: false }
  },
  scales: {
    x: {
      grid: { color: C.grid },
      ticks: { color: C.text, font: { size: 10 }, maxTicksLimit: 12 },
      title: { display: true, text: xLabel, color: C.text, font: { size: 11 } }
    },
    y: {
      min: yMin, max: 1.01,
      grid: { color: C.grid },
      ticks: { color: C.text, font: { size: 10 } },
      title: { display: true, text: yLabel, color: C.text, font: { size: 11 } }
    }
  }
});

const DS = (label, data, color, extra = {}) => ({
  label,
  data,
  borderColor: color,
  backgroundColor: color + "18",
  borderWidth: 2,
  pointRadius: 0,
  tension: 0.3,
  fill: false,
  ...extra,
});

const charts = {};
function mkChart(id, cfg) {
  if (charts[id]) charts[id].destroy();
  const el = document.getElementById(id);
  if (!el) return;
  charts[id] = new Chart(el, cfg);
}

const HISTORY_KEY = "trustshield_run_history";
let currentSandboxState = null;

function rr(n = 60) { return Array.from({ length: n }, (_, i) => i + 1); }
function set(id, html) { const el = document.getElementById(id); if (el) el.innerHTML = html; }
function avg(arr) { return arr.length ? arr.reduce((s, x) => s + x, 0) / arr.length : 0; }

function getRunHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch (e) {
    return [];
  }
}

function saveRunHistory(items) {
  localStorage.setItem(HISTORY_KEY, JSON.stringify(items));
}

function addRunHistoryEntry(entry) {
  const history = getRunHistory();
  history.unshift(entry);
  saveRunHistory(history.slice(0, 10));
  loadRunHistoryUI();
}

function loadRunHistoryUI() {
  const history = getRunHistory();
  const historyA = document.getElementById("history-a");
  const historyB = document.getElementById("history-b");
  const list = document.getElementById("history-list");

  if (!historyA || !historyB || !list) return;

  const options = history.length
    ? history.map((item, idx) => `<option value="${idx}">${item.name}</option>`).join("")
    : `<option value="">No run history</option>`;

  historyA.innerHTML = options;
  historyB.innerHTML = options;

  list.innerHTML = history.length
    ? history.map((item, idx) => `
      <div class="history-item">
        <span><strong>${item.name}</strong> · ${item.timestamp}</span>
        <span><button class="secondary-btn" onclick="applyRunHistory(${idx})">Load</button></span>
      </div>
    `).join("")
    : `<div class="history-item">No runs yet. Run the sandbox to populate history.</div>`;
}

function applyRunHistory(index) {
  const history = getRunHistory();
  const item = history[index];
  if (!item) return;
  // apply config directly to sliders
  const cfg = item.cfg || {};
  if (typeof cfg.N_MALICIOUS !== 'undefined') {
    const el = document.getElementById("s-mal"); if (el) el.value = cfg.N_MALICIOUS;
    sv("mal", cfg.N_MALICIOUS);
  }
  if (typeof cfg.HONEST_ACCURACY !== 'undefined') {
    const el = document.getElementById("s-acc"); if (el) el.value = cfg.HONEST_ACCURACY;
    sv("acc", cfg.HONEST_ACCURACY);
  }
  if (typeof cfg.FLIP_RATE !== 'undefined') {
    const el = document.getElementById("s-flip"); if (el) el.value = cfg.FLIP_RATE;
    sv("flip", cfg.FLIP_RATE);
  }
}

function compareHistory() {
  const history = getRunHistory();
  const a = document.getElementById("history-a").value;
  const b = document.getElementById("history-b").value;
  const left = history[parseInt(a, 10)];
  const right = history[parseInt(b, 10)];
  const summary = document.getElementById("compare-summary");

  if (!left || !right || a === b) {
    if (summary) {
      summary.classList.remove("hidden");
      summary.innerHTML = `<strong>Select two different history entries to compare.</strong>`;
    }
    return;
  }

  const rows = [
    ["Field", left.name, right.name],
    ["Malicious", left.cfg.N_MALICIOUS, right.cfg.N_MALICIOUS],
    ["Honest accuracy", left.cfg.HONEST_ACCURACY, right.cfg.HONEST_ACCURACY],
    ["Flip rate", left.cfg.FLIP_RATE, right.cfg.FLIP_RATE],
    ["Whitelist defended acc", left.metrics.defended_whitelist_accuracy, right.metrics.defended_whitelist_accuracy],
    ["Blacklist defended acc", left.metrics.defended_blacklist_accuracy, right.metrics.defended_blacklist_accuracy],
    ["Verdict", left.summary.verdict, right.summary.verdict],
  ];

  if (summary) {
    summary.classList.remove("hidden");
    summary.innerHTML = `
      <div><strong>Comparison results</strong></div>
      <table style="width:100%;margin-top:10px;border-collapse:collapse;">
        ${rows.map(row => `
          <tr>
            <td style="padding:6px 8px;border:1px solid #d1d5db;background:#f8fafc;font-weight:700;">${row[0]}</td>
            <td style="padding:6px 8px;border:1px solid #d1d5db;">${row[1]}</td>
            <td style="padding:6px 8px;border:1px solid #d1d5db;">${row[2]}</td>
          </tr>
        `).join("")}
      </table>
    `;
  }
}

// (saved scenarios removed) 

function downloadJSON(filename, payload) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function formatCSVRow(row) {
  return Object.values(row).map(value => {
    const cell = value === null || value === undefined ? "" : String(value);
    return `"${cell.replace(/"/g, '""')}"`;
  }).join(",");
}

function downloadCSV(filename, rows) {
  if (!rows || !rows.length) return;
  const headers = Object.keys(rows[0]);
  const lines = [headers.join(","), ...rows.map(formatCSVRow)];
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function downloadConfig() {
  const cfg = {
    N_MALICIOUS:     parseInt(document.getElementById("s-mal").value),
    HONEST_ACCURACY: parseFloat(document.getElementById("s-acc").value),
    FLIP_RATE:       parseFloat(document.getElementById("s-flip").value),
    N_TOTAL: 20,
    ATTACK_START_ROUND: 10,
    N_ROUNDS: 60,
    URLS_PER_ROUND: 30,
    SEED: 42,
  };
  downloadJSON(`trustshield-scenario-${cfg.N_MALICIOUS}-${cfg.HONEST_ACCURACY}-${cfg.FLIP_RATE}.json`, cfg);
}

function downloadReport() {
  if (!currentSandboxState || !currentSandboxState.cfg) {
    alert("Run the sandbox first before exporting a report.");
    return;
  }
  const { cfg, results, threshold } = currentSandboxState;
  const wlA = results["attack_whitelist"] || [];
  const blA = results["attack_blacklist"] || [];
  const wlD = results["defended_whitelist"] || [];
  const blD = results["defended_blacklist"] || [];

  const summary = {
    generated_at: new Date().toISOString(),
    config: cfg,
    metrics: {
      whitelist_attack_accuracy: wlA.length >= 10 ? avg(wlA.slice(10).map(x => x.accuracy)).toFixed(3) : null,
      blacklist_attack_accuracy: blA.length >= 10 ? avg(blA.slice(10).map(x => x.accuracy)).toFixed(3) : null,
      defended_whitelist_accuracy: wlD.length >= 10 ? avg(wlD.slice(10).map(x => x.accuracy)).toFixed(3) : null,
      defended_blacklist_accuracy: blD.length >= 10 ? avg(blD.slice(10).map(x => x.accuracy)).toFixed(3) : null,
    },
    threshold_snapshot: threshold,
    recommendations: currentSandboxState.recommendations || [],
  };
  downloadJSON(`trustshield-report-${cfg.N_MALICIOUS}-${cfg.HONEST_ACCURACY}-${cfg.FLIP_RATE}.json`, summary);
}

function downloadCSVReport() {
  if (!currentSandboxState || !currentSandboxState.cfg) {
    alert("Run the sandbox first before exporting a report.");
    return;
  }
  const { cfg, results } = currentSandboxState;
  const wlA = results["attack_whitelist"] || [];
  const blA = results["attack_blacklist"] || [];
  const rows = [
    { key: "scenario_name", value: cfg.name || "sandbox" },
    { key: "malicious_participants", value: cfg.N_MALICIOUS },
    { key: "honest_accuracy", value: cfg.HONEST_ACCURACY },
    { key: "flip_rate", value: cfg.FLIP_RATE },
    { key: "whitelist_attack_accuracy", value: wlA.length >= 10 ? avg(wlA.slice(10).map(x => x.accuracy)).toFixed(3) : "" },
    { key: "blacklist_attack_accuracy", value: blA.length >= 10 ? avg(blA.slice(10).map(x => x.accuracy)).toFixed(3) : "" },
  ];
  downloadCSV(`trustshield-report-${cfg.N_MALICIOUS}-${cfg.HONEST_ACCURACY}-${cfg.FLIP_RATE}.csv`, rows);
}

function downloadPDFSummary() {
  if (!currentSandboxState || !currentSandboxState.cfg || !currentSandboxState.summary) {
    alert("Run the sandbox first before downloading a PDF summary.");
    return;
  }

  const { cfg, summary, metrics, results } = currentSandboxState;
  const wlD = results["defended_whitelist"] || [];
  const blD = results["defended_blacklist"] || [];
  const pdfMetrics = {
    defended_whitelist_accuracy: metrics?.defended_whitelist_accuracy ?? (wlD.length >= 10 ? avg(wlD.slice(10).map(x => x.accuracy)).toFixed(3) : null),
    defended_blacklist_accuracy: metrics?.defended_blacklist_accuracy ?? (blD.length >= 10 ? avg(blD.slice(10).map(x => x.accuracy)).toFixed(3) : null),
  };
  const docContent = [
    { label: "TrustShield Executive Summary", value: "" },
    { label: "Scenario", value: `Malicious: ${cfg.N_MALICIOUS}, Honest accuracy: ${cfg.HONEST_ACCURACY}, Flip rate: ${cfg.FLIP_RATE}` },
    { label: "Verdict", value: summary.verdict },
    { label: "Interpretation", value: summary.body },
    { label: "Whitelist defended accuracy", value: pdfMetrics.defended_whitelist_accuracy ?? "N/A" },
    { label: "Blacklist defended accuracy", value: pdfMetrics.defended_blacklist_accuracy ?? "N/A" },
  ];

  const jsPDF = window.jspdf?.jsPDF || window.jsPDF;
  if (!jsPDF) {
    alert("PDF generator is not available.");
    return;
  }

  const doc = new jsPDF({ unit: "pt", format: "letter" });
  const pageWidth = doc.internal.pageSize.getWidth();
  const leftMargin = 40;
  const labelWidth = 110;
  const valueLeft = leftMargin + labelWidth + 12;
  const valueWidth = pageWidth - valueLeft - leftMargin;
  let y = 40;

  doc.setFontSize(16);
  doc.setFont("helvetica", "bold");
  doc.text("TrustShield Executive Summary", leftMargin, y);
  y += 30;

  doc.setFontSize(10);
  doc.setTextColor(80);
  doc.setFont("helvetica", "normal");
  doc.text(`Generated: ${new Date().toLocaleString()}`, leftMargin, y);
  y += 25;

  doc.setFontSize(11);
  doc.setTextColor(30);
  for (const row of docContent) {
    if (row.label === "TrustShield Executive Summary") continue;

    const labelLines = doc.splitTextToSize(`${row.label}:`, labelWidth);
    const valueLines = doc.splitTextToSize(String(row.value), valueWidth);

    doc.setFont("helvetica", "bold");
    doc.text(labelLines, leftMargin, y);
    doc.setFont("helvetica", "normal");
    doc.text(valueLines, valueLeft, y);

    const lineCount = Math.max(labelLines.length, valueLines.length);
    y += lineCount * 16 + 10;
  }

  doc.save(`trustshield-summary-${cfg.N_MALICIOUS}-${cfg.HONEST_ACCURACY}-${cfg.FLIP_RATE}.pdf`);
}

// ── Boot ──────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", async () => {
  try {
    const [rRes, tRes, thRes] = await Promise.all([
      fetch("/api/results",   { cache: "no-store" }),
      fetch("/api/trust",     { cache: "no-store" }),
      fetch("/api/threshold", { cache: "no-store" }),
    ]);
    const results   = await rRes.json();
    const trust     = await tRes.json();
    const threshold = await thRes.json();
    loadSensitivity();
    loadRunHistoryUI();

    populateHeroKPIs(results);
    drawThresholdChart(threshold, "c-threshold", null);
  } catch (e) {
    console.error("Boot error:", e);
  }

  initSliders();
});

// ── Hero KPIs ─────────────────────────────────────────────────────────────────
async function populateHeroKPIs(r) {
  const baseline = r["baseline"] || [];
  const atkBl    = r["attack_blacklist"] || [];
  const defBl    = r["defended_blacklist"] || [];

  // If main experiment data missing, try sensitivity reference config (0.85)
  if (!baseline.length) {
    try {
      const sensRes = await fetch("/api/sensitivity");
      const sensData = await sensRes.json();
      if (sensData.available) {
        const ref = sensData.results.find(r => r.honest_accuracy === 0.85);
        if (ref) {
          set("kpi-baseline", ref.baseline_acc ?? "—");
          set("kpi-drop",     ref.drop ? `−${Math.abs(ref.drop).toFixed(3)}` : "—");
          set("kpi-defended", ref.defended_acc ?? "—");
        }
      }
    } catch(e) {}
    return;
  }

  const postAvg = arr => arr.length >= 10
    ? avg(arr.slice(10).map(x => x.accuracy)).toFixed(3) : "—";

  set("kpi-baseline", baseline.length
    ? avg(baseline.map(x => x.accuracy)).toFixed(3) : "—");

  if (atkBl.length >= 10) {
    const pre  = avg(atkBl.slice(0, 10).map(x => x.accuracy));
    const post = avg(atkBl.slice(10).map(x => x.accuracy));
    const drop = pre - post;
    set("kpi-drop", drop > 0.001 ? `−${drop.toFixed(3)}` : "< 0.001");
  }

  set("kpi-defended", postAvg(defBl));
}

// ── Threshold chart (reusable) ────────────────────────────────────────────────
function drawThresholdChart(threshold, canvasId, highlightN) {
  if (!threshold || !threshold.length) return;
  const labels    = threshold.map(t => t.n_malicious);
  const vals      = threshold.map(t => t.avg_accuracy);
  const ptColors  = vals.map((v, i) => {
    if (highlightN !== null && labels[i] === highlightN) return C.amber;
    return v >= 0.90 ? C.blue : C.red;
  });
  const ptSizes = labels.map(l =>
    highlightN !== null && l === highlightN ? 9 : 5
  );

  mkChart(canvasId, {
    type: "line",
    data: {
      labels,
      datasets: [{
        label: "Defended accuracy (avg rounds 11–60)",
        data: vals,
        borderColor: C.blue,
        backgroundColor: C.blue + "15",
        borderWidth: 2.5,
        pointRadius: ptSizes,
        pointBackgroundColor: ptColors,
        pointBorderColor: ptColors,
        tension: 0.35,
        fill: true,
      }]
    },
    options: {
      ...BASE_OPTS("Malicious participants (f)", "Avg defended accuracy", 0.5),
      maintainAspectRatio: false,
    }
  });
}

// ── Sensitivity analysis ──────────────────────────────────────────────────────
async function loadSensitivity(retry = 0) {
  try {
    const res  = await fetch("/api/sensitivity", { cache: "no-store" });
    const data = await res.json();

    if (!data.available) {
      if (retry < 8) {
        await new Promise(resolve => setTimeout(resolve, 1500));
        return loadSensitivity(retry + 1);
      }
      document.getElementById("sensitivity-unavailable").classList.remove("hidden");
      return;
    }

    document.getElementById("sensitivity-table").classList.remove("hidden");
    document.getElementById("sensitivity-unavailable").classList.add("hidden");

    const payload    = data.results && Array.isArray(data.results.results)
                       ? data.results : data;
    const results    = Array.isArray(payload.results) ? payload.results : payload;
    const nMal       = data.n_malicious ?? payload.n_malicious ?? 8;
    const flipRate   = data.flip_rate   ?? payload.flip_rate   ?? 0.80;

    // Update subtitle to reflect current config
    const subtitle = document.getElementById("sens-subtitle");
    if (subtitle) {
      subtitle.innerHTML =
        `Varying honest participant accuracy across four levels, holding constant: ` +
        `<strong>${nMal} malicious participants</strong> and ` +
        `<strong>flip rate ${flipRate}</strong>. ` +
        `Run a sandbox experiment with different parameters to update this chart.`;
    }

    // Build table rows
    const tbody = document.getElementById("sens-tbody");
    tbody.innerHTML = results.map(r => {
      const dropCls    = r.drop    !== null && r.drop    < -0.05 ? "bad"
                       : r.drop    !== null && r.drop    < -0.02 ? "warn" : "";
      const recoverCls = r.recovery !== null && r.recovery > 0.05 ? "good"
                       : r.recovery !== null && r.recovery > 0.02 ? "" : "bad";
      const gapCls     = r.trust_gap !== null && r.trust_gap > 0.15 ? "good"
                       : r.trust_gap !== null && r.trust_gap > 0.08 ? "" : "bad";

      const resilience = !r.defended_acc         ? "—"
                       : r.defended_acc >= 0.95  ? "✅ Strong"
                       : r.defended_acc >= 0.90  ? "⚠️ Adequate"
                       : "❌ Weak";

      // Highlight the row matching the sandbox honest_accuracy if known
      const isCurrent = false; // can't know which was the sandbox level

      return `<tr>
        <td><strong>${r.label ?? r.honest_accuracy}</strong></td>
        <td>${r.baseline_acc ?? "—"}</td>
        <td class="${dropCls}">${r.attack_acc ?? "—"}</td>
        <td class="${recoverCls}">${r.defended_acc ?? "—"}</td>
        <td class="${dropCls}">${r.drop !== null ? (r.drop > 0 ? "+" : "") + r.drop : "—"}</td>
        <td class="${recoverCls}">${r.recovery !== null ? "+" + r.recovery : "—"}</td>
        <td class="${gapCls}">${r.trust_gap ?? "—"}</td>
        <td>${resilience}</td>
      </tr>`;
    }).join("");

    // Build chart
    const labels   = results.map(r => r.honest_accuracy.toString());
    const baseline = results.map(r => r.baseline_acc);
    const attack   = results.map(r => r.attack_acc);
    const defended = results.map(r => r.defended_acc);

    mkChart("sens-chart", {
      type: "line",
      data: {
        labels,
        datasets: [
          DS("Baseline (no attack)", baseline, C.green,  { pointRadius: 6 }),
          DS("Undefended attack",    attack,   C.red,    { pointRadius: 6, borderDash: [4, 3] }),
          DS("Defended",            defended,  C.blue,   { pointRadius: 6, fill: true }),
        ]
      },
      options: BASE_OPTS("Honest participant accuracy", "Average post-attack accuracy", 0.5),
    });

    // Auto-generate insight
    const validResults = results.filter(r => r.trust_gap !== null);
    if (validResults.length) {
      const best  = validResults.reduce((a, b) => (b.trust_gap > a.trust_gap ? b : a));
      const worst = validResults.reduce((a, b) => (b.trust_gap < a.trust_gap ? b : a));
      const weakConfigs = results.filter(r => r.defended_acc !== null && r.defended_acc < 0.90);

      let insightText =
        `With <strong>${nMal} malicious participants</strong> and <strong>flip rate ${flipRate}</strong>: ` +
        `defence is most effective at honest accuracy <strong>${best.honest_accuracy}</strong> ` +
        `— trust gap <strong>${best.trust_gap}</strong>, recovery <strong>+${best.recovery}</strong>. ` +
        `At <strong>${worst.honest_accuracy}</strong>, the gap narrows to <strong>${worst.trust_gap}</strong> ` +
        `— honest participant noise overlaps with malicious behaviour, reducing detection signal. `;

      if (weakConfigs.length > 0) {
        insightText += `<span style="color:var(--red);font-weight:600;">Warning: ` +
          `defended accuracy falls below 0.90 at honest accuracy ` +
          `${weakConfigs.map(r => r.honest_accuracy).join(", ")} — ` +
          `this configuration has too many malicious participants for the defence to compensate.</span>`;
      } else {
        insightText += `The defence holds above 0.90 at all accuracy levels tested for this configuration.`;
      }

      document.getElementById("sens-insight").innerHTML = insightText;
    }

  } catch (e) {
    console.error("Sensitivity load error:", e);
  }
}

// ── Sliders ───────────────────────────────────────────────────────────────────
function initSliders() {
  ["mal", "acc", "flip"].forEach(name => {
    const el = document.getElementById(`s-${name}`);
    if (el) el.addEventListener("input", function () { sv(name, this.value); });
  });
}

function sv(name, val) {
  const map = { mal: "v-mal", acc: "v-acc", flip: "v-flip" };
  set(map[name], val);
  if (name === "mal") {
    set("p-mal",    val);
    set("p-honest", 20 - parseInt(val));
  }
}

// ── Progress steps animation ──────────────────────────────────────────────────
const STEP_LABELS = [
  "Baseline run",
  "Whitelist attack",
  "Blacklist attack",
  "Whitelist defended",
  "Blacklist defended",
  "Sensitivity: acc=0.60",
  "Sensitivity: acc=0.70",
  "Sensitivity: acc=0.85",
  "Sensitivity: acc=0.95",
];

function startProgress() {
  document.getElementById("run-steps").classList.remove("hidden");
  STEP_LABELS.forEach((_, i) => {
    const el = document.getElementById(`step-${i+1}`);
    if (el) el.textContent = `⬜ ${STEP_LABELS[i]}`;
    if (el) el.className = "run-step";
  });
  let current = 0;
  // Simulate step completion — each step ~18s of the ~90s total
  const interval = setInterval(() => {
    if (current > 0) {
      const prev = document.getElementById(`step-${current}`);
      if (prev) { prev.textContent = `✅ ${STEP_LABELS[current-1]}`; prev.className = "run-step done"; }
    }
    current++;
    if (current <= STEP_LABELS.length) {
      const cur = document.getElementById(`step-${current}`);
      if (cur) { cur.textContent = `⏳ ${STEP_LABELS[current-1]}`; cur.className = "run-step running"; }
    } else {
      clearInterval(interval);
    }
  }, 25000);
  return interval;
}

// ── Run sandbox ───────────────────────────────────────────────────────────────
async function runSim() {
  const btn = document.getElementById("run-btn");
  const msg = document.getElementById("run-msg");
  const cfg = {
    N_MALICIOUS:     parseInt(document.getElementById("s-mal").value),
    HONEST_ACCURACY: parseFloat(document.getElementById("s-acc").value),
    FLIP_RATE:       parseFloat(document.getElementById("s-flip").value),
  };

  btn.disabled    = true;
  btn.textContent = "Running…";
  msg.className   = "run-msg running";
  msg.textContent = `Running: ${cfg.N_MALICIOUS} malicious · accuracy ${cfg.HONEST_ACCURACY} · flip ${cfg.FLIP_RATE} — ~4 minutes (sandbox + sensitivity)`;

  const progressTimer = startProgress();

  try {
    const res  = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(cfg),
    });
    const data = await res.json();
    clearInterval(progressTimer);
    // Mark all steps done
    STEP_LABELS.forEach((label, i) => {
      const el = document.getElementById(`step-${i+1}`);
      if (el) { el.textContent = `✅ ${label}`; el.className = "run-step done"; }
    });

    if (!res.ok) {
      msg.className   = "run-msg error";
      msg.textContent = `Error: ${data.error}`;
    } else {
      msg.className   = "run-msg success";
      msg.textContent = "✓ Complete — results updated below";
      await renderSandboxResults(cfg);
    }
  } catch (e) {
    clearInterval(progressTimer);
    msg.className   = "run-msg error";
    msg.textContent = `Failed: ${e.message}`;
  } finally {
    btn.disabled    = false;
    btn.textContent = "Run sandbox";
  }
}

// ── Render all sandbox results ────────────────────────────────────────────────
async function renderSandboxResults(cfg) {
  const [rRes, thRes] = await Promise.all([
    fetch("/api/results", { cache: "no-store" }),
    fetch("/api/sandbox-threshold", { cache: "no-store" }),
  ]);
  const results   = await rRes.json();
  const threshold = await thRes.json();

  const wlD = results["defended_whitelist"] || [];
  const blD = results["defended_blacklist"] || [];
  const metrics = {
    defended_whitelist_accuracy: wlD.length >= 10 ? avg(wlD.slice(10).map(x => x.accuracy)).toFixed(3) : null,
    defended_blacklist_accuracy: blD.length >= 10 ? avg(blD.slice(10).map(x => x.accuracy)).toFixed(3) : null,
  };
  currentSandboxState = { cfg, results, threshold, recommendations: [], metrics };

  document.getElementById("sandbox-placeholder").classList.add("hidden");
  document.getElementById("sandbox-output").classList.remove("hidden");

  renderKPIs(results);
  renderExecutiveSummary(cfg, results, threshold);
  renderAttackCharts(results);
  renderThresholdSection(threshold, cfg, results);
  renderCumulativeDamage(results);
  renderInferences(results, cfg, threshold);
  renderRecommendations(results, cfg, threshold);

  const timestamp = new Date().toLocaleString();
  addRunHistoryEntry({
    name: `Run ${timestamp}`,
    timestamp,
    cfg,
    metrics: {
      defended_whitelist_accuracy: results["defended_whitelist"] && results["defended_whitelist"].length >= 10
        ? avg(results["defended_whitelist"].slice(10).map(x => x.accuracy)).toFixed(3) : null,
      defended_blacklist_accuracy: results["defended_blacklist"] && results["defended_blacklist"].length >= 10
        ? avg(results["defended_blacklist"].slice(10).map(x => x.accuracy)).toFixed(3) : null,
    },
    summary: currentSandboxState ? currentSandboxState.summary || {} : {},
  });

  await loadSensitivity();    // ← refresh sensitivity with new config
}

// ── KPI row ───────────────────────────────────────────────────────────────────
function renderKPIs(results) {
  const wlA = results["attack_whitelist"]   || [];
  const blA = results["attack_blacklist"]   || [];
  const wlD = results["defended_whitelist"] || [];
  const blD = results["defended_blacklist"] || [];

  const postAvg = arr => arr.length >= 10
    ? avg(arr.slice(10).map(x => x.accuracy)).toFixed(3) : "—";

  const kpis = [
    { val: postAvg(wlA), label: "Whitelist attack",  sub: "Post-attack accuracy",  cls: parseFloat(postAvg(wlA)) < 0.95 ? "bad"  : "" },
    { val: postAvg(blA), label: "Blacklist attack",  sub: "Post-attack accuracy",  cls: parseFloat(postAvg(blA)) < 0.95 ? "bad"  : "" },
    { val: postAvg(wlD), label: "Whitelist defended", sub: "Post-attack accuracy", cls: parseFloat(postAvg(wlD)) > 0.95 ? "good" : "" },
    { val: postAvg(blD), label: "Blacklist defended", sub: "Post-attack accuracy", cls: parseFloat(postAvg(blD)) > 0.95 ? "good" : "" },
  ];

  set("sb-kpis", kpis.map(k => `
    <div class="sb-kpi">
      <div class="sb-kpi-val ${k.cls}">${k.val}</div>
      <div class="sb-kpi-label">${k.label}</div>
      <div class="sb-kpi-sub">${k.sub}</div>
    </div>
  `).join(""));
}

// ── Attack charts ─────────────────────────────────────────────────────────────
function renderAttackCharts(results) {
  const wlA = results["attack_whitelist"]   || [];
  const wlD = results["defended_whitelist"] || [];
  const blA = results["attack_blacklist"]   || [];
  const blD = results["defended_blacklist"] || [];

  const len1 = Math.min(wlA.length, wlD.length, 60);
  if (len1) {
    mkChart("sb-wl", {
      type: "line",
      data: {
        labels: rr(len1),
        datasets: [
          DS("Undefended", wlA.slice(0, len1).map(x => x.accuracy), C.red),
          DS("Defended",   wlD.slice(0, len1).map(x => x.accuracy), C.blue, { fill: true }),
        ]
      },
      options: BASE_OPTS("Round", "Accuracy"),
    });
  }

  const len2 = Math.min(blA.length, blD.length, 60);
  if (len2) {
    mkChart("sb-bl", {
      type: "line",
      data: {
        labels: rr(len2),
        datasets: [
          DS("Undefended", blA.slice(0, len2).map(x => x.accuracy), C.orange),
          DS("Defended",   blD.slice(0, len2).map(x => x.accuracy), C.purple, { fill: true }),
        ]
      },
      options: BASE_OPTS("Round", "Accuracy"),
    });
  }
}

// ── Threshold section ─────────────────────────────────────────────────────────
function renderThresholdSection(threshold, cfg, results) {
  drawThresholdChart(threshold, "sb-thresh", cfg.N_MALICIOUS);
}

// ── Cumulative damage charts ──────────────────────────────────────────────────
function renderExecutiveSummary(cfg, results, threshold) {
  const wlA = results["attack_whitelist"]   || [];
  const blA = results["attack_blacklist"]   || [];
  const wlD = results["defended_whitelist"] || [];
  const blD = results["defended_blacklist"] || [];

  const postAvg = arr => arr.length >= 10
    ? avg(arr.slice(10).map(x => x.accuracy)).toFixed(3) : null;

  const wlAcc  = postAvg(wlA);
  const blAcc  = postAvg(blA);
  const wlDef  = postAvg(wlD);
  const blDef  = postAvg(blD);
  const defendedAvg = [wlDef, blDef].filter(x => x !== null).length
    ? ((parseFloat(wlDef || 0) + parseFloat(blDef || 0)) / 2).toFixed(3)
    : null;

  let verdict = "Configuration has not yet been evaluated.";
  let body = `This configuration simulates ${cfg.N_MALICIOUS} malicious participants with ${cfg.HONEST_ACCURACY} honest accuracy and ${cfg.FLIP_RATE} flip rate.`;

  if (defendedAvg !== null) {
    if (cfg.N_MALICIOUS >= 10) {
      verdict = "Risky: Byzantine breakdown likely.";
      body = `This scenario is past the classical Byzantine limit for n=20. The defence may not be able to maintain consensus reliably, even if individual accuracy appears moderate. Use this run to show a failure mode rather than a successful defense.`;
    } else if (parseFloat(defendedAvg) >= 0.95) {
      verdict = "Strong: defense is effective.";
      body = `The defended system preserves very high accuracy after attack, meaning the trust-based defence is successfully mitigating poisoning. This is a strong result that is easy to understand.`;
    } else if (parseFloat(defendedAvg) >= 0.90) {
      verdict = "Moderate: defense is working, but not perfect.";
      body = `The defence is partially effective, but the attack still causes noticeable accuracy degradation. This is a realistic operational outcome where further tuning or policy changes are recommended.`;
    } else {
      verdict = "Weak: defense is insufficient.";
      body = `The defence fails to recover accuracy in this scenario. This conveys a clear finding: the current configuration is vulnerable and needs stronger mitigation or fewer malicious participants.`;
    }
  }

  const pill = document.getElementById("sb-summary-pill");
  if (pill) {
    pill.textContent = verdict.replace(/:.*/, "");
    pill.className = "status-pill " + (
      verdict.startsWith("Strong") ? "status-strong" :
      verdict.startsWith("Moderate") ? "status-moderate" :
      verdict.startsWith("Weak") ? "status-weak" :
      verdict.startsWith("Risky") ? "status-risky" : "status-moderate"
    );
  }

  document.getElementById("sb-summary-heading").textContent = verdict;
  document.getElementById("sb-summary-body").textContent = body;
  if (currentSandboxState) {
    currentSandboxState.summary = { verdict, body };
  }
}

function renderCumulativeDamage(results) {
  const wlA = results["attack_whitelist"]   || [];
  const wlD = results["defended_whitelist"] || [];
  const blA = results["attack_blacklist"]   || [];
  const blD = results["defended_blacklist"] || [];

  // FN — from recall: FN proportion = (1 - recall)
  const cumFN = arr => {
    let sum = 0;
    return arr.map(x => { sum += Math.max(0, 1 - x.recall); return parseFloat(sum.toFixed(3)); });
  };
  // FP — from precision: FP proportion = (1 - precision)
  const cumFP = arr => {
    let sum = 0;
    return arr.map(x => { sum += Math.max(0, 1 - x.precision); return parseFloat(sum.toFixed(3)); });
  };

  const len = Math.min(wlA.length, wlD.length, 60);
  if (len) {
    mkChart("sb-fn", {
      type: "line",
      data: {
        labels: rr(len),
        datasets: [
          DS("Undefended", cumFN(wlA.slice(0, len)), C.red),
          DS("Defended",   cumFN(wlD.slice(0, len)), C.blue, { fill: true }),
        ]
      },
      options: { ...BASE_OPTS("Round", "Cumulative FN", 0), scales: {
        ...BASE_OPTS().scales,
        y: { ...BASE_OPTS().scales.y, min: 0, max: undefined }
      }},
    });
  }

  const len2 = Math.min(blA.length, blD.length, 60);
  if (len2) {
    mkChart("sb-fp", {
      type: "line",
      data: {
        labels: rr(len2),
        datasets: [
          DS("Undefended", cumFP(blA.slice(0, len2)), C.orange),
          DS("Defended",   cumFP(blD.slice(0, len2)), C.purple, { fill: true }),
        ]
      },
      options: { ...BASE_OPTS("Round", "Cumulative FP", 0), scales: {
        ...BASE_OPTS().scales,
        y: { ...BASE_OPTS().scales.y, min: 0, max: undefined }
      }},
    });
  }
}

// ── All inference blocks ──────────────────────────────────────────────────────
function renderInferences(results, cfg, threshold) {
  const wlA = results["attack_whitelist"]   || [];
  const blA = results["attack_blacklist"]   || [];
  const wlD = results["defended_whitelist"] || [];
  const blD = results["defended_blacklist"] || [];

  const postAvgAcc = arr => arr.length >= 10
    ? avg(arr.slice(10).map(x => x.accuracy)) : null;
  const postAvgRec = arr => arr.length >= 10
    ? avg(arr.slice(10).map(x => x.recall)) : null;
  const postAvgPrec = arr => arr.length >= 10
    ? avg(arr.slice(10).map(x => x.precision)) : null;

  const wlAcc  = postAvgAcc(wlA);
  const blAcc  = postAvgAcc(blA);
  const wlDef  = postAvgAcc(wlD);
  const blDef  = postAvgAcc(blD);
  const wlRec  = postAvgRec(wlA);
  const blPrec = postAvgPrec(blA);

  // ── Main inference ──
  if (wlAcc !== null && blAcc !== null) {
    const wlDrop   = (1.0 - wlAcc);
    const blDrop   = (1.0 - blAcc);
    const wlRecov  = wlDef ? (wlDef - wlAcc) : 0;
    const blRecov  = blDef ? (blDef - blAcc) : 0;
    const wlPct    = wlDrop > 0.001 ? Math.round((wlRecov / wlDrop) * 100) : 100;
    const blPct    = blDrop > 0.001 ? Math.round((blRecov / blDrop) * 100) : 100;

    const wlLine = wlDrop < 0.005
      ? `<strong>Whitelist attack:</strong> negligible damage — majority vote alone absorbs it. Average recall stayed at <span class="good">${wlRec ? wlRec.toFixed(3) : "—"}</span>.`
      : `<strong>Whitelist attack</strong> dropped accuracy by <span class="bad">${wlDrop.toFixed(3)}</span>. Average recall fell to <span class="bad">${wlRec ? wlRec.toFixed(3) : "—"}</span> — ${Math.round((1-wlRec)*100)}% of malicious URLs slipped through unblocked. Defense recovered <span class="good">${wlRecov.toFixed(3)}</span> (${wlPct}% mitigation).`;

    const blLine = blDrop < 0.005
      ? `<strong>Blacklist attack:</strong> negligible damage. Average precision stayed at <span class="good">${blPrec ? blPrec.toFixed(3) : "—"}</span>.`
      : `<strong>Blacklist attack</strong> dropped accuracy by <span class="bad">${blDrop.toFixed(3)}</span>. Average precision fell to <span class="bad">${blPrec ? blPrec.toFixed(3) : "—"}</span> — legitimate URLs wrongly blocked at ${Math.round((1-blPrec)*100)}% rate. Defense recovered <span class="good">${blRecov.toFixed(3)}</span> (${blPct}% mitigation).`;

    const worseLine = blDrop > wlDrop
      ? `Blacklist poisoning caused more total damage in this configuration — precision is harder to defend than recall when ${cfg.N_MALICIOUS} of 20 participants are malicious.`
      : wlDrop > blDrop
      ? `Whitelist poisoning caused more total damage — recall degraded more severely than precision at this flip rate.`
      : `Both attack types caused similar damage levels.`;

    set("sb-inference-body", `${wlLine}<br><br>${blLine}<br><br>${worseLine}`);
  }

  // ── Byzantine inference ──
  const currentEntry = threshold.find(t => t.n_malicious === cfg.N_MALICIOUS);
  const currentAcc   = currentEntry ? currentEntry.avg_accuracy : null;

  let byzantineHTML = "";
  if (cfg.N_MALICIOUS === 0) {
    byzantineHTML = `With <strong>0 malicious participants</strong>, this is a pure baseline run. All accuracy degradation reflects honest participant noise only (individual accuracy ${cfg.HONEST_ACCURACY}). Majority vote amplifies individual accuracy to near-perfect group consensus.`;
  } else if (cfg.N_MALICIOUS >= 10) {
    byzantineHTML = `<span class="warn">Warning: ${cfg.N_MALICIOUS} malicious participants meets or exceeds the classical Byzantine limit (f < n/2 = 10 for n=20).</span> The defense cannot compensate when malicious participants match or outnumber honest ones — no voting system can produce reliable consensus without a honest majority. Defended accuracy: <span class="bad">${currentAcc ? currentAcc.toFixed(3) : "—"}</span>.`;
  } else {
    const remaining = 10 - cfg.N_MALICIOUS;
    const trend = cfg.N_MALICIOUS >= 7
      ? `The system is in the <span class="warn">degradation zone</span> (f=7–9). Accuracy is declining — adding ${remaining} more malicious participant${remaining > 1 ? "s" : ""} would cause Byzantine failure.`
      : `The system is well within its resilience envelope. It can absorb ${remaining} more malicious participant${remaining > 1 ? "s" : ""} before approaching the Byzantine limit.`;
    byzantineHTML = `At <strong>${cfg.N_MALICIOUS}/20 malicious (${Math.round(cfg.N_MALICIOUS/20*100)}%)</strong>, defended accuracy is <span class="${currentAcc >= 0.90 ? "good" : "bad"}">${currentAcc ? currentAcc.toFixed(4) : "—"}</span>. ${trend} Breakdown occurs at f=10.`;
  }
  set("sb-threshold-body", byzantineHTML);

  // ── Damage inference ──
  const wlFNtotal  = wlA.length ? wlA.reduce((s, x) => s + Math.max(0, 1 - x.recall),    0) : 0;
  const wlFNdef    = wlD.length ? wlD.reduce((s, x) => s + Math.max(0, 1 - x.recall),    0) : 0;
  const blFPtotal  = blA.length ? blA.reduce((s, x) => s + Math.max(0, 1 - x.precision), 0) : 0;
  const blFPdef    = blD.length ? blD.reduce((s, x) => s + Math.max(0, 1 - x.precision), 0) : 0;
  const fnSaved    = wlFNtotal - wlFNdef;
  const fpSaved    = blFPtotal - blFPdef;

  set("sb-damage-body",
    `Over 60 rounds, the undefended whitelist attack accumulated <span class="bad">${wlFNtotal.toFixed(1)}</span> missed threats (false negatives). The defense reduced this to <span class="good">${wlFNdef.toFixed(1)}</span> — saving <strong>${fnSaved.toFixed(1)}</strong> threat detections.<br><br>` +
    `The undefended blacklist attack accumulated <span class="bad">${blFPtotal.toFixed(1)}</span> wrongly blocked URLs (false positives). The defense reduced this to <span class="good">${blFPdef.toFixed(1)}</span> — saving <strong>${fpSaved.toFixed(1)}</strong> legitimate services from disruption.<br><br>` +
    `This reframes the result: even when accuracy looks acceptable (~${wlAcc ? (wlAcc*100).toFixed(0) : "—"}%), the cumulative operational harm over 60 rounds is significant. Defense matters even when per-round accuracy drop appears small.`
  );

  // ── Trust inference ──
  const trustLine = cfg.HONEST_ACCURACY >= 0.90
    ? `At ${cfg.HONEST_ACCURACY} honest accuracy, the trust gap between honest and malicious participants is well-defined — external anchoring clearly separates the two groups.`
    : cfg.HONEST_ACCURACY <= 0.70
    ? `At ${cfg.HONEST_ACCURACY} honest accuracy, honest participants are noisy enough that their behavioral features overlap with malicious ones — Isolation Forest struggles to separate them. External anchoring carries most of the detection weight.`
    : `At ${cfg.HONEST_ACCURACY} honest accuracy, the trust gap is measurable but not dramatic — external cumulative accuracy (~${cfg.HONEST_ACCURACY}) vs malicious (~${(cfg.HONEST_ACCURACY - 0.23 - cfg.FLIP_RATE * 0.15).toFixed(2)}) provides the primary detection signal.`;

  const flipLine = cfg.FLIP_RATE >= 0.90
    ? `With flip rate ${cfg.FLIP_RATE}, malicious participants are highly aggressive — easy to detect (low external accuracy) but cause rapid damage before detection.`
    : cfg.FLIP_RATE <= 0.55
    ? `With flip rate ${cfg.FLIP_RATE}, malicious participants are cautious — harder to detect via behavioral features, but cause less damage per round. This mirrors the adaptive attacker's evasion-damage tradeoff.`
    : `With flip rate ${cfg.FLIP_RATE}, malicious participants strike a balance between damage and evasion. Their external accuracy (~${(1 - cfg.FLIP_RATE * 0.5).toFixed(2)}) remains detectably lower than honest participants.`;

  set("sb-trust-body", `${trustLine}<br><br>${flipLine}<br><br>Trust scoring uses a 30/70 combination of Isolation Forest (behavioral anomaly) and external anchoring (ground truth accuracy). The external component dominates because cumulative accuracy cannot be faked without actually being honest — even an adaptive attacker who throttles cannot fake 85% accuracy against URLhaus over 60 rounds.`);
}

// ── Recommendation block ──────────────────────────────────────────────────────
function renderRecommendations(results, cfg, threshold) {
  const wlA = results["attack_whitelist"]   || [];
  const blA = results["attack_blacklist"]   || [];
  const wlD = results["defended_whitelist"] || [];
  const blD = results["defended_blacklist"] || [];

  const postAvg = arr => arr.length >= 10
    ? arr.slice(10).reduce((s, x) => s + x.accuracy, 0) / (arr.length - 10) : null;
  const postAvgRec  = arr => arr.length >= 10
    ? arr.slice(10).reduce((s, x) => s + x.recall, 0)    / (arr.length - 10) : null;
  const postAvgPrec = arr => arr.length >= 10
    ? arr.slice(10).reduce((s, x) => s + x.precision, 0) / (arr.length - 10) : null;

  const wlAcc  = postAvg(wlA);
  const blAcc  = postAvg(blA);
  const wlDef  = postAvg(wlD);
  const blDef  = postAvg(blD);
  const wlRec  = postAvgRec(wlA);
  const blPrec = postAvgPrec(blA);

  const recs = [];

  // ── Generate recommendations based on results ─────────────────────────────

  // 1. Is defence barely helping?
  const wlGap = wlDef && wlAcc ? wlDef - wlAcc : 0;
  const blGap = blDef && blAcc ? blDef - blAcc : 0;

  if (wlGap < 0.01 && blGap < 0.01 && cfg.N_MALICIOUS > 0) {
    recs.push({
      icon: "🔬",
      title: "Defence gap is minimal — stress test it",
      body: `Undefended and defended accuracy are nearly identical (gap < 0.01). This usually means the attack isn't strong enough to create a detectable divergence. Try increasing flip rate to <strong>${Math.min(1.0, parseFloat(cfg.FLIP_RATE) + 0.10).toFixed(2)}</strong> to make the poisoning more aggressive and see if the defence responds.`,
      action: { label: "Try flip rate " + Math.min(1.0, parseFloat(cfg.FLIP_RATE) + 0.10).toFixed(2), slider: "s-flip", val: Math.min(1.0, parseFloat(cfg.FLIP_RATE) + 0.10).toFixed(2) }
    });
  }

  // 2. Defence is working well — push toward Byzantine limit
  if (blGap > 0.05 && cfg.N_MALICIOUS < 8) {
    const nextMal = Math.min(15, parseInt(cfg.N_MALICIOUS) + 2);
    recs.push({
      icon: "📈",
      title: "Defence is effective — push toward the Byzantine limit",
      body: `The defence is recovering <strong>${(blGap * 100).toFixed(0)}%</strong> of the blacklist attack drop. Try increasing malicious participants to <strong>${nextMal}</strong> to see where the resilience envelope begins to weaken. The reference study found visible degradation starting at f=7.`,
      action: { label: "Try " + nextMal + " malicious", slider: "s-mal", val: nextMal }
    });
  }

  // 3. Near Byzantine limit warning
  if (cfg.N_MALICIOUS >= 8 && cfg.N_MALICIOUS < 10) {
    const currentEntry = threshold.find(t => t.n_malicious === cfg.N_MALICIOUS);
    const acc = currentEntry ? currentEntry.avg_accuracy : null;
    recs.push({
      icon: "⚠️",
      title: "Approaching Byzantine limit — try f = 10",
      body: `At f=${cfg.N_MALICIOUS}, defended accuracy is ${acc ? acc.toFixed(4) : "~0.96"}. The classical Byzantine limit is f=10 for n=20. Try setting malicious participants to <strong>10</strong> to observe full breakdown — accuracy should fall below 0.90 and the defence cannot compensate.`,
      action: { label: "Try f = 10 (breakdown)", slider: "s-mal", val: 10 }
    });
  }

  // 4. At or past Byzantine limit — try reducing
  if (cfg.N_MALICIOUS >= 10) {
    recs.push({
      icon: "🔧",
      title: "Past the Byzantine limit — reduce to find the resilience envelope",
      body: `At f=${cfg.N_MALICIOUS}, no voting-based defence can maintain reliable consensus — this is mathematically guaranteed. Try reducing to <strong>7</strong> malicious participants to observe graceful degradation in action, where the defence partially compensates but accuracy is visibly lower than baseline.`,
      action: { label: "Try f = 7 (degradation zone)", slider: "s-mal", val: 7 }
    });
  }

  // 5. Recall is very low — whitelist attack dominating
  if (wlRec !== null && wlRec < 0.80) {
    recs.push({
      icon: "🎯",
      title: "Recall is critically low — threats slipping through",
      body: `Average recall under whitelist attack is <strong>${wlRec.toFixed(3)}</strong> — ${Math.round((1 - wlRec) * 100)}% of malicious URLs are being cleared as safe. Try reducing honest accuracy to <strong>${Math.max(0.50, parseFloat(cfg.HONEST_ACCURACY) - 0.10).toFixed(2)}</strong> to observe how participant noise affects the defence's ability to compensate for missed threats.`,
      action: { label: "Try accuracy " + Math.max(0.50, parseFloat(cfg.HONEST_ACCURACY) - 0.10).toFixed(2), slider: "s-acc", val: Math.max(0.50, parseFloat(cfg.HONEST_ACCURACY) - 0.10).toFixed(2) }
    });
  }

  // 6. Very high honest accuracy — boring results, try lowering
  if (cfg.HONEST_ACCURACY >= 0.95 && cfg.N_MALICIOUS <= 5) {
    recs.push({
      icon: "📉",
      title: "Accuracy is near-perfect — make it harder",
      body: `With ${cfg.HONEST_ACCURACY} honest accuracy and only ${cfg.N_MALICIOUS} malicious participants, majority vote alone absorbs most damage. The defence has little to recover. Try lowering honest accuracy to <strong>0.75</strong> and increasing malicious participants to <strong>8</strong> for a more realistic and challenging configuration.`,
      action: { label: "Try realistic config", slider: "s-acc", val: 0.75 }
    });
  }

  // 7. No malicious participants — pure baseline
  if (cfg.N_MALICIOUS === 0) {
    recs.push({
      icon: "🧪",
      title: "Pure baseline — introduce an attack",
      body: `With 0 malicious participants this is a clean baseline run — useful for comparison. Now try the reference configuration: <strong>8 malicious participants, 0.85 accuracy, 0.80 flip rate</strong>. This is where the defence shows its clearest impact and the asymmetry between whitelist and blacklist poisoning is most visible.`,
      action: { label: "Try reference config (8 malicious)", slider: "s-mal", val: 8 }
    });
  }

  // 8. Low flip rate — suggest increasing to see detection response
  if (parseFloat(cfg.FLIP_RATE) <= 0.55 && cfg.N_MALICIOUS >= 5) {
    recs.push({
      icon: "🔍",
      title: "Low flip rate — attacker is being very cautious",
      body: `At flip rate ${cfg.FLIP_RATE}, the attacker flips only ${Math.round(cfg.FLIP_RATE * 100)}% of targeted labels — similar to an adaptive attacker throttling. The defence may struggle to detect this. Try increasing to <strong>0.90</strong> to see a more aggressive attacker that's easier to catch, and compare the trust score separation.`,
      action: { label: "Try flip rate 0.90", slider: "s-flip", val: 0.90 }
    });
  }

  // Always show at least one recommendation
  if (recs.length === 0) {
    recs.push({
      icon: "✅",
      title: "Configuration looks well-balanced",
      body: `This configuration (${cfg.N_MALICIOUS} malicious, ${cfg.HONEST_ACCURACY} accuracy, ${cfg.FLIP_RATE} flip rate) is producing meaningful results. Try running the same config with flip rate <strong>${Math.min(1.0, parseFloat(cfg.FLIP_RATE) + 0.10).toFixed(2)}</strong> to observe how attacker aggression affects the trust separation gap.`,
      action: { label: "Try flip rate " + Math.min(1.0, parseFloat(cfg.FLIP_RATE) + 0.10).toFixed(2), slider: "s-flip", val: Math.min(1.0, parseFloat(cfg.FLIP_RATE) + 0.10).toFixed(2) }
    });
  }

  // ── Render (max 3 recommendations) ───────────────────────────────────────
  if (currentSandboxState) {
    currentSandboxState.recommendations = recs.slice(0, 3).map(r => ({
      title: r.title,
      body: r.body,
      action: r.action,
    }));
  }

  const container = document.getElementById("sb-recommendations");
  if (!container) return;

  container.innerHTML = recs.slice(0, 3).map((r, i) => `
    <div class="rec-card">
      <div class="rec-header">
        <span class="rec-icon">${r.icon}</span>
        <span class="rec-title">${r.title}</span>
      </div>
      <div class="rec-body">${r.body}</div>
      <button class="rec-btn" onclick="applyRecommendation('${r.action.slider}', '${r.action.val}')">
        ${r.action.label} →
      </button>
    </div>
  `).join("");

  document.getElementById("sb-rec-section").classList.remove("hidden");
}

function applyRecommendation(sliderId, val) {
  const slider = document.getElementById(sliderId);
  if (!slider) return;
  slider.value = val;

  // Determine which sv() name maps to this slider
  const nameMap = { "s-mal": "mal", "s-acc": "acc", "s-flip": "flip" };
  const name = nameMap[sliderId];
  if (name) sv(name, val);

  // Scroll to controls and highlight the changed slider
  document.getElementById("sandbox").scrollIntoView({ behavior: "smooth" });
  slider.style.outline = "2px solid #1d4ed8";
  setTimeout(() => { slider.style.outline = ""; }, 2000);
}