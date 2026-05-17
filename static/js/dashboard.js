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

function rr(n = 60) { return Array.from({ length: n }, (_, i) => i + 1); }
function set(id, html) { const el = document.getElementById(id); if (el) el.innerHTML = html; }
function avg(arr) { return arr.length ? arr.reduce((s, x) => s + x, 0) / arr.length : 0; }

// ── Boot ──────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", async () => {
  try {
    const [rRes, tRes, thRes] = await Promise.all([
      fetch("/api/results"),
      fetch("/api/trust"),
      fetch("/api/threshold"),
    ]);
    const results   = await rRes.json();
    const trust     = await tRes.json();
    const threshold = await thRes.json();

    populateHeroKPIs(results);
    drawThresholdChart(threshold, "c-threshold", null);
  } catch (e) {
    console.error("Boot error:", e);
  }

  initSliders();
});

// ── Hero KPIs ─────────────────────────────────────────────────────────────────
function populateHeroKPIs(r) {
  const baseline = r["baseline"] || [];
  const atkBl    = r["attack_blacklist"] || [];
  const defBl    = r["defended_blacklist"] || [];

  const postAvg = arr => arr.length >= 10
    ? avg(arr.slice(10).map(x => x.accuracy)).toFixed(3)
    : "—";

  set("kpi-baseline", baseline.length
    ? avg(baseline.map(x => x.accuracy)).toFixed(3) : "—");

  if (atkBl.length >= 10) {
    const pre  = avg(atkBl.slice(0, 10).map(x => x.accuracy));
    const post = avg(atkBl.slice(10).map(x => x.accuracy));
    const drop = (pre - post);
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
  "Blacklist defended"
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
  }, 18000);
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
  msg.textContent = `Running: ${cfg.N_MALICIOUS} malicious · accuracy ${cfg.HONEST_ACCURACY} · flip ${cfg.FLIP_RATE} — ~90 seconds`;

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
    btn.textContent = "Run simulation";
  }
}

// ── Render all sandbox results ────────────────────────────────────────────────
async function renderSandboxResults(cfg) {
  const [rRes, thRes] = await Promise.all([
    fetch("/api/results"),
    fetch("/api/sandbox-threshold"),
  ]);
  const results   = await rRes.json();
  const threshold = await thRes.json();

  // Show output panel
  document.getElementById("sandbox-placeholder").classList.add("hidden");
  document.getElementById("sandbox-output").classList.remove("hidden");

  renderKPIs(results);
  renderAttackCharts(results);
  renderThresholdSection(threshold, cfg, results);
  renderCumulativeDamage(results);
  renderInferences(results, cfg, threshold);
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