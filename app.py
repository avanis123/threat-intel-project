# app.py
# Flask server — bridge between dashboard UI and TrustShield simulation

import os
import json
import sqlite3
import subprocess
import sys
from flask import Flask, jsonify, render_template, request, send_from_directory
import os, sys, subprocess, json


app = Flask(__name__)

DB_PATH      = os.path.join("data", "threat_intel.db")
RESULTS_PATH = "results"

# ── Helpers ───────────────────────────────────────────────────────────────────

def db_query(sql, params=()):
    if not os.path.exists(DB_PATH):
        return []
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur  = conn.cursor()
    cur.execute(sql, params)
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/results/<path:filename>")
def serve_plot(filename):
    return send_from_directory(RESULTS_PATH, filename)

@app.route("/api/status")
def api_status():
    """Check if simulation data exists."""
    has_db     = os.path.exists(DB_PATH)
    has_plots  = os.path.exists(RESULTS_PATH) and len(os.listdir(RESULTS_PATH)) > 0
    conditions = []
    if has_db:
        rows = db_query("SELECT DISTINCT condition FROM accuracy_log")
        conditions = [r["condition"] for r in rows]
    return jsonify({
        "has_db":     has_db,
        "has_plots":  has_plots,
        "conditions": conditions,
        "plots":      os.listdir(RESULTS_PATH) if has_plots else [],
    })

@app.route("/api/results")
def api_results():
    """Return all accuracy log data grouped by condition."""
    rows = db_query(
        "SELECT condition, round_num, accuracy, precision, recall, f1 "
        "FROM accuracy_log ORDER BY condition, round_num"
    )
    grouped = {}
    for r in rows:
        c = r["condition"]
        if c not in grouped:
            grouped[c] = []
        grouped[c].append(r)
    return jsonify(grouped)

@app.route("/api/trust")
def api_trust():
    """Return trust scores for the defended whitelist run (Phase 3)."""
    # Phase 3 whitelist = offset N_ROUNDS*3 = rounds 181–240
    rows = db_query(
        "SELECT round_num, participant_id, if_score, ext_score, final_score "
        "FROM trust_scores "
        "WHERE round_num BETWEEN 181 AND 240 "
        "ORDER BY round_num, participant_id"
    )
    # Normalize to sim rounds 1–60
    for r in rows:
        r["sim_round"] = r["round_num"] - 180
    return jsonify(rows)

@app.route("/api/threshold")
def api_threshold():
    """Return threshold sweep results. Falls back to reference data if sweep not in DB."""
    results = []
    for n in range(11):
        rows = db_query(
            "SELECT AVG(accuracy) as avg_acc FROM accuracy_log "
            "WHERE condition=? AND round_num > 10",
            (f"threshold_{n}_malicious",)
        )
        if rows and rows[0]["avg_acc"] is not None:
            results.append({
                "n_malicious": n,
                "avg_accuracy": round(rows[0]["avg_acc"], 4),
            })

    # If no sweep data in DB, return hardcoded reference from the full run
    if not results:
        results = [
            {"n_malicious": 0,  "avg_accuracy": 1.0000},
            {"n_malicious": 1,  "avg_accuracy": 1.0000},
            {"n_malicious": 2,  "avg_accuracy": 1.0000},
            {"n_malicious": 3,  "avg_accuracy": 1.0000},
            {"n_malicious": 4,  "avg_accuracy": 1.0000},
            {"n_malicious": 5,  "avg_accuracy": 0.9973},
            {"n_malicious": 6,  "avg_accuracy": 0.9947},
            {"n_malicious": 7,  "avg_accuracy": 0.9867},
            {"n_malicious": 8,  "avg_accuracy": 0.9647},
            {"n_malicious": 9,  "avg_accuracy": 0.9133},
            {"n_malicious": 10, "avg_accuracy": 0.8773},
        ]

    return jsonify(results)

@app.route("/api/config")
def api_config():
    """Return current simulation configuration."""
    return jsonify({
        "N_TOTAL":            20,
        "N_MALICIOUS":        8,
        "HONEST_ACCURACY":    0.85,
        "FLIP_RATE":          0.80,
        "ATTACK_START_ROUND": 10,
        "N_ROUNDS":           60,
        "URLS_PER_ROUND":     30,
        "SEED":               42,
    })

@app.route("/api/run", methods=["POST"])
def api_run():
    data = request.json or {}
    n_malicious     = int(data.get("N_MALICIOUS",     8))
    honest_accuracy = float(data.get("HONEST_ACCURACY", 0.85))
    flip_rate       = float(data.get("FLIP_RATE",       0.80))

    if not (0 <= n_malicious <= 15):
        return jsonify({"error": "N_MALICIOUS must be 0–15"}), 400
    if not (0.5 <= honest_accuracy <= 1.0):
        return jsonify({"error": "HONEST_ACCURACY must be 0.5–1.0"}), 400
    if not (0.5 <= flip_rate <= 1.0):
        return jsonify({"error": "FLIP_RATE must be 0.5–1.0"}), 400

    config = {
        "N_TOTAL":            20,
        "N_MALICIOUS":        n_malicious,
        "HONEST_ACCURACY":    honest_accuracy,
        "FLIP_RATE":          flip_rate,
        "ATTACK_START_ROUND": 10,
        "N_ROUNDS":           60,
        "URLS_PER_ROUND":     30,
        "SEED":               42,
    }
    with open("run_config.json", "w") as f:
        json.dump(config, f)

    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}

    try:
        # Step 1 — sandbox run (5 phases)
        r1 = subprocess.run(
            [sys.executable, "-u", "sandbox_run.py", "--config", "run_config.json"],
            capture_output=True, timeout=360,
            cwd=os.path.dirname(os.path.abspath(__file__)), env=env,
        )
        stdout1 = r1.stdout.decode("utf-8", errors="replace")
        stderr1 = r1.stderr.decode("utf-8", errors="replace")
        if r1.returncode != 0:
            return jsonify({"error": "Simulation failed", "detail": stderr1[-2000:]}), 500

        # Step 2 — sensitivity run (4 accuracy levels × 3 phases)
        r2 = subprocess.run(
            [sys.executable, "-u", "sensitivity_run.py", "--config", "run_config.json"],
            capture_output=True, timeout=600,
            cwd=os.path.dirname(os.path.abspath(__file__)), env=env,
        )
        stdout2 = r2.stdout.decode("utf-8", errors="replace")
        # Don't fail the whole request if sensitivity fails — sandbox data is still valid
        if r2.returncode != 0:
            stderr2 = r2.stderr.decode("utf-8", errors="replace")
            print(f"[sensitivity] warning: {stderr2[-500:]}")

    except subprocess.TimeoutExpired:
        return jsonify({"error": "Simulation timed out (>10 min)"}), 500

    return jsonify({
        "status":  "ok",
        "message": "Simulation + sensitivity complete",
        "config":  config,
    })

@app.route("/api/run-debug", methods=["POST"])
def api_run_debug():
    data = request.json or {}
    config = {
        "N_TOTAL":            20,
        "N_MALICIOUS":        int(data.get("N_MALICIOUS", 8)),
        "HONEST_ACCURACY":    float(data.get("HONEST_ACCURACY", 0.85)),
        "FLIP_RATE":          float(data.get("FLIP_RATE", 0.80)),
        "ATTACK_START_ROUND": 10,
        "N_ROUNDS":           60,
        "URLS_PER_ROUND":     30,
        "SEED":               42,
    }
    with open("run_config.json", "w") as f:
        json.dump(config, f)

    result = subprocess.run(
        [sys.executable, "-u", "sandbox_run.py", "--config", "run_config.json"],
        capture_output=True,
        timeout=360,
        cwd=os.path.dirname(os.path.abspath(__file__)),
        env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"},
    )
    stdout = result.stdout.decode("utf-8", errors="replace")
    stderr = result.stderr.decode("utf-8", errors="replace")

    return jsonify({
        "returncode": result.returncode,
        "stdout": stdout[-3000:],
        "stderr": stderr[-3000:],
    })

@app.route("/api/sandbox-threshold")
def api_sandbox_threshold():
    """
    Compute threshold-like data from sandbox run only.
    Uses the current N_MALICIOUS result plus known reference points.
    """
    # Read current config
    config_path = "run_config.json"
    n_mal = 8
    if os.path.exists(config_path):
        with open(config_path) as f:
            n_mal = json.load(f).get("N_MALICIOUS", 8)

    # Get defended accuracy from sandbox run
    rows = db_query(
        "SELECT AVG(accuracy) as avg FROM accuracy_log "
        "WHERE condition='defended_blacklist' AND round_num > 10"
    )
    current_acc = round(rows[0]["avg"], 4) if rows and rows[0]["avg"] else None

    # Fixed reference points from the full main.py threshold sweep
    reference = {
        0: 1.0000, 1: 1.0000, 2: 1.0000, 3: 1.0000, 4: 1.0000,
        5: 0.9973, 6: 0.9947, 7: 0.9867, 8: 0.9647, 9: 0.9133,
        10: 0.8773
    }

    # Override with actual sandbox result for current n_mal
    if current_acc is not None:
        reference[n_mal] = current_acc

    return jsonify([
        {"n_malicious": k, "avg_accuracy": v}
        for k, v in sorted(reference.items())
    ])

@app.route("/api/sensitivity")
def api_sensitivity():
    """Return sensitivity analysis results if available."""
    path = "sensitivity_results.json"
    if not os.path.exists(path):
        return jsonify({"available": False, "message": "Run python sensitivity_run.py to generate sensitivity data."})
    with open(path) as f:
        data = json.load(f)

    # The sensitivity file stores metadata plus the actual result list.
    return jsonify({
        "available": True,
        "n_malicious": data.get("n_malicious"),
        "flip_rate": data.get("flip_rate"),
        "results": data.get("results", data),
    })


if __name__ == "__main__":
    print("\n🛡️  TrustShield Dashboard")
    print("   Open http://localhost:5000 in your browser\n")
    app.run(debug=True, port=5000)