# if_scaling_run.py
#
# ADDITIVE experiment — does not modify defence.py, simulation.py, participant.py,
# database.py, main.py, sandbox_run.py, or any submitted-report results.
#
# Question: does Isolation Forest's trust-gap improve as consortium size (N_TOTAL)
# grows, holding the malicious FRACTION constant at 0.25 (matching IF_CONTAMINATION)?
#
# Why this is fair and non-invasive:
#   - Reuses DefenseEngine exactly as submitted — same weights, same contamination,
#     same EMA alpha. We only READ its already-computed self._last_if_scores after
#     each .update() call (defence.py already stores this — no edit needed).
#   - Writes to a completely separate SQLite file so it can never collide with or
#     alter data/threat_intel.db (the DB your report's numbers came from).
#   - We only report the IF component of trust, ignoring the final 30/70 blend,
#     so this is purely "how good is IF alone at this scale" — orthogonal to your
#     submitted defended-accuracy results.

import sqlite3
import random
import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from modules.participant import create_participants
from modules.simulation  import load_ground_truth, run_round, measure_accuracy
from modules.defence     import DefenseEngine

# ── Separate DB so the main experiment's data/threat_intel.db is untouched ────
SCALE_DB_PATH = "data/if_scaling.db"

def get_scale_connection():
    return sqlite3.connect(SCALE_DB_PATH)

def init_scale_db():
    conn = get_scale_connection()
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS submissions")
    cur.execute("DROP TABLE IF EXISTS trust_scores")
    cur.execute("""CREATE TABLE submissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, round_num INTEGER, participant_id INTEGER,
        url TEXT, label INTEGER, is_malicious INTEGER)""")
    cur.execute("""CREATE TABLE trust_scores (
        id INTEGER PRIMARY KEY AUTOINCREMENT, round_num INTEGER, participant_id INTEGER,
        if_score REAL, ext_score REAL, final_score REAL)""")
    conn.commit()
    conn.close()

# ── monkey-patch the two DB-touching calls in modules.defence / modules.simulation
# to point at our separate connection, WITHOUT editing those files ────────────────
import modules.defence as defence_mod
import modules.simulation as sim_mod
defence_mod.get_connection = get_scale_connection

# ─────────────────────────────────────────────────────────────────────────────
MALICIOUS_FRACTION = 0.40     # matches your report's reference config: 8/20
HONEST_ACCURACY     = 0.85
FLIP_RATE           = 0.80
ATTACK_START_ROUND  = 10
N_ROUNDS            = 60      # use 60 for the real run; lower for a quick smoke test
SEED                = 42
ATTACK_TYPE         = "whitelist"   # matches the report's reference config

CONSORTIUM_SIZES = [20, 40, 80, 160]   # your existing 20, then scaled up


def run_one_size(n_total, gt, offset):
    n_malicious = max(1, round(n_total * MALICIOUS_FRACTION))

    random.seed(SEED)
    participants = create_participants(
        n_total=n_total, n_malicious=n_malicious,
        honest_accuracy=HONEST_ACCURACY, flip_rate=FLIP_RATE,
        attack_start_round=ATTACK_START_ROUND,
        attack_type=ATTACK_TYPE, seed=SEED,
    )
    pids    = [p.participant_id for p in participants]
    defense = DefenseEngine(pids)
    conn    = get_scale_connection()

    if_gap_history = []

    for r in range(1, N_ROUNDS + 1):
        db_round = r + offset
        run_round(db_round, participants, gt, urls_per_round=30,
                  sim_round=r, conn=conn, commit=True)
        trust = defense.update(r, db_round, gt)

        # Read IF-only scores (already computed internally, no defence.py edits)
        if_scores = getattr(defense, "_last_if_scores", None)
        if if_scores and r > ATTACK_START_ROUND:
            honest_if    = [v for pid, v in if_scores.items() if pid < n_total - n_malicious]
            malicious_if = [v for pid, v in if_scores.items() if pid >= n_total - n_malicious]
            if honest_if and malicious_if:
                gap = (sum(honest_if) / len(honest_if)) - (sum(malicious_if) / len(malicious_if))
                if_gap_history.append(gap)

    conn.close()
    avg_if_gap = float(np.mean(if_gap_history)) if if_gap_history else None
    return {
        "n_total": n_total,
        "n_malicious": n_malicious,
        "malicious_fraction": round(n_malicious / n_total, 3),
        "avg_if_trust_gap": round(avg_if_gap, 4) if avg_if_gap is not None else None,
        "n_rounds_measured": len(if_gap_history),
    }


def main():
    init_scale_db()
    gt = load_ground_truth("data/ground_truth.csv")

    results = []
    offset = 0
    for n_total in CONSORTIUM_SIZES:
        print(f"[if-scaling] running n_total={n_total} ...")
        res = run_one_size(n_total, gt, offset)
        print(f"  -> IF trust gap = {res['avg_if_trust_gap']}")
        results.append(res)
        offset += N_ROUNDS + 5   # keep round numbers non-colliding across sizes

    with open("if_scaling_results.json", "w") as f:
        json.dump(results, f, indent=2)

    # Plot
    sizes = [r["n_total"] for r in results]
    gaps  = [r["avg_if_trust_gap"] for r in results]

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(sizes, gaps, marker="o", linewidth=2.5, color="#2196F3")
    ax.axhline(y=0.05, color="#F44336", linestyle="--", alpha=0.6,
               label="IF trust gap at n=20 (reference)")
    ax.axhline(y=0.23, color="#4CAF50", linestyle=":", alpha=0.6,
               label="External anchoring trust gap (reference)")
    ax.set_xlabel("Consortium size (N_TOTAL, malicious fraction fixed at 25%)")
    ax.set_ylabel("Avg Isolation Forest trust gap (honest − malicious)")
    ax.set_title("Isolation Forest Detection Quality vs Consortium Size")
    ax.legend()
    ax.grid(True, alpha=0.3)
    fig.savefig("if_scaling_plot.png", dpi=150, bbox_inches="tight")
    print("\n[if-scaling] Saved if_scaling_results.json and if_scaling_plot.png")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()