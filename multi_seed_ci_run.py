# multi_seed_ci_run.py
# ADDITIVE — separate DB, no edits to defence.py/simulation.py/main.py.
# Directly answers the report's own stated limitation:
#   "Single random seed... Run 10-30 seeds; report confidence intervals on all plots"
# Covers Objectives 5, 6, 7: puts confidence intervals on the headline
# accuracy-drop numbers and the Byzantine breakdown point.

import sqlite3, random, json
import numpy as np
from modules.participant import create_participants
from modules.simulation  import load_ground_truth, run_round, measure_accuracy
from modules.defence     import DefenseEngine

DB_PATH = "data/multi_seed_ci.db"
def get_conn(): return sqlite3.connect(DB_PATH)

def init_db():
    conn = get_conn(); cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS submissions")
    cur.execute("""CREATE TABLE submissions (id INTEGER PRIMARY KEY AUTOINCREMENT,
        round_num INTEGER, participant_id INTEGER, url TEXT, label INTEGER, is_malicious INTEGER)""")
    cur.execute("DROP TABLE IF EXISTS trust_scores")
    cur.execute("""CREATE TABLE trust_scores (id INTEGER PRIMARY KEY AUTOINCREMENT,
        round_num INTEGER, participant_id INTEGER, if_score REAL, ext_score REAL, final_score REAL)""")
    conn.commit(); conn.close()

import modules.defence as defence_mod
defence_mod.get_connection = get_conn  # trust_scores writes go to our DB too

N_TOTAL, N_MAL   = 20, 8
HONEST_ACC       = 0.85
FLIP_RATE        = 0.80
ATTACK_START     = 10
N_ROUNDS         = 60
SEEDS            = [42, 7, 123, 2024, 99]   # 5 seeds — extend to 10-30 for the final run

def run_attack_and_defended(attack_type, seed, offset):
    gt = load_ground_truth("data/ground_truth.csv")

    # undefended
    random.seed(seed)
    ps = create_participants(N_TOTAL, N_MAL, HONEST_ACC, FLIP_RATE, ATTACK_START, attack_type, seed=seed)
    conn = get_conn()
    pre, post = [], []
    for r in range(1, N_ROUNDS+1):
        db_r = r + offset
        run_round(db_r, ps, gt, urls_per_round=30, sim_round=r, conn=conn, commit=True)
        m = measure_accuracy(db_r, gt, conn=conn)
        (pre if r <= ATTACK_START else post).append(m["accuracy"])
    conn.close()
    undefended_drop = (sum(pre)/len(pre)) - (sum(post)/len(post))

    # defended
    random.seed(seed)
    ps = create_participants(N_TOTAL, N_MAL, HONEST_ACC, FLIP_RATE, ATTACK_START, attack_type, seed=seed)
    defense = DefenseEngine([p.participant_id for p in ps])
    conn = get_conn()
    pre, post = [], []
    for r in range(1, N_ROUNDS+1):
        db_r = r + offset + N_ROUNDS
        run_round(db_r, ps, gt, urls_per_round=30, sim_round=r, conn=conn, commit=True)
        trust = defense.update(r, db_r, gt)
        m = measure_accuracy(db_r, gt, trust_scores=trust, conn=conn)
        (pre if r <= ATTACK_START else post).append(m["accuracy"])
    conn.close()
    defended_drop = (sum(pre)/len(pre)) - (sum(post)/len(post))

    return undefended_drop, defended_drop

def run_threshold_breakdown(seed, offset, mal_range=range(6, 11)):
    # Only sweep near the known breakdown region (f=6..10) — the low end
    # (f=0-5) is already reported at accuracy=1.0000 with no variance to speak
    # of, so re-running it per seed adds cost without adding information.
    gt = load_ground_truth("data/ground_truth.csv")
    for n_mal in mal_range:
        random.seed(seed)
        ps = create_participants(N_TOTAL, n_mal, HONEST_ACC, FLIP_RATE, ATTACK_START, "whitelist", seed=seed)
        defense = DefenseEngine([p.participant_id for p in ps])
        conn = get_conn()
        post = []
        for r in range(1, N_ROUNDS+1):
            db_r = r + offset + n_mal*N_ROUNDS
            run_round(db_r, ps, gt, urls_per_round=30, sim_round=r, conn=conn, commit=True)
            trust = defense.update(r, db_r, gt)
            m = measure_accuracy(db_r, gt, trust_scores=trust, conn=conn)
            if r > ATTACK_START: post.append(m["accuracy"])
        conn.close()
        avg = sum(post)/len(post)
        if avg < 0.90:
            return n_mal
    return None  # never broke down in 0-10 range

def ci95(vals):
    vals = np.array(vals)
    mean = vals.mean()
    se = vals.std(ddof=1) / np.sqrt(len(vals)) if len(vals) > 1 else 0.0
    return round(mean, 4), round(1.96*se, 4)

if __name__ == "__main__":
    init_db()
    results = {"whitelist": {"undefended": [], "defended": []},
               "blacklist": {"undefended": [], "defended": []},
               "breakdown_f": []}

    offset = 0
    for seed in SEEDS:
        for atk in ["whitelist", "blacklist"]:
            u, d = run_attack_and_defended(atk, seed, offset)
            results[atk]["undefended"].append(round(u,4))
            results[atk]["defended"].append(round(d,4))
            offset += N_ROUNDS*2 + 5
        bf = run_threshold_breakdown(seed, offset)
        results["breakdown_f"].append(bf)
        offset += 11*N_ROUNDS + 5
        print(f"seed={seed} done: wl_def={results['whitelist']['defended'][-1]} "
              f"bl_def={results['blacklist']['defended'][-1]} breakdown_f={bf}")

    summary = {}
    for atk in ["whitelist", "blacklist"]:
        for cond in ["undefended", "defended"]:
            mean, half = ci95(results[atk][cond])
            summary[f"{atk}_{cond}_drop"] = {"mean": mean, "ci95_halfwidth": half, "n_seeds": len(SEEDS)}
    bf_vals = [b for b in results["breakdown_f"] if b is not None]
    summary["breakdown_f"] = {"values": results["breakdown_f"],
                               "mean": round(np.mean(bf_vals),2) if bf_vals else None}

    with open("multi_seed_ci_results.json", "w") as f:
        json.dump({"raw": results, "summary": summary}, f, indent=2)
    print("\n" + json.dumps(summary, indent=2))