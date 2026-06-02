# sensitivity_run.py
import json, random, sys, os
from modules.database    import get_connection
from modules.participant import create_participants
from modules.simulation  import load_ground_truth, run_round, measure_accuracy, log_accuracy
from modules.defence     import DefenseEngine

ACCURACY_LEVELS = [0.60, 0.70, 0.85, 0.95]

# Load config overrides from --config flag (same as sandbox_run.py)
def _load_config():
    if "--config" in sys.argv:
        idx = sys.argv.index("--config")
        if idx + 1 < len(sys.argv):
            with open(sys.argv[idx + 1], encoding="utf-8") as f:
                return json.load(f)
    return {}

cfg = _load_config()

N_TOTAL            = cfg.get("N_TOTAL",        20)
N_MALICIOUS        = cfg.get("N_MALICIOUS",     8)
FLIP_RATE          = cfg.get("FLIP_RATE",       0.80)
ATTACK_START_ROUND = cfg.get("ATTACK_START_ROUND", 10)
N_ROUNDS           = cfg.get("N_ROUNDS",        60)
URLS_PER_ROUND     = cfg.get("URLS_PER_ROUND",  30)
SEED               = cfg.get("SEED",            42)
OFFSET_START       = 10000


def run_one(honest_accuracy, base_offset):
    gt      = load_ground_truth()
    results = {"honest_accuracy": honest_accuracy,
               "label": f"{honest_accuracy}",
               "n_malicious": N_MALICIOUS,
               "flip_rate":   FLIP_RATE}

    conn = get_connection()

    # ── Baseline ──
    random.seed(SEED)
    ps = create_participants(N_TOTAL, 0, honest_accuracy, seed=SEED)
    for r in range(1, N_ROUNDS + 1):
        db_r = r + base_offset
        run_round(db_r, ps, gt, urls_per_round=URLS_PER_ROUND, sim_round=r,
                  conn=conn, commit=False)
        log_accuracy(db_r, measure_accuracy(db_r, gt, conn=conn),
                     f"sens_bl_{honest_accuracy}", conn=conn, commit=False)
    conn.commit()
    row = conn.execute(
        "SELECT AVG(accuracy) FROM accuracy_log WHERE condition=?",
        (f"sens_bl_{honest_accuracy}",)).fetchone()
    results["baseline_acc"] = round(row[0], 4) if row[0] else None

    # ── Attack (blacklist) ──
    random.seed(SEED)
    ps = create_participants(N_TOTAL, N_MALICIOUS, honest_accuracy,
                             flip_rate=FLIP_RATE,
                             attack_start_round=ATTACK_START_ROUND,
                             attack_type="blacklist", seed=SEED)
    for r in range(1, N_ROUNDS + 1):
        db_r = r + base_offset + N_ROUNDS
        run_round(db_r, ps, gt, urls_per_round=URLS_PER_ROUND, sim_round=r,
                  conn=conn, commit=False)
        log_accuracy(db_r, measure_accuracy(db_r, gt, conn=conn),
                     f"sens_atk_{honest_accuracy}", conn=conn, commit=False)
    conn.commit()
    row = conn.execute(
        "SELECT AVG(accuracy), AVG(precision), AVG(recall) "
        "FROM accuracy_log WHERE condition=? AND round_num > ?",
        (f"sens_atk_{honest_accuracy}",
         base_offset + N_ROUNDS + ATTACK_START_ROUND)).fetchone()
    results["attack_acc"]    = round(row[0], 4) if row[0] else None
    results["attack_prec"]   = round(row[1], 4) if row[1] else None
    results["attack_recall"] = round(row[2], 4) if row[2] else None

    # ── Defended (blacklist) ──
    random.seed(SEED)
    ps = create_participants(N_TOTAL, N_MALICIOUS, honest_accuracy,
                             flip_rate=FLIP_RATE,
                             attack_start_round=ATTACK_START_ROUND,
                             attack_type="blacklist", seed=SEED)
    defense = DefenseEngine([p.participant_id for p in ps])
    for r in range(1, N_ROUNDS + 1):
        db_r = r + base_offset + N_ROUNDS * 2
        run_round(db_r, ps, gt, urls_per_round=URLS_PER_ROUND, sim_round=r,
                  conn=conn, commit=True)
        trust = defense.update(r, db_r, gt)
        log_accuracy(db_r, measure_accuracy(db_r, gt, trust_scores=trust, conn=conn),
                     f"sens_def_{honest_accuracy}", conn=conn, commit=True)
    conn.commit()
    row = conn.execute(
        "SELECT AVG(accuracy) FROM accuracy_log WHERE condition=? AND round_num > ?",
        (f"sens_def_{honest_accuracy}",
         base_offset + N_ROUNDS * 2 + ATTACK_START_ROUND)).fetchone()
    results["defended_acc"] = round(row[0], 4) if row[0] else None

    # ── Trust gap at last round ──
    last_db_r = N_ROUNDS + base_offset + N_ROUNDS * 2
    trust_rows = conn.execute(
        "SELECT participant_id, final_score FROM trust_scores WHERE round_num=?",
        (last_db_r,)).fetchall()
    if trust_rows:
        honest_t   = [r[1] for r in trust_rows if r[0] < N_TOTAL - N_MALICIOUS]
        malicious_t = [r[1] for r in trust_rows if r[0] >= N_TOTAL - N_MALICIOUS]
        h = round(sum(honest_t)    / len(honest_t),    3) if honest_t    else None
        m = round(sum(malicious_t) / len(malicious_t), 3) if malicious_t else None
        results["trust_honest"]    = h
        results["trust_malicious"] = m
        results["trust_gap"]       = round(h - m, 3) if (h and m) else None
    else:
        results["trust_honest"] = results["trust_malicious"] = results["trust_gap"] = None

    conn.close()

    results["drop"]     = round(results["attack_acc"]   - results["baseline_acc"],  4) \
                          if (results["attack_acc"] and results["baseline_acc"]) else None
    results["recovery"] = round(results["defended_acc"] - results["attack_acc"],    4) \
                          if (results["defended_acc"] and results["attack_acc"]) else None

    print(f"  acc={honest_accuracy}  base={results['baseline_acc']}  "
          f"atk={results['attack_acc']}  def={results['defended_acc']}  "
          f"gap={results['trust_gap']}")
    return results


if __name__ == "__main__":
    print(f"[sensitivity] N_MALICIOUS={N_MALICIOUS}  FLIP_RATE={FLIP_RATE}")
    all_results = []
    for i, acc in enumerate(ACCURACY_LEVELS):
        offset = OFFSET_START + i * N_ROUNDS * 3
        all_results.append(run_one(acc, offset))

    out = {
        "n_malicious": N_MALICIOUS,
        "flip_rate":   FLIP_RATE,
        "results":     all_results
    }
    with open("sensitivity_results.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("[sensitivity] Done — sensitivity_results.json updated")