# sandbox_run.py
# Lean simulation run for the Flask sandbox — skips adaptive + threshold sweep.
# Runs: baseline + whitelist attack + blacklist attack + both defended.
# ~90 seconds vs ~8 minutes for the full main.py run.

import sys
import json
import random
from modules.database    import init_db
from modules.participant import create_participants
from modules.simulation  import load_ground_truth, run_round, measure_accuracy, log_accuracy
from modules.defence     import DefenseEngine

def _load_config():
    if "--config" in sys.argv:
        idx = sys.argv.index("--config")
        if idx + 1 < len(sys.argv):
            with open(sys.argv[idx + 1], encoding="utf-8") as f:
                return json.load(f)
    return {}

cfg = _load_config()

N_TOTAL            = cfg.get("N_TOTAL",            20)
N_MALICIOUS        = cfg.get("N_MALICIOUS",        8)
HONEST_ACCURACY    = cfg.get("HONEST_ACCURACY",    0.85)
FLIP_RATE          = cfg.get("FLIP_RATE",          0.80)
ATTACK_START_ROUND = cfg.get("ATTACK_START_ROUND", 10)
N_ROUNDS           = cfg.get("N_ROUNDS",           60)
URLS_PER_ROUND     = cfg.get("URLS_PER_ROUND",     30)
SEED               = cfg.get("SEED",               42)


def run_baseline(gt, offset=0):
    random.seed(SEED)
    participants = create_participants(
        n_total=N_TOTAL, n_malicious=0,
        honest_accuracy=HONEST_ACCURACY, seed=SEED
    )
    for r in range(1, N_ROUNDS + 1):
        run_round(r + offset, participants, gt,
                  urls_per_round=URLS_PER_ROUND, sim_round=r)
        metrics = measure_accuracy(r + offset, gt)
        log_accuracy(r + offset, metrics, condition="baseline")
    print(f"[sandbox] baseline done  (offset={offset})")


def run_attack(gt, attack_type, offset=0):
    random.seed(SEED)
    participants = create_participants(
        n_total=N_TOTAL, n_malicious=N_MALICIOUS,
        honest_accuracy=HONEST_ACCURACY, flip_rate=FLIP_RATE,
        attack_start_round=ATTACK_START_ROUND,
        attack_type=attack_type, seed=SEED
    )
    for r in range(1, N_ROUNDS + 1):
        run_round(r + offset, participants, gt,
                  urls_per_round=URLS_PER_ROUND, sim_round=r)
        metrics = measure_accuracy(r + offset, gt)
        log_accuracy(r + offset, metrics, condition=f"attack_{attack_type}")
    print(f"[sandbox] attack {attack_type} done  (offset={offset})")


def run_defended(gt, attack_type, offset=0):
    random.seed(SEED)
    participants = create_participants(
        n_total=N_TOTAL, n_malicious=N_MALICIOUS,
        honest_accuracy=HONEST_ACCURACY, flip_rate=FLIP_RATE,
        attack_start_round=ATTACK_START_ROUND,
        attack_type=attack_type, seed=SEED
    )
    pids    = [p.participant_id for p in participants]
    defense = DefenseEngine(pids)

    for r in range(1, N_ROUNDS + 1):
        run_round(r + offset, participants, gt,
                  urls_per_round=URLS_PER_ROUND, sim_round=r)
        trust  = defense.update(r, r + offset, gt)
        metrics = measure_accuracy(r + offset, gt, trust_scores=trust)
        log_accuracy(r + offset, metrics, condition=f"defended_{attack_type}")
    print(f"[sandbox] defended {attack_type} done  (offset={offset})")


if __name__ == "__main__":
    init_db()
    gt = load_ground_truth()

    print(f"[sandbox] config: {N_MALICIOUS} malicious, "
          f"accuracy={HONEST_ACCURACY}, flip={FLIP_RATE}")

    run_baseline(gt,  offset=0)
    run_attack(gt,   "whitelist", offset=N_ROUNDS)
    run_attack(gt,   "blacklist", offset=N_ROUNDS * 2)
    run_defended(gt, "whitelist", offset=N_ROUNDS * 3)
    run_defended(gt, "blacklist", offset=N_ROUNDS * 4)

    print("[sandbox] all phases complete")