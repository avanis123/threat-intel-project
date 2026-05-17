# main.py

import random
from modules.database    import init_db
from modules.participant import create_participants
from modules.simulation  import load_ground_truth, run_round, measure_accuracy, log_accuracy
from modules.evaluate import generate_all_plots
from modules.defence import DefenseEngine
import sys
import json

# ── Load config from file if passed via --config (used by Flask dashboard) ────
def _load_config():
    if "--config" in sys.argv:
        idx = sys.argv.index("--config")
        if idx + 1 < len(sys.argv):
            with open(sys.argv[idx + 1]) as f:
                return json.load(f)
    return {}

_cfg = _load_config()

# ── Simulation Configuration ──────────────────────────────────────────────────
N_TOTAL            = _cfg.get("N_TOTAL",            20)
N_MALICIOUS        = _cfg.get("N_MALICIOUS",        8)
HONEST_ACCURACY    = _cfg.get("HONEST_ACCURACY",    0.85)
FLIP_RATE          = _cfg.get("FLIP_RATE",          0.80)
ATTACK_START_ROUND = _cfg.get("ATTACK_START_ROUND", 10)
N_ROUNDS           = _cfg.get("N_ROUNDS",           60)
URLS_PER_ROUND     = _cfg.get("URLS_PER_ROUND",     30)
SEED               = _cfg.get("SEED",               42)
ATTACK_DROP_THRESHOLD = 0.03
# ─────────────────────────────────────────────────────────────────────────────


def run_phase1_baseline(ground_truth):
    print("\n" + "="*55)
    print("PHASE 1 — Baseline (all honest, no attack)")
    print(f"  honest_accuracy={HONEST_ACCURACY}  n_participants={N_TOTAL}  rounds={N_ROUNDS}")
    print("="*55)

    random.seed(SEED)
    participants = create_participants(
        n_total            = N_TOTAL,
        n_malicious        = 0,
        honest_accuracy    = HONEST_ACCURACY,
        flip_rate          = FLIP_RATE,
        attack_start_round = ATTACK_START_ROUND,
        seed               = SEED,
    )

    accuracies = []
    for r in range(1, N_ROUNDS + 1):
        run_round(r, participants, ground_truth, trust_scores=None, urls_per_round=URLS_PER_ROUND, sim_round=r)
        metrics = measure_accuracy(r, ground_truth, trust_scores=None)
        log_accuracy(r, metrics, condition="baseline")
        accuracies.append(metrics["accuracy"])

        if r % 10 == 0:
            print(f"  Round {r:02d} | acc={metrics['accuracy']:.3f}  "
                  f"prec={metrics['precision']:.3f}  "
                  f"rec={metrics['recall']:.3f}  "
                  f"f1={metrics['f1']:.3f}")

    avg = sum(accuracies) / len(accuracies)
    print(f"\n  60-round average accuracy : {avg:.4f}")
    if avg >= 0.90:
        print("  ✅ Phase 1 checkpoint PASSED — accuracy >= 0.90")
    else:
        print("  ❌ Phase 1 checkpoint FAILED — check participant logic")
    return avg


def run_phase2_attack(ground_truth, attack_type="whitelist", round_offset=0):
    """
    round_offset ensures each phase writes to unique round numbers in the DB.
    Phase 1 uses rounds   1– 60 (offset=0).
    Phase 2a uses rounds  61–120 (offset=60).
    Phase 2b uses rounds 121–180 (offset=120).
    Future phases continue incrementing by N_ROUNDS.
    """
    print("\n" + "="*55)
    print(f"PHASE 2 — Attack ({attack_type} poisoning, no defense)")
    print(f"  malicious={N_MALICIOUS}/{N_TOTAL}  flip_rate={FLIP_RATE}  "
          f"attack_starts=round {ATTACK_START_ROUND+1}")
    print("="*55)

    random.seed(SEED)
    participants = create_participants(
        n_total            = N_TOTAL,
        n_malicious        = N_MALICIOUS,
        honest_accuracy    = HONEST_ACCURACY,
        flip_rate          = FLIP_RATE,
        attack_start_round = ATTACK_START_ROUND,
        seed               = SEED,
        attack_type        = attack_type,
    )

    accuracies  = []
    pre_attack  = []
    post_attack = []

    for r in range(1, N_ROUNDS + 1):
        db_round = r + round_offset          # unique round number in DB
        run_round(db_round, participants, ground_truth, trust_scores=None, urls_per_round=URLS_PER_ROUND, sim_round=r)
        metrics = measure_accuracy(db_round, ground_truth, trust_scores=None)
        log_accuracy(db_round, metrics, condition=f"attack_{attack_type}")
        accuracies.append(metrics["accuracy"])

        if r <= ATTACK_START_ROUND:
            pre_attack.append(metrics["accuracy"])
        else:
            post_attack.append(metrics["accuracy"])

        if r % 10 == 0:
            phase = "PRE " if r <= ATTACK_START_ROUND else "POST"
            print(f"  Round {r:02d} [{phase}] | acc={metrics['accuracy']:.3f}  "
                  f"prec={metrics['precision']:.3f}  "
                  f"rec={metrics['recall']:.3f}  "
                  f"f1={metrics['f1']:.3f}")

    avg_pre  = sum(pre_attack)  / len(pre_attack)
    avg_post = sum(post_attack) / len(post_attack)
    drop     = avg_pre - avg_post

    print(f"\n  Avg accuracy rounds  1–10 (pre-attack)  : {avg_pre:.4f}")
    print(f"  Avg accuracy rounds 11–60 (post-attack) : {avg_post:.4f}")
    print(f"  Accuracy drop after attack activated     : {drop:+.4f}")

    if drop >= ATTACK_DROP_THRESHOLD:
        print("  ✅ Phase 2 checkpoint PASSED — visible accuracy drop after round 10")
    else:
        print("  ❌ Phase 2 checkpoint FAILED — attack not causing visible damage")
        print("     Check: are malicious participants actually flipping after ATTACK_START_ROUND?")

    return accuracies, drop

def run_phase3_defended(ground_truth, attack_type="whitelist", round_offset=0, undefended_drop=0.05):
    """
    Phase 3 — same attack as Phase 2 but with DefenseEngine active.
    Trust scores from DefenseEngine feed into get_consensus() as weights.
    """
    print("\n" + "="*55)
    print(f"PHASE 3 — Defended ({attack_type} poisoning + defense)")
    print(f"  malicious={N_MALICIOUS}/{N_TOTAL}  IF + external anchoring + quarantine")
    print("="*55)

    random.seed(SEED)
    participants = create_participants(
        n_total            = N_TOTAL,
        n_malicious        = N_MALICIOUS,
        honest_accuracy    = HONEST_ACCURACY,
        flip_rate          = FLIP_RATE,
        attack_start_round = ATTACK_START_ROUND,
        seed               = SEED,
        attack_type        = attack_type,
    )

    participant_ids = [p.participant_id for p in participants]
    defense         = DefenseEngine(participant_ids)

    accuracies      = []
    pre_attack      = []
    post_attack     = []

    for r in range(1, N_ROUNDS + 1):
        db_round = r + round_offset

        # Run round — submissions written to DB
        run_round(db_round, participants, ground_truth,
                  trust_scores=None, urls_per_round=URLS_PER_ROUND, sim_round=r)

        # Defense computes trust scores from this round's submissions
        trust_scores = defense.update(r, db_round, ground_truth)

        # Measure accuracy using trust-weighted consensus
        metrics = measure_accuracy(db_round, ground_truth, trust_scores=trust_scores)
        log_accuracy(db_round, metrics, condition=f"defended_{attack_type}")
        accuracies.append(metrics["accuracy"])

        if r <= ATTACK_START_ROUND:
            pre_attack.append(metrics["accuracy"])
        else:
            post_attack.append(metrics["accuracy"])

        if r % 10 == 0:
            phase = "PRE " if r <= ATTACK_START_ROUND else "POST"
            honest_trust    = [v for pid, v in trust_scores.items() if pid < N_TOTAL - N_MALICIOUS]
            malicious_trust = [v for pid, v in trust_scores.items() if pid >= N_TOTAL - N_MALICIOUS]
            honest_ext      = [defense._last_ext_scores.get(pid, 0) for pid in range(N_TOTAL - N_MALICIOUS)]
            malicious_ext   = [defense._last_ext_scores.get(pid, 0) for pid in range(N_TOTAL - N_MALICIOUS, N_TOTAL)]
            avg_h  = sum(honest_trust)   / len(honest_trust)
            avg_m  = sum(malicious_trust)/ len(malicious_trust)
            avg_he = sum(honest_ext)     / len(honest_ext)
            avg_me = sum(malicious_ext)  / len(malicious_ext)
            print(f"  Round {r:02d} [{phase}] | acc={metrics['accuracy']:.3f}  "
                  f"rec={metrics['recall']:.3f}  "
                  f"trust: honest={avg_h:.2f} mal={avg_m:.2f}  "
                  f"ext: honest={avg_he:.2f} mal={avg_me:.2f}")

    avg_pre  = sum(pre_attack)  / len(pre_attack)
    avg_post = sum(post_attack) / len(post_attack)
    drop     = avg_pre - avg_post

    print(f"\n  Avg accuracy pre-attack  : {avg_pre:.4f}")
    print(f"  Avg accuracy post-attack : {avg_post:.4f}")
    print(f"  Accuracy drop (defended) : {drop:+.4f}")

    # Compare against undefended drop
    undefended_drop = 0.0647 if attack_type == "whitelist" else 0.1267
    print(f"  Undefended drop was      : +{undefended_drop:.4f}")

    if drop < undefended_drop:
        print("  ✅ Phase 3 checkpoint PASSED — defense reduces attack damage")
    else:
        print("  ❌ Phase 3 checkpoint FAILED — defense not helping")

    return accuracies, drop, defense

def run_phase4_adaptive(ground_truth, attack_type="whitelist",
                        round_offset=0, undefended_drop=0.05):
    """
    Phase 4a — Adaptive attacker, no defense.
    Compare damage vs static attacker to show adaptive is harder to detect.
    """
    print("\n" + "="*55)
    print(f"PHASE 4a — Adaptive attack ({attack_type}, no defense)")
    print(f"  malicious={N_MALICIOUS}/{N_TOTAL}  adaptive flip rate  "
          f"attack_starts=round {ATTACK_START_ROUND+1}")
    print("="*55)

    random.seed(SEED)
    participants = create_participants(
        n_total            = N_TOTAL,
        n_malicious        = N_MALICIOUS,
        honest_accuracy    = HONEST_ACCURACY,
        flip_rate          = FLIP_RATE,
        attack_start_round = ATTACK_START_ROUND,
        seed               = SEED,
        attack_type        = attack_type,
        adaptive           = True,
    )

    accuracies  = []
    pre_attack  = []
    post_attack = []

    for r in range(1, N_ROUNDS + 1):
        db_round = r + round_offset
        run_round(db_round, participants, ground_truth,
                  trust_scores=None, urls_per_round=URLS_PER_ROUND, sim_round=r)
        metrics = measure_accuracy(db_round, ground_truth, trust_scores=None)
        log_accuracy(db_round, metrics, condition=f"adaptive_{attack_type}")
        accuracies.append(metrics["accuracy"])

        if r <= ATTACK_START_ROUND:
            pre_attack.append(metrics["accuracy"])
        else:
            post_attack.append(metrics["accuracy"])

        if r % 10 == 0:
            phase = "PRE " if r <= ATTACK_START_ROUND else "POST"
            # Show current flip rates of adaptive attackers
            mal_participants = [p for p in participants if p.is_malicious]
            avg_flip = sum(p.get_current_flip_rate() for p in mal_participants) / len(mal_participants)
            print(f"  Round {r:02d} [{phase}] | acc={metrics['accuracy']:.3f}  "
                  f"prec={metrics['precision']:.3f}  "
                  f"rec={metrics['recall']:.3f}  "
                  f"avg_flip_rate={avg_flip:.2f}")

    avg_pre  = sum(pre_attack)  / len(pre_attack)
    avg_post = sum(post_attack) / len(post_attack)
    drop     = avg_pre - avg_post

    print(f"\n  Avg accuracy pre-attack   : {avg_pre:.4f}")
    print(f"  Avg accuracy post-attack  : {avg_post:.4f}")
    print(f"  Adaptive drop             : {drop:+.4f}")
    print(f"  Static drop was           : {undefended_drop:+.4f}")

    if drop > 0.01:
        print("  ✅ Adaptive attack causing damage (sustained, harder to detect)")
    else:
        print("  ⚠️  Adaptive attack causing minimal damage — attacker too cautious")

    return accuracies, drop


def run_phase4b_adaptive_defended(ground_truth, attack_type="whitelist",
                                   round_offset=0, static_defended_drop=0.035):
    """
    Phase 4b — Adaptive attacker WITH defense active.
    Key question: does IF struggle more against adaptive than static?
    Does external anchoring remain robust?
    """
    print("\n" + "="*55)
    print(f"PHASE 4b — Adaptive attack + defense ({attack_type})")
    print(f"  Key question: which defense layer holds against adaptive attacker?")
    print("="*55)

    random.seed(SEED)
    participants = create_participants(
        n_total            = N_TOTAL,
        n_malicious        = N_MALICIOUS,
        honest_accuracy    = HONEST_ACCURACY,
        flip_rate          = FLIP_RATE,
        attack_start_round = ATTACK_START_ROUND,
        seed               = SEED,
        attack_type        = attack_type,
        adaptive           = True,
    )

    participant_ids = [p.participant_id for p in participants]
    defense         = DefenseEngine(participant_ids)

    accuracies  = []
    pre_attack  = []
    post_attack = []

    for r in range(1, N_ROUNDS + 1):
        db_round = r + round_offset
        run_round(db_round, participants, ground_truth,
                  trust_scores=None, urls_per_round=URLS_PER_ROUND, sim_round=r)

        trust_scores = defense.update(r, db_round, ground_truth)
        metrics = measure_accuracy(db_round, ground_truth, trust_scores=trust_scores)
        log_accuracy(db_round, metrics, condition=f"adaptive_defended_{attack_type}")
        accuracies.append(metrics["accuracy"])

        if r <= ATTACK_START_ROUND:
            pre_attack.append(metrics["accuracy"])
        else:
            post_attack.append(metrics["accuracy"])

        if r % 10 == 0:
            phase = "PRE " if r <= ATTACK_START_ROUND else "POST"
            honest_trust    = [v for pid, v in trust_scores.items()
                               if pid < N_TOTAL - N_MALICIOUS]
            malicious_trust = [v for pid, v in trust_scores.items()
                               if pid >= N_TOTAL - N_MALICIOUS]
            honest_ext      = [defense._last_ext_scores.get(pid, 0)
                               for pid in range(N_TOTAL - N_MALICIOUS)]
            malicious_ext   = [defense._last_ext_scores.get(pid, 0)
                               for pid in range(N_TOTAL - N_MALICIOUS, N_TOTAL)]
            avg_h  = sum(honest_trust)    / len(honest_trust)
            avg_m  = sum(malicious_trust) / len(malicious_trust)
            avg_he = sum(honest_ext)      / len(honest_ext)
            avg_me = sum(malicious_ext)   / len(malicious_ext)
            mal_participants = [p for p in participants if p.is_malicious]
            avg_flip = sum(p.get_current_flip_rate() for p in mal_participants) / len(mal_participants)
            print(f"  Round {r:02d} [{phase}] | acc={metrics['accuracy']:.3f}  "
                  f"trust: h={avg_h:.2f} m={avg_m:.2f}  "
                  f"ext: h={avg_he:.2f} m={avg_me:.2f}  "
                  f"flip={avg_flip:.2f}")

    avg_pre  = sum(pre_attack)  / len(pre_attack)
    avg_post = sum(post_attack) / len(post_attack)
    drop     = avg_pre - avg_post

    print(f"\n  Avg accuracy pre-attack             : {avg_pre:.4f}")
    print(f"  Avg accuracy post-attack (defended) : {avg_post:.4f}")
    print(f"  Adaptive defended drop              : {drop:+.4f}")
    print(f"  Static defended drop was            : {static_defended_drop:+.4f}")

    if drop <= static_defended_drop:
        print("  ✅ Defense holds against adaptive attacker")
    else:
        print("  ⚠️  Adaptive attacker evades defense better than static")
        print("     → External anchoring is the load-bearing layer (cumulative acc can't be faked)")

    return accuracies, drop

def run_phase5_threshold_sweep(ground_truth, round_offset=0):
    """
    Phase 5 — Threshold sweep: 0 to 10 malicious participants.
    Runs full defended pipeline at each level.
    Records average post-attack accuracy to find Byzantine breakdown point.

    Classical Byzantine limit for n=20: f = 10 (majority = 11 honest needed)
    Analytical prediction with external anchoring: f = 11-12
    Empirical result: where does accuracy collapse?
    """
    print("\n" + "="*55)
    print("PHASE 5 — Threshold sweep (0–10 malicious, defended)")
    print(f"  n_total={N_TOTAL}  honest_accuracy={HONEST_ACCURACY}")
    print(f"  Classical Byzantine limit: f < {N_TOTAL//2} = {N_TOTAL//2}")
    print("="*55)

    results = []   # list of {n_malicious, avg_accuracy, drop}

    for n_mal in range(0, 11):
        random.seed(SEED)

        participants = create_participants(
            n_total            = N_TOTAL,
            n_malicious        = n_mal,
            honest_accuracy    = HONEST_ACCURACY,
            flip_rate          = FLIP_RATE,
            attack_start_round = ATTACK_START_ROUND,
            seed               = SEED,
            attack_type        = "whitelist",
            adaptive           = False,
        )

        participant_ids = [p.participant_id for p in participants]
        defense         = DefenseEngine(participant_ids)

        post_attack_accs = []
        current_offset   = round_offset + n_mal * N_ROUNDS

        for r in range(1, N_ROUNDS + 1):
            db_round = r + current_offset
            run_round(db_round, participants, ground_truth,
                      trust_scores=None, urls_per_round=URLS_PER_ROUND,
                      sim_round=r)
            trust_scores = defense.update(r, db_round, ground_truth)
            metrics = measure_accuracy(db_round, ground_truth,
                                       trust_scores=trust_scores)
            log_accuracy(db_round, metrics,
                         condition=f"threshold_{n_mal}_malicious")

            if r > ATTACK_START_ROUND:
                post_attack_accs.append(metrics["accuracy"])

        avg_acc = sum(post_attack_accs) / len(post_attack_accs)
        results.append({
            "n_malicious": n_mal,
            "avg_accuracy": avg_acc,
        })

        status = "✅" if avg_acc >= 0.90 else "❌ BREAKDOWN"
        print(f"  {n_mal:2d} malicious | avg_acc={avg_acc:.4f}  {status}")

    # Find empirical breakdown point
    breakdown = next(
        (r["n_malicious"] for r in results if r["avg_accuracy"] < 0.90),
        None
    )

    print(f"\n  Classical Byzantine limit : f < {N_TOTAL // 2}  ({N_TOTAL // 2} malicious = breakdown)")
    if breakdown is not None:
        print(f"  Empirical breakdown point : f = {breakdown} malicious participants")
        if breakdown > N_TOTAL // 2:
            print(f"  ✅ Defense extends Byzantine limit by {breakdown - N_TOTAL//2} node(s)")
        elif breakdown == N_TOTAL // 2:
            print(f"  ➡️  Defense matches classical Byzantine limit")
        else:
            print(f"  ⚠️  Defense breaks before classical limit — check trust weight integration")
    else:
        print(f"  ✅ Defense held at all levels tested (0–10 malicious)")

    return results


if __name__ == "__main__":
    init_db()
    ground_truth = load_ground_truth()

    # Phase 1 — baseline
    run_phase1_baseline(ground_truth)

    # Phase 2 — static attack (no defense)
    _, drop_wl = run_phase2_attack(ground_truth, attack_type="whitelist",
                                    round_offset=N_ROUNDS)
    _, drop_bl = run_phase2_attack(ground_truth, attack_type="blacklist",
                                    round_offset=N_ROUNDS * 2)

    # Phase 3 — static attack + defense
    _, def_drop_wl, _ = run_phase3_defended(ground_truth, attack_type="whitelist",
                                             round_offset=N_ROUNDS * 3,
                                             undefended_drop=drop_wl)
    _, def_drop_bl, _ = run_phase3_defended(ground_truth, attack_type="blacklist",
                                             round_offset=N_ROUNDS * 4,
                                             undefended_drop=drop_bl)

    # Phase 4a — adaptive attack (no defense)
    _, adap_drop_wl = run_phase4_adaptive(ground_truth, attack_type="whitelist",
                                           round_offset=N_ROUNDS * 5,
                                           undefended_drop=drop_wl)
    _, adap_drop_bl = run_phase4_adaptive(ground_truth, attack_type="blacklist",
                                           round_offset=N_ROUNDS * 6,
                                           undefended_drop=drop_bl)

    # Phase 4b — adaptive attack + defense
    run_phase4b_adaptive_defended(ground_truth, attack_type="whitelist",
                                   round_offset=N_ROUNDS * 7,
                                   static_defended_drop=def_drop_wl)
    run_phase4b_adaptive_defended(ground_truth, attack_type="blacklist",
                                   round_offset=N_ROUNDS * 8,
                                   static_defended_drop=def_drop_bl)
    
    # Phase 5 — threshold sweep
    threshold_results = run_phase5_threshold_sweep(
        ground_truth,
        round_offset=N_ROUNDS * 9    # after all previous phases
    )

    # Phase 6 — generate all plots
    generate_all_plots(threshold_results=threshold_results)
    
    