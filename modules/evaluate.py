# modules/evaluate.py
# Owns: all result plots. Call generate_all_plots() after main.py completes.

import os
import sqlite3
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns
from modules.database import get_connection

os.makedirs("results", exist_ok=True)

# ── Consistent visual style ───────────────────────────────────────────────────
COLORS = {
    "baseline":          "#4CAF50",   # green
    "attack_whitelist":  "#F44336",   # red
    "attack_blacklist":  "#FF9800",   # orange
    "defended_white":    "#2196F3",   # blue
    "defended_black":    "#9C27B0",   # purple
    "adaptive":          "#E91E63",   # pink
    "adaptive_def":      "#00BCD4",   # teal
    "honest":            "#4CAF50",
    "malicious":         "#F44336",
}

plt.rcParams.update({
    "figure.facecolor":  "#0f1117",
    "axes.facecolor":    "#1a1d27",
    "axes.edgecolor":    "#3a3d4d",
    "axes.labelcolor":   "#e2e8f0",
    "axes.titlecolor":   "#e2e8f0",
    "xtick.color":       "#8892a4",
    "ytick.color":       "#8892a4",
    "text.color":        "#e2e8f0",
    "grid.color":        "#2a2d3d",
    "grid.linestyle":    "--",
    "grid.alpha":        0.5,
    "legend.facecolor":  "#1a1d27",
    "legend.edgecolor":  "#3a3d4d",
    "font.family":       "monospace",
})

N_ROUNDS           = 60
ATTACK_START_ROUND = 10


def _fetch_condition(condition, col="accuracy"):
    """Fetch all rows for a given condition label, ordered by round_num."""
    conn = get_connection()
    cur  = conn.cursor()
    cur.execute(
        f"SELECT round_num, {col} FROM accuracy_log WHERE condition=? ORDER BY round_num",
        (condition,)
    )
    rows = cur.fetchall()
    conn.close()
    return [r[1] for r in rows]


def _fetch_trust_scores(condition_prefix):
    """Fetch trust scores from trust_scores table for a given experiment."""
    conn = get_connection()
    cur  = conn.cursor()
    cur.execute(
        "SELECT round_num, participant_id, final_score FROM trust_scores "
        "WHERE round_num IN "
        "(SELECT DISTINCT round_num FROM accuracy_log WHERE condition LIKE ?) "
        "ORDER BY round_num, participant_id",
        (f"{condition_prefix}%",)
    )
    rows = cur.fetchall()
    conn.close()
    return rows


def _savefig(name):
    path = os.path.join("results", name)
    plt.savefig(path, dpi=150, bbox_inches="tight",
                facecolor=plt.rcParams["figure.facecolor"])
    plt.close()
    print(f"  Saved: {path}")


# ── Plot 1 — Baseline accuracy over 60 rounds ────────────────────────────────
def plot1_baseline():
    print("Generating Plot 1 — Baseline accuracy...")
    acc = _fetch_condition("baseline")
    if not acc:
        print("  ⚠️  No baseline data found — skipping"); return

    rounds = list(range(1, len(acc) + 1))
    fig, ax = plt.subplots(figsize=(10, 4))
    ax.plot(rounds, acc, color=COLORS["baseline"], linewidth=2, label="Baseline accuracy")
    ax.axhline(y=sum(acc)/len(acc), color=COLORS["baseline"],
               linestyle=":", alpha=0.6, label=f"Mean = {sum(acc)/len(acc):.3f}")
    ax.axvline(x=ATTACK_START_ROUND, color="#666", linestyle="--",
               alpha=0.4, label="Attack start marker (reference)")
    ax.set_xlim(1, len(rounds))
    ax.set_ylim(0.5, 1.05)
    ax.set_xlabel("Round")
    ax.set_ylabel("Accuracy")
    ax.set_title("Plot 1 — Baseline: All Honest Participants (No Attack)")
    ax.legend(loc="lower right")
    ax.grid(True)
    _savefig("plot1_baseline.png")


# ── Plot 2 — Attack damage: whitelist vs blacklist ───────────────────────────
def plot2_attack_comparison():
    print("Generating Plot 2 — Attack comparison...")
    wl = _fetch_condition("attack_whitelist")
    bl = _fetch_condition("attack_blacklist")
    if not wl or not bl:
        print("  ⚠️  Missing attack data — skipping"); return

    rounds = list(range(1, len(wl) + 1))
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    for ax, data, label, color, metric_name in [
        (axes[0], wl, "Whitelist poisoning", COLORS["attack_whitelist"], "recall"),
        (axes[1], bl, "Blacklist poisoning", COLORS["attack_blacklist"], "precision"),
    ]:
        rec  = _fetch_condition("attack_whitelist", "recall")   if metric_name == "recall"    else []
        prec = _fetch_condition("attack_blacklist", "precision") if metric_name == "precision" else []
        metric_data = rec if metric_name == "recall" else prec

        ax.plot(rounds, data, color=color, linewidth=2, label="Accuracy")
        if metric_data:
            ax.plot(rounds, metric_data, color="#FFD700", linewidth=1.5,
                    linestyle="--", label=metric_name.capitalize())
        ax.axvline(x=ATTACK_START_ROUND, color="white", linestyle="--",
                   alpha=0.5, label="Attack activates")
        ax.axhspan(0, 0.85, alpha=0.08, color=color)
        ax.set_xlim(1, len(rounds))
        ax.set_ylim(0.4, 1.05)
        ax.set_xlabel("Round")
        ax.set_ylabel("Score")
        ax.set_title(f"{label}\n({'Recall drops — threats slip through' if metric_name=='recall' else 'Precision drops — safe URLs blocked'})")
        ax.legend(loc="lower left")
        ax.grid(True)

    fig.suptitle("Plot 2 — Attack Damage: Whitelist vs Blacklist Poisoning",
                 fontsize=13, y=1.01)
    plt.tight_layout()
    _savefig("plot2_attack_comparison.png")


# ── Plot 3 — Defense recovery: undefended vs defended ────────────────────────
def plot3_defense_recovery():
    print("Generating Plot 3 — Defense recovery...")
    wl_att  = _fetch_condition("attack_whitelist")
    wl_def  = _fetch_condition("defended_whitelist")
    bl_att  = _fetch_condition("attack_blacklist")
    bl_def  = _fetch_condition("defended_blacklist")

    if not wl_att or not wl_def:
        print("  ⚠️  Missing defended data — skipping"); return

    rounds = list(range(1, N_ROUNDS + 1))
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    for ax, att, defn, title in [
        (axes[0], wl_att, wl_def, "Whitelist Poisoning"),
        (axes[1], bl_att, bl_def, "Blacklist Poisoning"),
    ]:
        att = att[:N_ROUNDS]
        defn = defn[:N_ROUNDS]
        ax.plot(rounds, att,  color=COLORS["attack_whitelist"],
                linewidth=2, label="Undefended", alpha=0.8)
        ax.plot(rounds, defn, color=COLORS["defended_white"],
                linewidth=2, label="Defended (IF + External + Quarantine)")
        ax.axvline(x=ATTACK_START_ROUND, color="white", linestyle="--",
                   alpha=0.5, label="Attack activates")
        ax.fill_between(rounds, att, defn,
                        where=[d > a for a, d in zip(att, defn)],
                        alpha=0.15, color=COLORS["defended_white"],
                        label="Defense improvement")
        ax.set_xlim(1, N_ROUNDS)
        ax.set_ylim(0.4, 1.05)
        ax.set_xlabel("Round")
        ax.set_ylabel("Accuracy")
        ax.set_title(f"{title}\nUndefended vs Defended")
        ax.legend(loc="lower right", fontsize=8)
        ax.grid(True)

    fig.suptitle("Plot 3 — Defense Recovery: Two-Layer Trust Scoring System",
                 fontsize=13, y=1.01)
    plt.tight_layout()
    _savefig("plot3_defense_recovery.png")


# ── Plot 4 — Threshold breakdown curve ───────────────────────────────────────
def plot4_threshold_curve(threshold_results):
    print("Generating Plot 4 — Threshold breakdown curve...")
    if not threshold_results:
        print("  ⚠️  No threshold data — skipping"); return

    x   = [r["n_malicious"] for r in threshold_results]
    y   = [r["avg_accuracy"] for r in threshold_results]
    n   = 20
    byz = n // 2   # classical Byzantine limit

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.plot(x, y, color=COLORS["defended_white"], linewidth=2.5,
            marker="o", markersize=7, label="Defended accuracy (avg rounds 11–60)")

    # Classical Byzantine limit line
    ax.axvline(x=byz, color="#F44336", linestyle="--", linewidth=1.5,
               label=f"Classical Byzantine limit (f={byz})")

    # Breakdown threshold line at 0.90
    ax.axhline(y=0.90, color="#FFD700", linestyle=":", linewidth=1.5,
               label="Breakdown threshold (acc=0.90)")

    # Shade breakdown region
    breakdown = next((r["n_malicious"] for r in threshold_results
                      if r["avg_accuracy"] < 0.90), None)
    if breakdown is not None:
        ax.axvspan(breakdown - 0.5, max(x) + 0.5, alpha=0.1,
                   color="#F44336", label=f"Breakdown region (f≥{breakdown})")
        ax.annotate(f"Empirical breakdown\nf={breakdown}",
                    xy=(breakdown, threshold_results[breakdown]["avg_accuracy"]),
                    xytext=(breakdown + 0.3, 0.80),
                    arrowprops=dict(arrowstyle="->", color="white", lw=1.2),
                    color="white", fontsize=9)

    ax.set_xlim(-0.3, max(x) + 0.3)
    ax.set_ylim(0.5, 1.05)
    ax.set_xlabel("Number of Malicious Participants (f)")
    ax.set_ylabel("Average Defended Accuracy (rounds 11–60)")
    ax.set_title("Plot 4 — Byzantine Fault Tolerance Threshold Curve\n"
                 f"n={n} participants, honest_accuracy=0.85, flip_rate=0.80")
    ax.set_xticks(x)
    ax.legend(loc="lower left", fontsize=9)
    ax.grid(True)
    _savefig("plot4_threshold_curve.png")


# ── Plot 5 — Static vs adaptive attacker comparison ──────────────────────────
def plot5_static_vs_adaptive():
    print("Generating Plot 5 — Static vs adaptive attacker...")
    static  = _fetch_condition("attack_whitelist")
    adaptive = _fetch_condition("adaptive_whitelist")

    if not static or not adaptive:
        print("  ⚠️  Missing adaptive data — skipping"); return

    rounds = list(range(1, N_ROUNDS + 1))
    static   = static[:N_ROUNDS]
    adaptive = adaptive[:N_ROUNDS]

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.plot(rounds, static,   color=COLORS["attack_whitelist"],
            linewidth=2, label="Static attacker (fixed 80% flip rate)")
    ax.plot(rounds, adaptive, color=COLORS["adaptive"],
            linewidth=2, linestyle="--", label="Adaptive attacker (throttled flip rate)")
    ax.axvline(x=ATTACK_START_ROUND, color="white", linestyle="--",
               alpha=0.5, label="Attack activates (round 10)")
    ax.set_xlim(1, N_ROUNDS)
    ax.set_ylim(0.5, 1.05)
    ax.set_xlabel("Round")
    ax.set_ylabel("Accuracy (no defense)")
    ax.set_title("Plot 5 — Static vs Adaptive Attacker\n"
                 "Adaptive throttles flip rate to evade detection — causes less damage but persists longer")
    ax.legend(loc="lower right")
    ax.grid(True)

    # Annotate key insight
    ax.annotate("Adaptive attacker\npulls back to avoid detection",
                xy=(45, min(adaptive[44:54])),
                xytext=(35, 0.75),
                arrowprops=dict(arrowstyle="->", color="#E91E63", lw=1.2),
                color="#E91E63", fontsize=9)
    _savefig("plot5_static_vs_adaptive.png")


# ── Plot 6 — Fixed: whitelist FN left, blacklist FP right ────────────────────
def plot6_cumulative_damage():
    print("Generating Plot 6 — Cumulative damage...")
    conn = get_connection()
    cur  = conn.cursor()

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    # Left panel — missed threats (FN) from whitelist attack
    wl_conditions = {
        "baseline":           "Baseline",
        "attack_whitelist":   "Undefended (whitelist)",
        "defended_whitelist": "Defended (whitelist)",
        "adaptive_whitelist": "Adaptive (whitelist)",
    }
    wl_colors = [COLORS["baseline"], COLORS["attack_whitelist"],
                 COLORS["defended_white"], COLORS["adaptive"]]

    for (condition, label), color in zip(wl_conditions.items(), wl_colors):
        cur.execute(
            "SELECT recall FROM accuracy_log WHERE condition=? ORDER BY round_num",
            (condition,)
        )
        rows = [r[0] for r in cur.fetchall()]
        if not rows:
            continue
        missed     = [max(0.0, 1.0 - r) for r in rows]
        cum_missed = list(np.cumsum(missed))
        axes[0].plot(range(1, len(cum_missed)+1), cum_missed,
                     linewidth=2, label=label, color=color)

    axes[0].axvline(x=ATTACK_START_ROUND, color="white", linestyle="--",
                    alpha=0.5, label="Attack activates")
    axes[0].set_xlabel("Round")
    axes[0].set_ylabel("Cumulative false negatives")
    axes[0].set_title("Cumulative Missed Threats (FN)\n"
                       "Malicious URLs that slipped through as safe")
    axes[0].legend(fontsize=8)
    axes[0].grid(True)

    # Right panel — wrongly blocked (FP) from blacklist attack
    bl_conditions = {
        "baseline":           "Baseline",
        "attack_blacklist":   "Undefended (blacklist)",
        "defended_blacklist": "Defended (blacklist)",
        "adaptive_blacklist": "Adaptive (blacklist)",
    }
    bl_colors = [COLORS["baseline"], COLORS["attack_blacklist"],
                 COLORS["defended_black"], COLORS["adaptive"]]

    for (condition, label), color in zip(bl_conditions.items(), bl_colors):
        cur.execute(
            "SELECT precision FROM accuracy_log WHERE condition=? ORDER BY round_num",
            (condition,)
        )
        rows = [r[0] for r in cur.fetchall()]
        if not rows:
            continue
        blocked     = [max(0.0, 1.0 - r) for r in rows]
        cum_blocked = list(np.cumsum(blocked))
        axes[1].plot(range(1, len(cum_blocked)+1), cum_blocked,
                     linewidth=2, label=label, color=color)

    axes[1].axvline(x=ATTACK_START_ROUND, color="white", linestyle="--",
                    alpha=0.5, label="Attack activates")
    axes[1].set_xlabel("Round")
    axes[1].set_ylabel("Cumulative false positives")
    axes[1].set_title("Cumulative Wrongly Blocked URLs (FP)\n"
                       "Legitimate URLs flagged as malicious")
    axes[1].legend(fontsize=8)
    axes[1].grid(True)

    conn.close()
    fig.suptitle("Plot 6 — Cumulative Operational Damage Over 60 Rounds",
                 fontsize=13, y=1.01)
    plt.tight_layout()
    _savefig("plot6_cumulative_damage.png")


# ── Plot 7 — Fixed: scope to one experiment, smooth per-participant lines ─────
def plot7_trust_evolution():
    print("Generating Plot 7 — Trust score evolution...")
    conn = get_connection()
    cur  = conn.cursor()

    # Scope to defended_whitelist experiment only (Phase 3, offset = N_ROUNDS*3)
    # DB rounds 181–240
    offset_start = N_ROUNDS * 3 + 1
    offset_end   = N_ROUNDS * 4

    cur.execute(
        "SELECT round_num, participant_id, final_score FROM trust_scores "
        "WHERE round_num BETWEEN ? AND ? "
        "ORDER BY round_num, participant_id",
        (offset_start, offset_end)
    )
    rows = cur.fetchall()
    conn.close()

    if not rows:
        print("  ⚠️  No trust scores found in expected range — skipping")
        return

    # Normalize round numbers to 1–60 for readability
    min_round = min(r[0] for r in rows)
    by_pid = {}
    for db_rn, pid, score in rows:
        sim_rn = db_rn - min_round + 1
        if pid not in by_pid:
            by_pid[pid] = {"rounds": [], "scores": []}
        by_pid[pid]["rounds"].append(sim_rn)
        by_pid[pid]["scores"].append(score)

    N_MAL   = 8
    N_TOT   = 20

    fig, ax = plt.subplots(figsize=(12, 5))

    for pid, data in sorted(by_pid.items()):
        is_mal = pid >= N_TOT - N_MAL
        color  = COLORS["malicious"] if is_mal else COLORS["honest"]
        alpha  = 0.9 if is_mal else 0.5
        lw     = 2.0 if is_mal else 1.2
        ax.plot(data["rounds"], data["scores"],
                color=color, alpha=alpha, linewidth=lw)

    # Shade the attack period
    ax.axvspan(ATTACK_START_ROUND, N_ROUNDS, alpha=0.05,
               color="#F44336", label="_nolegend_")
    ax.axvline(x=ATTACK_START_ROUND, color="white", linestyle="--",
               alpha=0.6, label="Attack activates (round 10)")

    honest_patch   = mpatches.Patch(color=COLORS["honest"],
                                    label="Honest participants (n=12)")
    malicious_patch = mpatches.Patch(color=COLORS["malicious"],
                                     label="Malicious participants (n=8)")
    attack_line    = plt.Line2D([0], [0], color="white", linestyle="--",
                                alpha=0.6, label="Attack activates (round 10)")
    ax.legend(handles=[honest_patch, malicious_patch, attack_line],
              loc="lower right")

    ax.set_xlim(1, N_ROUNDS)
    ax.set_ylim(0.3, 1.05)
    ax.set_xlabel("Simulation Round")
    ax.set_ylabel("Trust Score (0–1)")
    ax.set_title("Plot 7 — Trust Score Evolution (Defended Whitelist Run)\n"
                 "Honest participants maintain high trust; "
                 "malicious drop after attack activates at round 10")
    ax.grid(True)
    _savefig("plot7_trust_evolution.png")


# ── Plot 8 — Fixed: use actual accuracy floor per condition ───────────────────
def plot8_time_to_mitigation():
    print("Generating Plot 8 — Time to mitigation...")
    conn = get_connection()
    cur  = conn.cursor()

    def compute_ttm(condition):
        """
        Rounds until defended accuracy first reaches >= 0.95 after attack start.
        Uses the actual post-attack minimum as context —
        if accuracy never drops below 0.95, TTM = 0 (no mitigation needed).
        If accuracy drops and recovers, count rounds to first recovery.
        If never recovers, return N_ROUNDS - ATTACK_START_ROUND (full window).
        """
        cur.execute(
            "SELECT accuracy FROM accuracy_log WHERE condition=? ORDER BY round_num",
            (condition,)
        )
        rows = [r[0] for r in cur.fetchall()]
        if not rows:
            return None

        post = rows[ATTACK_START_ROUND:]
        if not post:
            return None

        # Find first round where accuracy dips below 0.95
        attack_start_idx = next(
            (i for i, a in enumerate(post) if a < 0.95), None
        )
        if attack_start_idx is None:
            return 0   # never dropped — defense prevented all damage

        # From that dip, find first recovery to >= 0.95
        for i in range(attack_start_idx, len(post)):
            if post[i] >= 0.95:
                return i - attack_start_idx + 1

        return len(post) - attack_start_idx   # never fully recovered

    conditions = [
        ("defended_whitelist",          "Static\nWhitelist"),
        ("defended_blacklist",          "Static\nBlacklist"),
        ("adaptive_defended_whitelist", "Adaptive\nWhitelist"),
        ("adaptive_defended_blacklist", "Adaptive\nBlacklist"),
    ]

    labels     = []
    ttms       = []
    colors_bar = []

    for cond, label in conditions:
        ttm = compute_ttm(cond)
        if ttm is not None:
            labels.append(label)
            ttms.append(ttm)
            colors_bar.append(
                COLORS["adaptive"] if "adaptive" in cond
                else COLORS["defended_white"]
            )

    conn.close()

    if not ttms:
        print("  ⚠️  No TTM data — skipping")
        return

    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(labels, ttms, color=colors_bar, width=0.5,
                  edgecolor="#3a3d4d", linewidth=1.2)
    ax.bar_label(bars,
                 labels=[f"{t} rounds" if t > 0 else "No drop" for t in ttms],
                 padding=4, color="white", fontsize=10)

    ax.set_ylabel("Rounds from first dip to recovery (>= 0.95 accuracy)")
    ax.set_title("Plot 8 — Time to Mitigation\n"
                 "Rounds elapsed between accuracy dip and recovery to ≥0.95")
    ax.set_ylim(0, max(ttms) * 1.4 if max(ttms) > 0 else 10)
    ax.grid(True, axis="y")

    static_patch   = mpatches.Patch(color=COLORS["defended_white"],
                                    label="Static attacker")
    adaptive_patch = mpatches.Patch(color=COLORS["adaptive"],
                                    label="Adaptive attacker")
    ax.legend(handles=[static_patch, adaptive_patch], loc="upper right")
    _savefig("plot8_time_to_mitigation.png")


# ── Master function ───────────────────────────────────────────────────────────
def generate_all_plots(threshold_results=None):
    print("\n" + "="*55)
    print("PHASE 6 — Generating all plots")
    print("="*55)
    plot1_baseline()
    plot2_attack_comparison()
    plot3_defense_recovery()
    plot4_threshold_curve(threshold_results)
    plot5_static_vs_adaptive()
    plot6_cumulative_damage()
    plot7_trust_evolution()
    plot8_time_to_mitigation()
    print("\n✅ All plots saved to results/")

if __name__ == "__main__":
    # Regenerate plots from existing DB — no simulation needed
    # Run this after main.py has completed at least once
    threshold_results = [
        {"n_malicious": i, "avg_accuracy": acc}
        for i, acc in enumerate([
            1.0000, 1.0000, 1.0000, 1.0000, 1.0000,
            0.9973, 0.9947, 0.9867, 0.9647, 0.9133, 0.8773
        ])
    ]
    generate_all_plots(threshold_results=threshold_results)