# if_history_test.py — throwaway diagnostic, not part of the deliverable.
# Tests whether fitting IF on a WINDOW of recent rounds (instead of one round's
# 20-point snapshot) closes the trust gap, holding n_total=20 fixed.

import sqlite3, random
import numpy as np
from sklearn.ensemble import IsolationForest
from modules.participant import create_participants
from modules.simulation  import load_ground_truth, run_round

N_TOTAL, N_MAL = 20, 8
N_ROUNDS = 60
SEED = 42

def get_conn():
    return sqlite3.connect("data/if_history_test.db")

conn = get_conn()
cur = conn.cursor()
cur.execute("DROP TABLE IF EXISTS submissions")
cur.execute("""CREATE TABLE submissions (id INTEGER PRIMARY KEY AUTOINCREMENT,
    round_num INTEGER, participant_id INTEGER, url TEXT, label INTEGER, is_malicious INTEGER)""")
conn.commit()

random.seed(SEED)
participants = create_participants(N_TOTAL, N_MAL, 0.85, flip_rate=0.80,
                                    attack_start_round=10, attack_type="whitelist", seed=SEED)
gt = load_ground_truth("data/ground_truth.csv")

# Manually replicate EMA agreement_rate feature only (the dominant IF feature)
ema = {p.participant_id: 0.8 for p in participants}
history_rows = []   # list of (pid, agreement_ema) per round, all rounds kept

gap_snapshot = []   # IF fit on 1 round only (current behavior)
gap_windowed = []   # IF fit on last 10 rounds of history stacked

for r in range(1, N_ROUNDS + 1):
    run_round(r, participants, gt, urls_per_round=30, sim_round=r, conn=conn, commit=True)
    cur.execute("SELECT participant_id, url, label FROM submissions WHERE round_num=?", (r,))
    rows = cur.fetchall()
    votes = {}
    for pid, url, label in rows:
        votes.setdefault(url, {0:0,1:0})[label] += 1
    consensus = {u: (1 if v[1]>=v[0] else 0) for u, v in votes.items()}

    by_pid = {}
    for pid, url, label in rows:
        by_pid.setdefault(pid, []).append((url, label))
    for pid, subs in by_pid.items():
        agree = sum(1 for u,l in subs if consensus.get(u,-1)==l) / len(subs)
        ema[pid] = 0.2*agree + 0.8*ema[pid]
        history_rows.append((r, pid, ema[pid]))

    if r <= 10:
        continue

    pids = sorted(ema.keys())

    # (a) snapshot: current behavior — fit on this round's 20 points, 1 feature
    X_snap = np.array([[ema[pid]] for pid in pids])
    clf = IsolationForest(n_estimators=100, contamination=0.25, random_state=42).fit(X_snap)
    s = clf.score_samples(X_snap)
    s = (s - s.min()) / (s.max() - s.min() + 1e-9)
    honest = [s[i] for i,pid in enumerate(pids) if pid < N_TOTAL-N_MAL]
    mal    = [s[i] for i,pid in enumerate(pids) if pid >= N_TOTAL-N_MAL]
    gap_snapshot.append(np.mean(honest) - np.mean(mal))

    # (b) windowed: fit on last 10 rounds' worth of (pid, ema) pairs stacked = 200 pts
    recent = [row for row in history_rows if row[0] > r - 10]
    X_win = np.array([[v] for (_, _, v) in recent])
    clf2 = IsolationForest(n_estimators=100, contamination=0.25, random_state=42).fit(X_win)
    # score only THIS round's 20 current points against that fitted model
    s2 = clf2.score_samples(X_snap)
    s2 = (s2 - s2.min()) / (s2.max() - s2.min() + 1e-9)
    honest2 = [s2[i] for i,pid in enumerate(pids) if pid < N_TOTAL-N_MAL]
    mal2    = [s2[i] for i,pid in enumerate(pids) if pid >= N_TOTAL-N_MAL]
    gap_windowed.append(np.mean(honest2) - np.mean(mal2))

conn.close()
print(f"Snapshot fit (current design): avg IF gap = {np.mean(gap_snapshot):.4f}")
print(f"Windowed fit (10-round history): avg IF gap = {np.mean(gap_windowed):.4f}")