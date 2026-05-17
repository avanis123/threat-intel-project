# debug2.py — replace entire file contents with this

from modules.database import get_connection
from modules.simulation import load_ground_truth, get_consensus

gt = load_ground_truth()

conn = get_connection()
cur  = conn.cursor()

# Phase 3 whitelist defended used db rounds 181–240 (offset = N_ROUNDS * 3 = 180)
# Let's check round 240 (sim round 60) — peak attack
db_round = 240

cur.execute("SELECT participant_id, url, label FROM submissions WHERE round_num=?", (db_round,))
rows = cur.fetchall()

# Compute consensus for that round
from collections import defaultdict
votes = defaultdict(lambda: {0:0, 1:0})
for pid, url, label in rows:
    votes[url][label] += 1
consensus = {url: (1 if v[1] >= v[0] else 0) for url, v in votes.items()}

# Per participant agreement rate and external accuracy
by_pid = defaultdict(list)
for pid, url, label in rows:
    by_pid[pid].append((url, label))

print(f"{'PID':>4}  {'agree_rate':>10}  {'ext_acc':>7}  {'type':>10}")
print("-" * 40)
for pid in sorted(by_pid.keys()):
    subs = by_pid[pid]
    agree = sum(1 for url, label in subs if consensus.get(url) == label) / len(subs)
    ext   = sum(1 for url, label in subs if gt.get(url, -1) == label)   / len(subs)
    kind  = "MALICIOUS" if pid >= 15 else "honest"
    print(f"{pid:>4}  {agree:>10.3f}  {ext:>7.3f}  {kind:>10}")

conn.close()