# debug.py — run after main.py to inspect what's actually in the DB

from modules.database import get_connection

conn = get_connection()
cur = conn.cursor()

# 1. How many submissions exist?
cur.execute("SELECT COUNT(*) FROM submissions")
print(f"Total submissions in DB: {cur.fetchone()[0]}")
print(f"Expected: {60 * 20 * 30} = {60*20*30}")

# 2. Sample 5 rows from submissions
print("\nSample submissions (round 1):")
cur.execute("SELECT * FROM submissions WHERE round_num=1 LIMIT 5")
for row in cur.fetchall():
    print(f"  {row}")

# 3. What does get_consensus return for round 1?
from modules.simulation import get_consensus
consensus = get_consensus(1, trust_scores=None)
print(f"\nConsensus round 1 — total URLs: {len(consensus)}")
print(f"Sample consensus: {list(consensus.items())[:5]}")

# 4. Check ground truth for those URLs
import pandas as pd
gt = dict(zip(
    pd.read_csv("data/ground_truth.csv")["url"],
    pd.read_csv("data/ground_truth.csv")["label"]
))
print(f"\nGround truth check for consensus URLs in round 1:")
matches = 0
for url, pred in list(consensus.items())[:10]:
    true = gt.get(url, "NOT FOUND")
    match = "✓" if pred == true else "✗"
    print(f"  {match} pred={pred} true={true}  {url[:60]}")

conn.close()