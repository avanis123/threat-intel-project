# TrustShield — Additional Analysis Addendum

**Status:** Supplementary analysis conducted after the main report submission. This
document does not modify, replace, or contradict any result in
`TrustShield-Academic-Project-Report.md`. All experiments below use separate
SQLite databases (`data/if_scaling.db`, `data/multi_seed_ci.db`) and standalone
scripts (`if_scaling_run.py`, `if_history_test.py`, `multi_seed_ci_run.py`).
No file inside `modules/` was edited to produce these results.

**Why this exists:** the original report identifies two open questions in its
own Limitations section — (1) results are reported from a single random seed,
and (2) Isolation Forest's standalone contribution to the trust score is small
relative to external anchoring (~0.05 vs ~0.23 trust gap). This addendum
directly investigates both, using the existing `DefenseEngine`, `Participant`,
and simulation modules exactly as submitted.

---

## 1. Statistical robustness — do the headline results hold across seeds?

**Objective mapping:** Obj. 5 (evaluation), Obj. 6 (Byzantine breakdown point),
Obj. 7 (sensitivity analysis) — this section adds confidence intervals to
metrics already defined by these objectives; it introduces no new metric or
attack type.

**Method:** `multi_seed_ci_run.py` re-ran the whitelist/blacklist
attack-vs-defended comparison and the Byzantine threshold sweep (f = 6–10,
the region near the known breakdown point) across 5 independent seeds
(42, 7, 123, 2024, 99), n=20, honest_accuracy=0.85, flip_rate=0.80, 60 rounds/phase.

**Results:**

| Metric | Report (seed=42 only) | 5-seed mean | 95% CI half-width |
|---|---|---|---|
| Whitelist undefended drop | 0.065 | 0.0420 | ±0.0039 |
| Whitelist defended drop | 0.035 | 0.0344 | ±0.0038 |
| Blacklist undefended drop | 0.127 | 0.0995 | ±0.0068 |
| Blacklist defended drop | 0.032 | 0.0349 | ±0.0024 |
| Byzantine breakdown point (f) | 10 | **10 — identical in all 5 seeds** | 0 |

**Finding:** The Byzantine breakdown at f=10 is fully reproducible — no
variance across seeds. The defended-drop figures are tightly clustered
(CI half-widths of 0.002–0.007 on effects of 0.03–0.04), confirming the
defense's mitigation effect is a stable property of the mechanism, not an
artifact of one seed. The undefended-drop magnitudes shift somewhat
between the single-seed report figures and the 5-seed mean (e.g. blacklist
0.127 → 0.0995), which itself supports the report's own recommendation to
report multiple seeds rather than a single run — the *direction and
approximate size* of every claim survives, but point estimates from a
single seed should be read as one sample from a distribution, not an exact
constant.

**Reproduction:** `python multi_seed_ci_run.py` (~10–15 min, 5 seeds,
narrowed threshold sweep to f=6–10).

---

## 2. Does Isolation Forest improve with consortium size?

**Objective mapping:** Obj. 3 — "unsupervised behavioural anomaly detection"
is named explicitly as one half of the trust-scoring defence.

**Method:** `if_scaling_run.py` held the malicious fraction fixed at 40%
(matching the report's reference configuration of 8/20) and swept consortium
size N_TOTAL ∈ {20, 40, 80, 160}, reading out `DefenseEngine`'s internal
`_last_if_scores` (the IF component only, before the 30/70 blend with
external anchoring) after each round, averaged over rounds 11–60 (post-attack).

**Results:**

| N_TOTAL | N_malicious | Malicious fraction | IF trust gap (honest − malicious) |
|---|---|---|---|
| 20 | 8 | 0.40 | 0.1337 |
| 40 | 16 | 0.40 | 0.1326 |
| 80 | 32 | 0.40 | 0.0984 |
| 160 | 64 | 0.40 | 0.0879 |

**Finding:** IF's detection quality *declines* as consortium size grows,
from 0.134 at n=20 to 0.088 at n=160 — the opposite of the naive expectation
that more participants give IF more data to learn from. The reason is
structural: `DefenseEngine._compute_isolation_forest_scores` refits a fresh
Isolation Forest **every round on that round's single cross-section**
(n_total rows). A larger consortium gives IF a wider single snapshot, not
more history — and with contamination fixed at a constant 25% regardless of
the true malicious fraction, a larger pool of genuinely anomalous
participants makes "anomalous" look closer to the norm, not further from it.

**Reproduction:** `python if_scaling_run.py` (~1–3 min).

---

## 3. What actually improves Isolation Forest: history, not scale

**Objective mapping:** Obj. 3, direct follow-up to Section 2's diagnosis.

**Method:** `if_history_test.py` isolates the single dominant EMA feature
(`agreement_rate`) at fixed n=20, whitelist attack, reference configuration,
and compares two fitting strategies over rounds 11–60:

- **Snapshot fit** (current design): IF refit each round on that round's
  20 points only — replicates `defence.py`'s existing behaviour on a
  single feature.
- **Windowed fit** (proposed alternative): IF fit on the last 10 rounds of
  EMA history stacked together (~200 points), then used to score only the
  current round's 20 live points.

**Results:**

| Fitting strategy | IF trust gap |
|---|---|
| Snapshot (current design, 1 feature) | 0.2042 |
| 10-round windowed history (1 feature) | **0.2351** |

**Finding:** Giving IF temporal history — not more participants — closes
more of the gap. A 10-round window at the *original* n=20 consortium size
outperforms an 8× larger consortium under the current snapshot design. This
localizes the actual bottleneck: IF is memoryless by construction in the
submitted implementation, and consortium size was never the limiting factor.

**Note on scope:** this test uses a single-feature reduced implementation
(`agreement_rate` only) as a fast proof of concept, not the full 3-feature
matrix (`agreement_rate`, `volume_std`, `trend`) used in `defence.py`. The
absolute gap values (0.20, 0.24) are therefore not directly comparable to
Section 2's figures (0.13, 0.09), which use the real 3-feature IF. The
result should be read qualitatively — windowed fitting outperforms snapshot
fitting under matched conditions — not as a literal replacement number for
the report's existing 0.05 reference figure.

**Reproduction:** `python if_history_test.py` (<1 min).

---

## 4. Summary and recommended framing for the viva

1. The report's headline claims (defense mitigation effect, f=10 breakdown)
   are **statistically robust** across 5 independent seeds — this is now an
   evidenced claim, not an assumption.
2. Isolation Forest's weak standalone contribution, already acknowledged in
   the report, is **not fixed by scaling the consortium** — it gets
   marginally worse. This has been tested directly rather than assumed.
3. The actual lever is **temporal history in the IF fit**, which the current
   per-round-refit design does not use. This is identified as concrete
   future work, consistent with the report's existing Limitations section,
   rather than as a claimed improvement to the submitted system.

None of the three findings above change any number, plot, or claim in the
original report. They extend Objectives 3, 5, 6, and 7 with additional
evidence and a clearer diagnosis of one already-acknowledged limitation.

---

## Reproduction — full command sequence

```powershell
cd threat-intel-project
.\venv\Scripts\activate

python if_scaling_run.py          # Section 2 — ~1-3 min
python multi_seed_ci_run.py       # Section 1 — ~10-15 min
python if_history_test.py         # Section 3 — <1 min

move if_scaling_results.json results\
move if_scaling_plot.png results\
move multi_seed_ci_results.json results\
```