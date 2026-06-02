# TrustShield: Research Walkthrough, System Analysis, and Viva Preparation Guide

**Document type:** Technical report · Teaching monograph · Architecture review  
**Project:** TrustShield — Collaborative Threat Intelligence Simulation

---

## Table of Contents

1. [High-Level Project Understanding](#section-1--high-level-project-understanding)
2. [Theoretical Foundations](#section-2--theoretical-foundations)
3. [System Architecture](#section-3--system-architecture)
4. [Complete Codebase Walkthrough](#section-4--complete-codebase-walkthrough)
5. [Understanding the Simulation](#section-5--understanding-the-simulation)
6. [Experimental Analysis](#section-6--experimental-analysis)
7. [Critical Review](#section-7--critical-review)
8. [Appendices](#appendices)

---

# Section 1 — High-Level Project Understanding

## 1.1 What This Project Is Fundamentally Trying to Achieve

TrustShield is **not** primarily a machine-learning system that classifies individual URLs from lexical or network features. At its core, it is a **discrete-time, multi-agent simulation** of a **collaborative threat-intelligence consortium**: many organizations repeatedly submit binary judgments (“malicious” vs “safe”) on URLs, and a **shared consensus** becomes the operational blacklist that downstream security controls may consume.

The fundamental research question is:

> **When some consortium members are compromised and deliberately poison shared intelligence, can a trust-based defense preserve collective labeling quality—and how does that quality degrade as the number of attackers approaches classical Byzantine limits?**

Success in this project means demonstrating, under controlled and reproducible conditions, that:

1. A honest consortium can maintain high collective accuracy (baseline).
2. Insider poisoning measurably corrupts consensus (attack phases).
3. A defense combining **behavioral anomaly detection** and **external reputation anchoring** reduces damage (defended phases).
4. **Adaptive adversaries** face a tradeoff between evasion and harm.
5. System resilience exhibits a **graceful degradation curve** as malicious membership increases, comparable to—or interpretable alongside—**Byzantine fault tolerance** theory.

## 1.2 The Real-World Cybersecurity Problem

Modern defenders depend on **shared indicators of compromise (IOCs)**—hashes, IPs, domains, URLs—distributed faster than any single organization can discover threats alone. ISACs (Information Sharing and Analysis Centers), vendor threat feeds, government advisories, and industry blocklists form an ecosystem where **trust in the source** is as important as trust in the indicator itself.

### Failure modes that matter


| Failure mode                     | Real-world manifestation                          | TrustShield analogue        |
| -------------------------------- | ------------------------------------------------- | --------------------------- |
| **False negative (FN)**          | Malicious URL labeled safe → not blocked → breach | Whitelist poisoning         |
| **False positive (FP)**          | Benign URL labeled malicious → blocked → outage   | Blacklist poisoning         |
| **Source compromise**            | Insider or breached partner feeds bad data        | Malicious `Participant`     |
| **Slow-burn insider**            | Attacker behaves well, then activates             | Attack starts round 11      |
| **Evasion**                      | Attacker minimizes obvious anomalies              | Adaptive flip-rate throttle |
| **Collusion / majority capture** | Many bad sources outvote good ones                | 8–10 of 20 malicious        |


The project abstracts away HTTP crawling, sandbox detonation, and DNS resolution. Instead it asks: **given that labels exist, what happens to collective truth when voters lie—and can you detect and down-weight them before operational damage accumulates?**

## 1.3 Threat Landscape Modeled

TrustShield models an **insider-threat / compromised-partner** scenario within a **closed consortium**, not an external attacker flooding the network with packets.

```
                    ┌─────────────────────────────────────┐
                    │   Shared threat intelligence pool    │
                    │   (consensus labels per URL/round)   │
                    └─────────────────┬───────────────────┘
                                      │
         ┌────────────────────────────┼────────────────────────────┐
         ▼                            ▼                            ▼
   ┌───────────┐               ┌───────────┐               ┌───────────┐
   │ Org A     │               │ Org B     │               │ Org C     │
   │ (honest)  │               │ (honest)  │               │ (malicious)│
   └───────────┘               └───────────┘               └───────────┘
```

**Not modeled explicitly:** APT lateral movement, malware C2 on the wire, zero-day exploitation, certificate fraud, or federated learning poisoning at the gradient level. **Modeled implicitly:** label-flipping attacks on a shared database—the canonical *data poisoning* problem in collaborative security feeds.

## 1.4 Real-World Scenarios This Resembles

1. **Compromised threat-feed vendor** — A supplier’s feed silently marks malware domains as benign (whitelist) or blocks competitor/CDN domains (blacklist).
2. **SolarWinds-style long dwell** — Adversary maintains plausible behavior, then activates harmful updates after trust is established (`ATTACK_START_ROUND = 10`).
3. **ISAC member breach** — One member’s SOC integration is taken over; false indicators propagate to partners using majority aggregation.
4. **Blocklist poisoning for disruption** — Competitors or activists cause false blocks (precision collapse).
5. **Blocklist poisoning for stealth** — Attackers let threats through (recall collapse) while headline “accuracy” still looks acceptable.

## 1.5 Academic and Technical Demonstration Value


| Dimension                 | What the project demonstrates                                                |
| ------------------------- | ---------------------------------------------------------------------------- |
| **Security**              | Data poisoning breaks consensus; attack type determines *which* metric fails |
| **Distributed systems**   | Weighted voting, quorum intuition, f < n/2 style limits                      |
| **ML / statistics**       | Unsupervised anomaly detection (Isolation Forest) + reputation scoring       |
| **Experimental method**   | Phased ablation: baseline → attack → defense → adaptive → sweep              |
| **Human factors**         | Imperfect honest analysts (`HONEST_ACCURACY = 0.85`)                         |
| **Science communication** | Dashboard translates metrics into operational narratives                     |


## 1.6 Why the Simulation Is Meaningful

A live consortium experiment with real compromised organizations is unethical and impractical. Simulation provides:

- **Reproducibility** (fixed seed, frozen `ground_truth.csv`)
- **Ground-truth evaluation** (oracle labels for metrics—impossible in pure production)
- **Parameter sweeps** (malicious count 0–10)
- **Isolated causality** (change one variable, observe effect)

The meaningful claim is not “we blocked 99% of malware in the wild” but: **under explicit assumptions, trust-weighted consensus plus external anchoring mitigates insider poisoning and exhibits predictable breakdown near majority thresholds.**

---

# Section 2 — Theoretical Foundations

This section teaches concepts needed to understand TrustShield without reading code. Terms used in the project are defined in simulation-specific ways where noted.

## 2.1 Threat Intelligence

**Threat intelligence** is evidence-based knowledge about threats that informs decisions—tactical (IOCs), operational (campaign TTPs), strategic (adversary motivation). TrustShield operates at the **tactical URL-indicator** layer: each round, participants contribute labels that could populate a shared blocklist.

**Key property:** Intelligence is only valuable if **timely, accurate, and trusted**. A feed that is 90% accurate but 40% maliciously biased in a targeted way can be worse than no feed, because defenders automate enforcement (firewalls, proxies, EDR web filters).

## 2.2 Malicious URL Ecosystems

URLs are cheap to generate; adversaries rotate domains, use compromised sites, and mimic legitimate brands. Defenders use:

- Reputation lists (URLhaus, PhishTank, commercial feeds)
- Heuristics (length, entropy, typosquatting)
- Sandbox detonation

In TrustShield, **each URL is a row in `ground_truth.csv`** with label `1` (malicious, from URLhaus samples) or `0` (safe). The simulation does not fetch URLs; it treats labels as **given ground truth** for evaluation and for “external anchoring.”

## 2.3 Attack Propagation (Conceptual Mapping)

In real networks, malware **propagates** along edges. In TrustShield, **harm propagates through the consensus function**:

```
Malicious labels  →  Distorted votes  →  Wrong consensus  →  Wrong blacklist  →  FN/FP damage
```

This is **information propagation**, not packet propagation. One poisoned label affects only URLs that participant votes on that round; aggregate effect appears across rounds and voters.

## 2.4 Anomaly Detection

**Anomaly detection** finds instances that deviate from “normal” behavior without requiring labeled attack examples at training time.

TrustShield uses **Isolation Forest (IF)** on three behavioral features per participant (EMA-smoothed agreement rate, volume std, agreement trend). IF builds random trees that isolate points; anomalies require fewer splits.

**Why unsupervised?** At deployment you do not know which consortium member will turn malicious. Supervised “malicious user” classifiers need historical labels you may never have.

**Limitation in this project:** IF is fit on only **20 points per round** (one per participant)—statistically fragile, useful mainly as a weak signal combined with external anchoring.

## 2.5 Adaptive Thresholding (Two Meanings)

1. **Defense-side:** Quarantine triggers after trust < 0.2 for **3 consecutive rounds**—hysteresis prevents flapping. Recovery requires agreement EMA > 0.8 for **5 rounds**. These are **adaptive operational thresholds** with memory.
2. **Attacker-side:** Adaptive participants change **flip rate** based on agreement with consensus (0.2 / 0.5 / 0.8). This is **strategic adaptation**, not statistical process control.

## 2.6 Statistical Baselines

**Phase 1 (baseline)** establishes expected performance when all participants are honest but noisy (`HONEST_ACCURACY = 0.85`). Majority vote **amplifies** individual accuracy: with 12 honest voters and 30 URLs, consensus accuracy often exceeds 0.90 even when each analyst is only 85% correct—**wisdom of crowds**.

All later phases compare against this mental model: *how much worse than baseline did we get, and how much did defense recover?*

## 2.7 Simulation Systems

A **simulation** replaces reality with a model governed by rules and randomness:


| Real entity               | Simulated entity          |
| ------------------------- | ------------------------- |
| Organization              | `Participant`             |
| Labeling cycle (hour/day) | `round`                   |
| SOC submission            | `INSERT INTO submissions` |
| Blocklist update          | `get_consensus()`         |
| Threat feed truth         | `ground_truth` dict       |
| IR quarantine of partner  | `trust_scores[pid] = 0`   |


**Event-driven vs time-stepped:** TrustShield is **time-stepped** (round 1…60), not continuous-time. Each round is an atomic tick: sample URLs → all submit → optionally defend → measure.

## 2.8 Damage Accumulation

**Per-round damage** is reflected in low recall (missed threats) or low precision (wrong blocks). **Cumulative damage** (Plot 6) sums proxies `(1 - recall)` and `(1 - precision)` across rounds—an **operational harm index**, not literal count of infected machines.

**Insight for viva:** High **accuracy** can coexist with rising **cumulative FN** if recall dips slightly but persistently—defenders who only watch accuracy miss stealth whitelist attacks.

## 2.9 Mitigation Timing

**Detection latency** in production is time from compromise to containment. Here, **mitigation timing** appears as:

- **Cold start:** rounds 1–5 trust = 1.0 (defense not applied)
- **Sleeper period:** rounds 1–10 attackers mimic honest behavior
- **Time to mitigation (Plot 8):** rounds from first post-attack accuracy dip below 0.95 to recovery ≥ 0.95

Slow mitigation is not necessarily failure—if damage per round is low (adaptive attacker), the system “looks fine” in accuracy while cumulatively leaking threats.

## 2.10 Resilience Engineering

**Resilience** is the ability to absorb disturbance and retain function. TrustShield measures resilience via:

- **Post-attack accuracy** (defended vs undefended)
- **Threshold sweep** (accuracy vs f malicious)
- **Graceful degradation** (decline from f=7–9 before cliff at f=10)

## 2.11 Network Recovery

Mapped to **trust recovery** after quarantine: participant must show high agreement EMA, then receives low trust restored with **probationary cap** 0.6 for 10 rounds. This models **gradual re-admission** of a partner after investigation—not instant full influence.

## 2.12 False Positives vs False Negatives


|        | Label perspective                | Security impact                    |
| ------ | -------------------------------- | ---------------------------------- |
| **FN** | Predict safe, actually malicious | Threat enters network              |
| **FP** | Predict malicious, actually safe | Business disruption, alert fatigue |


**Whitelist attack** targets FN (flip malicious→safe). **Blacklist attack** targets FP (flip safe→malicious).

**Consensus tie-break:** `1 if v[1] >= v[0]` — ties go to **malicious**, a conservative security posture for ties only.

## 2.13 Detection Latency

Latency = rounds until trust drops and weights shrink. Influenced by EMA α=0.2 (slow smoothing), 3-round quarantine trigger, and cumulative external score (needs history). **Tradeoff:** fast detection vs false quarantine of noisy honest analysts.

## 2.14 Cascading Failures

If many participants are malicious, **consensus itself becomes the attack surface**—bad labels look “normal” to peer-based IF. This is **correlated failure** / **Byzantine majority**. External anchoring is the architectural response: compare to URLhaus-like truth, not only to peers.

## 2.15 Cybersecurity Telemetry

In production, telemetry = logs, EDR events, DNS queries. Here, **telemetry** = per-round submissions and trust scores stored in SQLite—simplified audit trail for plots and dashboard.

## 2.16 Event-Driven Systems (Contrast)

Many SOCs are event-driven (alert fires → investigate). TrustShield is **batch per round**: all participants finish, then defense runs. Simpler to implement; hides async realities (late submissions, out-of-order updates).

## 2.17 Evaluation Metrics

For binary malicious/safe consensus vs ground truth:

- **Accuracy** = (TP+TN) / total — misleading when classes or attack types skew errors
- **Precision** = TP / (TP+FP) — “when we say malicious, how often right?”
- **Recall** = TP / (TP+FN) — “what fraction of real malware caught?”
- **F1** = harmonic mean of precision and recall

**Viva rule:** Always pair accuracy with precision/recall when discussing poisoning type.

## 2.18 Why Balanced Datasets Matter

`ground_truth.csv` mixes ~250 malicious and ~250 safe URLs so accuracy is not trivially high by always guessing “safe.” Imbalanced real-world prevalence (mostly benign URLs) would change metric interpretation—production systems often optimize precision@k or recall@fixed-FPR.

## 2.19 Why Dynamic Feeds Matter

Real feeds update continuously; stale IOCs harm FP rates. Simulation uses **resampling 30 URLs per round** from a static pool—standing in for “new batch of indicators each cycle” without modeling feed TTL.

## 2.20 Why Reproducibility Matters

Science and grading require `SEED=42`, frozen CSV, and `init_db()` wiping prior runs. Without this, comparing defended vs undefended runs is meaningless.

---

# Section 3 — System Architecture

## 3.1 Architectural Overview

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                           PRESENTATION LAYER                                  │
│  templates/index.html  +  static/js/dashboard.js  +  static/css/dashboard.css │
│  Chart.js charts · sliders · inference text · reference PNG gallery           │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    │ HTTP (JSON)
┌───────────────────────────────────▼──────────────────────────────────────────┐
│                           APPLICATION LAYER (Flask)                           │
│  app.py — routes: /api/run, /api/results, /api/trust, /api/threshold, ...    │
│  subprocess → sandbox_run.py (fast path)                                      │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼──────────────────────────────────────────┐
│                           EXPERIMENT ORCHESTRATION                            │
│  main.py (full study)          sandbox_run.py (dashboard subset)              │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    │
        ┌───────────────────────────┼───────────────────────────┐
        ▼                           ▼                           ▼
┌───────────────┐         ┌─────────────────┐         ┌─────────────────┐
│ participant.py│         │ simulation.py   │         │ defence.py      │
│ Agents        │         │ Rounds, vote,   │         │ Trust, IF,      │
│               │         │ metrics         │         │ quarantine      │
└───────┬───────┘         └────────┬────────┘         └────────┬────────┘
        │                          │                             │
        └──────────────────────────┼─────────────────────────────┘
                                   ▼
                        ┌─────────────────────┐
                        │ database.py         │
                        │ SQLite              │
                        └──────────┬──────────┘
                                   │
                        ┌──────────▼──────────┐
                        │ evaluate.py         │
                        │ matplotlib → PNG    │
                        └─────────────────────┘

┌──────────────────────────────────────────────────────────────────────────────┐
│                           DATA INGESTION (offline)                            │
│  download_data.py → URLhaus + safe list → data/ground_truth.csv              │
└──────────────────────────────────────────────────────────────────────────────┘
```

## 3.2 Design Philosophy

1. **Separation of concerns** — Agents do not know defense; defense reads DB after submissions.
2. **Oracle for evaluation, anchoring for defense** — Same ground truth serves two roles (acknowledged limitation).
3. **Phased experiments** — Each phase appends to DB with distinct `condition` labels and round offsets.
4. **Demonstrability** — Flask sandbox for interactive exploration; matplotlib for publication plots.

## 3.3 Data Flow (One Defended Round)

```
ground_truth.csv
       │
       ▼
run_round() ──► submissions table (600 rows: 20 × 30)
       │
       ▼
DefenseEngine.update()
       ├─► raw consensus (unweighted, internal)
       ├─► EMA features
       ├─► external cumulative accuracy
       ├─► Isolation Forest scores
       ├─► combine + quarantine
       └─► trust_scores table
       │
       ▼
measure_accuracy(trust_scores) ──► weighted consensus vs ground_truth
       │
       ▼
accuracy_log table
       │
       ▼
evaluate.py / dashboard.js ──► plots & inferences
```

## 3.4 Execution Flow (Full Study)

1. `init_db()` — delete old DB, create schema
2. `load_ground_truth()` — in-memory dict
3. Phases 1–5 — nested loops: create participants → 60 rounds → log metrics
4. `generate_all_plots()` — read DB, write `results/*.png`

## 3.5 Module Interactions and Tradeoffs


| Choice                                  | Benefit                         | Cost                                           |
| --------------------------------------- | ------------------------------- | ---------------------------------------------- |
| SQLite                                  | Simple, file-based, easy plots  | No concurrent writers, not cloud-scale         |
| Subprocess sandbox                      | Isolates long run from Flask    | Overhead, timeout limits                       |
| Round offsets in one DB                 | Single query for all conditions | Large DB, easy to confuse round numbers        |
| Weighted consensus only at measure time | Clear causal order              | Submissions not retroactively reweighted in DB |
| IF refit every round                    | Adapts to drift                 | High variance on n=20                          |


## 3.6 Why Each Component Exists


| Component          | Why it exists                                                             |
| ------------------ | ------------------------------------------------------------------------- |
| `download_data.py` | Real malicious URLs lend credibility; frozen CSV ensures fair experiments |
| `participant.py`   | Encapsulates threat actor and honest noise models                         |
| `simulation.py`    | Single place for voting rules and metrics—experiment-agnostic             |
| `defence.py`       | Isolates trust logic from orchestration                                   |
| `database.py`      | Persistence for analysis and dashboard                                    |
| `main.py`          | Reproducible full study with checkpoints                                  |
| `sandbox_run.py`   | UX: 90s vs 8+ min                                                         |
| `evaluate.py`      | Publication figures without re-simulation                                 |
| `app.py`           | Communication tool for viva/demo                                          |


---

# Section 4 — Complete Codebase Walkthrough

## 4.1 `download_data.py`

**Purpose:** One-time construction of `data/ground_truth.csv`.

**Logic:**

1. HTTP GET URLhaus text feed.
2. Parse non-comment lines as malicious URLs; sample 500 (seed 42).
3. Take first 250 malicious + ~50 real safe domains + synthetic safe URLs to balance classes.
4. Deduplicate, write CSV.

**Assumptions:** Network available once; feed format stable. **Limitation:** Synthetic safe URLs are not probed live.

---

## 4.2 `modules/participant.py`

### Class `Participant`

`**label_indicator(url, true_label, current_round)`**

```
IF malicious AND round > attack_start_round:
    IF should_flip(true_label) AND random() < flip_rate:
        return opposite label
    ELSE:
        return true_label
ELSE:
    IF random() < honest_accuracy:
        return true_label
    ELSE:
        return wrong label
```

**Cybersecurity significance:** Attackers need `true_label` only to choose *which* URLs to flip (whitelist/blacklist)—a strong adversary model. Honest noise models imperfect human/tooling.

`**_should_flip(true_label)`**

- `whitelist` → flip only if `true_label == 1`
- `blacklist` → flip only if `true_label == 0`

`**update_agreement_rate(consensus_labels)**` — adaptive only; uses **unweighted** consensus from simulation (may mismatch defended weighted consensus).

`**create_participants`** — IDs `0..n-1`; malicious = highest IDs. Convention used in plots (PID ≥ 12 malicious when N_MALICIOUS=8).

---

## 4.3 `modules/simulation.py`

`**run_round**`

1. `random.sample` 30 URLs.
2. Nested loop: each participant labels each URL.
3. `executemany` INSERT submissions.
4. If adaptive: `get_consensus` without trust → update agreement.

`**get_consensus**`

- Accumulates weighted votes per URL per label.
- Decision: malicious if weight for label 1 ≥ weight for label 0.

`**measure_accuracy**`

- Builds confusion matrix on URLs present in consensus.
- Returns rounded metrics dict.

**Hidden assumption:** All participants submit exactly 30 labels every round—no dropouts.

---

## 4.4 `modules/defence.py`

### Hyperparameters (design intent)


| Constant                    | Value     | Rationale                                                                     |
| --------------------------- | --------- | ----------------------------------------------------------------------------- |
| `EMA_ALPHA`                 | 0.2       | Smooth noise; 5-round half-life-ish memory                                    |
| `IF_CONTAMINATION`          | 0.25      | Matches 5/20 attacker fraction order-of-magnitude                             |
| `IF_WEIGHT` / `EXT_WEIGHT`  | 0.3 / 0.7 | Empirical: external cumulative accuracy more separable at 85% honest accuracy |
| `QUARANTINE_THRESHOLD`      | 0.2       | Below this, participant is almost always harmful to consensus                 |
| `QUARANTINE_TRIGGER_ROUNDS` | 3         | Avoid single-round noise quarantine                                           |
| `RECOVERY_THRESHOLD`        | 0.8       | High bar to re-admit                                                          |
| `PROBATIONARY_CAP`          | 0.6       | Limits influence after recovery                                               |


### `DefenseEngine.update(sim_round, db_round, ground_truth)`

**Cold start (`sim_round <= 5`):** return all 1.0 — IF needs history; avoids early false positives.

**Step 2 — raw consensus:** Deliberately **unweighted** when computing agreement features to avoid circularity (trust defining features that define trust).

**External scores:** Cumulative correct/total vs `ground_truth` over all rounds seen. Malicious flippers cannot erase history without prolonged honest behavior.

**Isolation Forest:** `fit` on matrix shape `(20, 3)`; `score_samples` min-max normalized to [0,1].

**Quarantine FSM:** See Section 5.

**Known issue:** Duplicate unreachable code block after first `return trust_scores` (lines ~136–140)—dead code, no runtime effect.

---

## 4.5 `modules/database.py`

Tables:

- `submissions(round_num, participant_id, url, label, is_malicious)`
- `accuracy_log(round_num, condition, accuracy, precision, recall, f1)`
- `trust_scores(round_num, participant_id, if_score, ext_score, final_score)`

`init_db()` **deletes** existing DB—every full run starts clean.

---

## 4.6 `main.py`

**Phases:**


| Phase | Function                        | Condition string(s)                    | Round offset (default) |
| ----- | ------------------------------- | -------------------------------------- | ---------------------- |
| 1     | `run_phase1_baseline`           | `baseline`                             | 0                      |
| 2     | `run_phase2_attack`             | `attack_whitelist`, `attack_blacklist` | 60, 120                |
| 3     | `run_phase3_defended`           | `defended_`*                           | 180, 240               |
| 4a    | `run_phase4_adaptive`           | `adaptive_*`                           | 300+                   |
| 4b    | `run_phase4b_adaptive_defended` | `adaptive_defended_*`                  | 420+                   |
| 5     | `run_phase5_threshold_sweep`    | `threshold_{n}_malicious`              | 540 + n×60             |
| 6     | `generate_all_plots`            | —                                      | —                      |


**Checkpoints:** Phase 1 avg accuracy ≥ 0.90; Phase 2 drop ≥ 0.03; Phase 3 defended drop < undefended (partially hardcoded comparison values for whitelist/blacklist).

---

## 4.7 `sandbox_run.py`

Runs phases 1–3 subset only (baseline + 2 attacks + 2 defended). No adaptive, no threshold sweep, no plots. Used by Flask `POST /api/run`.

---

## 4.8 `modules/evaluate.py`

Eight plots (see Section 5.6). Dark matplotlib theme. `plot7` hardcodes rounds 181–240 and N_MALICIOUS=8.

**Plot 8 TTM algorithm:** After attack start, find first round accuracy < 0.95; count rounds until ≥ 0.95 again; if never dips, TTM=0.

---

## 4.9 `app.py` + Dashboard

`**/api/run`:** Writes `run_config.json`, subprocess `sandbox_run.py`, 360s timeout.

`**/api/sandbox-threshold`:** Mostly **reference curve** from full study; patches one point from current sandbox `defended_blacklist` avg—**not** a full re-sweep.

**Dashboard inferences (`dashboard.js`):** Rule-based prose from metrics—teaching layer, not ML.

---

# Section 5 — Understanding the Simulation

## 5.1 What Happens Each Round (Mental Model)

Think of a **clock tick** in a war game:

1. **Nature** draws 30 URLs from the universe of known URLs.
2. **Players** (20 orgs) simultaneously submit labels.
3. **Aggregator** computes consensus (unweighted during play for adaptive feedback; weighted when defense measures).
4. **Referee** (oracle) scores consensus vs ground truth → metrics.
5. **Security team** (defense) updates trust for next measurement.

There are no packets, no infections—only **labels moving through a database**.

## 5.2 Entity Reference


| Entity      | Meaning                                        |
| ----------- | ---------------------------------------------- |
| Participant | Organization / feed provider                   |
| Round       | Synchronization epoch (e.g., daily feed merge) |
| URL         | Atomic indicator                               |
| Label 1     | Malicious (block)                              |
| Label 0     | Safe (allow)                                   |
| Trust score | Weight in consensus (0 = quenched)             |
| Condition   | Experiment tag in logs                         |


## 5.3 What “Damage” Means

- **Immediate:** Low recall or precision **that round** on sampled URLs.
- **Cumulative:** Sum of `(1-recall)` or `(1-precision)` — **missed-threat and false-block burden** over time.
- **Not modeled:** Dollar cost, dwell time, infected host count.

## 5.4 What “Recovery” Means

- **Accuracy recovery:** Post-attack accuracy approaches baseline (Plot 3).
- **Trust recovery:** Quarantined participant exits penalty box (Plot 7)—distinct from accuracy!
- **Mitigation:** Defense reduces gap between undefended and defended curves—not necessarily return to 1.0.

## 5.5 What “Alerts” and “Events” Map To

The project does not emit SOC alerts. Map conceptually:


| Simulation signal | SOC analogue                           |
| ----------------- | -------------------------------------- |
| Trust drop        | “Feed provider confidence degraded”    |
| Quarantine        | “Revoke API key / stop ingesting feed” |
| Accuracy dip      | “Blocklist quality SLA breached”       |
| Phase 2 vs 3      | “Before/after deploying trust engine”  |


## 5.6 How to Read Each Visualization

### Plot 1 — Baseline

- **Good:** Flat high accuracy (~0.95+), validates crowd amplification.
- **Bad:** Below 0.90 — check honest_accuracy, sample size, or consensus bug.

### Plot 2 — Attack comparison

- **Left (whitelist):** Watch **recall** drop after vertical line (round 10).
- **Right (blacklist):** Watch **precision** drop.
- **Teaching point:** Accuracy may barely move—always read the right metric.

### Plot 3 — Defense recovery

- **Good:** Defended line above undefended after round 10; shaded “improvement” region.
- **Bad:** Lines on top of each other — defense ineffective for that attack type.

### Plot 4 — Threshold curve

- X = malicious count f; Y = avg defended accuracy (rounds 11–60).
- **Classical limit** at f=10 (n=20): need honest majority for uninformed majority vote.
- **Empirical breakdown:** First f where accuracy < 0.90.
- **Good:** Curve stays high until f≈10, gradual decline 7–9.

### Plot 5 — Static vs adaptive

- Adaptive often **higher** accuracy (less damage) — evasion working.
- **Viva:** “Less damage” ≠ “less dangerous”—persistence and stealth matter.

### Plot 6 — Cumulative damage

- Rising curves = operational harm accumulating.
- **Good:** Defended curves sublinear vs undefended.

### Plot 7 — Trust evolution

- Honest PIDs (0–11) should stay high; malicious (12–19) drop after round 10.
- **Narrow gap** (~0.82 vs ~0.62) still sufficient when weighted over 12 vs 8 voters.

### Plot 8 — Time to mitigation

- Bars = rounds to recover accuracy to 0.95 after dip.
- **“No drop”** = defense prevented visible dip (TTM=0).

### Dashboard sandbox charts

- Same interpretations on live data.
- Threshold chart may show **reference** points—verify if full Phase 5 was run.

## 5.7 Good vs Bad Outcomes (Checklist)


| Outcome    | Good sign                               | Bad sign                      |
| ---------- | --------------------------------------- | ----------------------------- |
| Baseline   | ≥ 0.90 mean accuracy                    | < 0.85                        |
| Attack     | Visible recall/precision harm           | Drop < 0.03                   |
| Defense    | Defended drop < undefended drop         | No separation                 |
| Adaptive   | Measurable but lower damage than static | Zero damage (attacker broken) |
| Threshold  | Breakdown at f≈10                       | Breakdown at f<5              |
| Cumulative | Defense saves >30% harm index           | Parallel curves               |


## 5.8 How to Think Dynamically (Three Lenses)

1. **Voting lens** — Weighted majority; ask “how many effective honest votes remain?”
2. **Reputation lens** — Cumulative external score punishes sustained lying.
3. **Adversary lens** — Adaptive attacker optimizes visibility vs impact.

Ask each round: **Who has influence? Who is lying? What metric is attacked?**

## 5.9 Relation to Real Cyber Defence


| Real system                 | TrustShield        |
| --------------------------- | ------------------ |
| TIP (MISP, OpenCTI)         | Consortium + DB    |
| Feed scoring                | Trust weights      |
| ISAC revocation             | Quarantine         |
| Ground-truth feed (URLhaus) | External anchoring |
| Red-team exercise           | Phase 2 attacks    |


---

# Section 6 — Experimental Analysis

## 6.1 Experiments Performed


| ID  | Independent variable | Dependent variables           |
| --- | -------------------- | ----------------------------- |
| E1  | None (all honest)    | Baseline accuracy             |
| E2  | Attack type (WL/BL)  | Accuracy, precision, recall   |
| E3  | Defense on/off       | Same, plus trust scores       |
| E4  | Adaptive vs static   | Drop magnitude, flip rate     |
| E5  | f malicious 0–10     | Post-attack defended accuracy |


## 6.2 Hypotheses (Explicit)

**H1:** Honest consortium achieves ≥ 0.90 consensus accuracy.  
**H2:** Post-round-10 poisoning reduces accuracy (or targeted metrics) by ≥ 0.03.  
**H3:** Trust-weighted consensus reduces attack damage vs unweighted.  
**H4:** Adaptive attackers cause less per-round damage but maintain low external accuracy.  
**H5:** Defended accuracy stays ≥ 0.90 until f approaches n/2.

## 6.3 Metrics That Matter Most

1. **Recall** — for whitelist / missed threats
2. **Precision** — for blacklist / disruption
3. **Post-attack avg accuracy (rounds 11–60)** — for threshold study
4. **Cumulative FN/FP proxies** — for operational narrative
5. **Trust separation** — for mechanism validation

Accuracy alone is **insufficient**.

## 6.4 Interpreting Reference Results (Typical Full Run)

Illustrative findings from project documentation (your run may vary slightly):

- Baseline ~0.95+ accuracy  
- Whitelist attack: recall drops; precision may stay ~1.0  
- Blacklist attack: precision drops; recall may stay ~1.0  
- Defended recovery: partial restoration; blacklist often shows larger gap  
- Threshold breakdown near **f=10**  
- Adaptive drop ~0.014 vs static ~0.043 (evasion–damage tradeoff)

## 6.5 Conclusions You Can Defend in a Viva

1. **Attack type determines the failure mode** — monitor both precision and recall.
2. **External anchoring dominates** behavioral IF at 85% honest accuracy.
3. **Majority matters** — no algorithm beats f ≥ n/2 without external truth or strong identity.
4. **Adaptive adversaries are stealthier, not necessarily more destructive per round.**
5. **Cumulative metrics expose harm** hidden by stable accuracy.

## 6.6 Tradeoffs Demonstrated


| Tradeoff                              | Evidence                   |
| ------------------------------------- | -------------------------- |
| Evasion vs damage                     | Phase 4 static vs adaptive |
| Speed vs stability                    | EMA + 3-round quarantine   |
| Peer vs external trust                | 30/70 weighting            |
| Demo speed vs scientific completeness | sandbox vs main.py         |


---

# Section 7 — Critical Review

## 7.1 Architectural Strengths

- Clear module boundaries and phased reproducibility  
- Explicit attack models aligned with security teaching  
- Dual-metric evaluation culture (precision/recall)  
- Persistence enables offline plotting and dashboard  
- Communicates Byzantine intuition without implementing full BFT protocol

## 7.2 Weaknesses and Unrealistic Assumptions


| Assumption                                | Reality gap                               |
| ----------------------------------------- | ----------------------------------------- |
| Oracle ground truth for anchoring         | Production lacks labels for all URLs      |
| Static URL pool                           | Real feeds are streaming, TTL-based       |
| Synchronous rounds                        | Feeds are async, global merge is hard     |
| No authentication                         | No cryptographic feed signing modeled     |
| Perfect attacker knowledge of true labels | May be optimistic for targeted flips      |
| 20 participants                           | Real ISACs vary in size                   |
| IF on 20 points                           | Statistically weak                        |
| Submissions not reweighted retroactively  | Production might reject entire feed batch |


## 7.3 Scalability Concerns

- SQLite single-writer; full experiment O(phases × rounds × participants × urls)  
- Phase 5 runs 11 × 60 defended rounds—expensive  
- Flask subprocess blocking—no job queue

## 7.4 Security of the Platform Itself

The dashboard runs `subprocess` on user JSON—acceptable for local demo; **never expose `/api/run` on the public internet** without sandboxing.

## 7.5 Statistical Validity

- Only 30 URLs/round → high variance; no confidence intervals computed  
- Single seed (42) — should run multiple seeds for papers  
- Multiple comparisons across phases without correction — fine for class project, weak for publication

## 7.6 Experimental Rigor Gaps

- Phase 3 compares to hardcoded undefended drops in some branches  
- Sandbox threshold curve mostly reference data  
- No ablation study automated (IF-only, EXT-only, quarantine-off)

## 7.7 Suggested Improvements

### Algorithms

- **Robust aggregators:** trimmed mean, Krum, coordinate-wise median on label streams  
- **Bayesian trust** with Beta priors per participant  
- **Change-point detection** on submission streams (CUSUM)  
- **Separate IF** trained only on pre-attack rounds

### Architecture

- Config-driven phase runner (YAML experiment manifest)  
- Multi-seed batch runner + CI  
- True async round pipeline  
- Replace oracle anchoring with **noisy external feed** (subset labeled by URLhaus only)

### Research extensions

- Partial participation (missing voters)  
- Colluding adaptive coalition  
- Cost model ($ per FN/FP)  
- Federated URL **feature** classifier + consortium labels

### Production path

- Signed feed submissions (JWT per org)  
- Immutable audit log  
- Human-in-the-loop appeal before quarantine  
- Integration with MISP/OpenCTI APIs

---

# Appendices

## Appendix A — Default Configuration Reference

```
N_TOTAL=20, N_MALICIOUS=8, HONEST_ACCURACY=0.85, FLIP_RATE=0.80
ATTACK_START_ROUND=10 → attack active rounds 11–60
N_ROUNDS=60, URLS_PER_ROUND=30, SEED=42
```

## Appendix B — Database Round Map (Full `main.py`)


| DB rounds | Phase                  |
| --------- | ---------------------- |
| 1–60      | Baseline               |
| 61–120    | Attack whitelist       |
| 121–180   | Attack blacklist       |
| 181–240   | Defended whitelist     |
| 241–300   | Defended blacklist     |
| 301+      | Adaptive phases        |
| 541+      | Threshold sweep blocks |


## Appendix C — Viva Question Bank (Sample)

1. Why is this a simulation and not a URL classifier?
2. Explain whitelist vs blacklist poisoning with FN/FP.
3. Why use Isolation Forest if external anchoring dominates?
4. What happens at f=10 malicious? Why?
5. Why delayed attack at round 10?
6. What does cumulative damage measure that accuracy hides?
7. How would you deploy this without oracle ground truth?
8. What is the evasion–damage tradeoff for adaptive attackers?
9. Why is raw consensus used inside defense feature computation?
10. Critique the 30/70 trust weighting—how would you validate it?

## Appendix D — Glossary


| Term               | Definition                                               |
| ------------------ | -------------------------------------------------------- |
| Consensus          | Per-URL weighted or unweighted vote outcome              |
| External anchoring | Trust from cumulative agreement with ground truth        |
| Flip rate          | Probability malicious participant inverts targeted label |
| Phase / condition  | Named experiment segment in `accuracy_log`               |
| Trust score        | Weight in `[0,1]` applied to participant votes           |


## Appendix E — Document History


| Version | Date     | Notes                           |
| ------- | -------- | ------------------------------- |
| 1.0     | May 2026 | Initial research and viva guide |


---

*End of document. For setup and commands, see [README.md](../README.md).*