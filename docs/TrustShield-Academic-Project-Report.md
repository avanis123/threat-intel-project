# TrustShield: A Trust-Based Defence Framework for Collaborative Malicious URL Threat Intelligence

**Academic Project Report**

| Field | Detail |
|-------|--------|
| **Course** | IS362IA — Computer Network Security |
| **Institution** | RVCE — 6th Semester |
| **Project Type** | Simulation-based cybersecurity research system |
| **Implementation** | Python 3, Flask, SQLite, scikit-learn |
| **Document Version** | 1.0 — May 2026 |

---

## Abstract

Organisations increasingly rely on shared threat-intelligence feeds—particularly malicious URL blocklists—to protect networks at scale. When consortium members are compromised, insider-driven **data poisoning** can corrupt collective judgments, causing missed threats (false negatives) or wrongful blocking of legitimate services (false positives). This project presents **TrustShield**, a discrete-time multi-agent simulation and reference implementation that models a twenty-member collaborative URL labelling consortium under honest, static malicious, and adaptive adversarial behaviour.

The system ingests a balanced ground-truth corpus derived from the URLhaus abuse feed and benign domains, executes sixty-round experimental phases with configurable parameters, aggregates labels through weighted Byzantine-style voting, and applies a two-layer defence combining **Exponential Moving Average (EMA) behavioural features**, **Isolation Forest anomaly detection**, **external reputation anchoring**, and **quarantine-based mitigation**. Results are persisted in SQLite, visualised through Matplotlib and an interactive Flask dashboard, and evaluated against classical honest-majority (Byzantine) limits.

Experimental findings from the reference configuration (eight malicious participants, 85% honest accuracy, 80% flip rate) demonstrate that attack type determines whether recall or precision fails; that external anchoring dominates behavioural detection at this noise level; that defended consensus reduces operational damage relative to undefended voting; and that empirical breakdown of defended accuracy occurs near **f = 10** malicious nodes out of **n = 20**, aligning with the classical **f < n/2** requirement. The project contributes an reproducible experimental testbed for teaching and researching resilient collaborative cyber defence rather than a production URL classifier.

**Keywords:** Threat intelligence, malicious URL detection, data poisoning, Byzantine fault tolerance, Isolation Forest, trust scoring, insider threat, simulation.

---

# CHAPTER 1 — INTRODUCTION

## 1.1 Introduction

Cybersecurity operations depend on timely, accurate knowledge of threats. Among the most widely consumed tactical indicators are **malicious URLs**—domains and paths associated with phishing, malware distribution, and command-and-control infrastructure. Security teams integrate such indicators into web proxies, DNS filters, email gateways, and endpoint agents. No single organisation observes the full threat landscape; therefore **collaborative threat intelligence**—sharing labels across ISACs, vendors, and sector partners—has become a structural element of modern defence.

However, shared intelligence introduces a **trust problem**. Feeds are only valuable if the **source** and **aggregation process** are trustworthy. A compromised partner, malicious insider, or breached feed provider can publish labels that are subtly wrong: marking malware as benign (**whitelist poisoning**) or blocking legitimate infrastructure (**blacklist poisoning**). Because downstream controls often **automate enforcement**, poisoned intelligence propagates damage faster than manual review can contain it—an information-centric form of **attack propagation**.

Traditional defences against bad URLs focus on **per-URL classification** (lexical features, reputation APIs, sandbox detonation). TrustShield addresses a complementary layer: **resilience of the collective labelling process** when some contributors are adversarial. It implements a **round-based simulation** in which participants submit binary labels, a consensus function produces a shared outcome, and a **DefenceEngine** assigns trust weights based on behavioural anomalies and external anchoring against known ground truth (standing in for independent feeds such as URLhaus).

The project further incorporates **attack simulation** (delayed activation, static and adaptive flip strategies) and **mitigation** (trust-weighted voting, quarantine, gradual recovery). **Adaptive cyber defence** here means both (i) attacker adaptation of flip intensity to evade detection and (ii) defender adaptation of trust thresholds with hysteresis. **Visualization** and **metrics** (accuracy, precision, recall, cumulative harm, time-to-mitigation, Byzantine threshold curves) translate simulation output into interpretable evidence for operators and researchers.

## 1.2 Problem Statement

### 1.2.1 Real-world problem

Collaborative threat-intelligence platforms aggregate heterogeneous submissions into a **shared actionable database** (e.g., blocklists). The real-world problem addressed by this project is:

> **How can a consortium maintain high-quality malicious URL consensus when a significant fraction of participants may be compromised and strategically poison labels—and how should defenders detect and mitigate such participants before harm accumulates?**

This problem is distinct from single-URL classification. Even a perfect URL model fails if the operational blacklist is built from **corrupted votes**.

### 1.2.2 Limitations of traditional / static approaches

| Approach | Limitation in consortium setting |
|----------|--------------------------------|
| Static blocklists without provenance | No mechanism to down-rank compromised sources |
| Simple majority vote | Vulnerable when malicious fraction approaches majority |
| Per-URL ML only | Does not model **insider** manipulation of shared labels |
| One-shot accuracy metrics | Hides **recall vs precision** failure modes under poisoning |
| Immediate-trust models | Ignores **sleeper** insiders who build reputation before attacking |

### 1.2.3 Need for dynamic simulation and adaptive detection

Live experimentation with compromised consortium members is unethical and impractical. A **dynamic simulation** enables controlled variation of:

- Malicious population size (Byzantine threshold analysis)
- Honest labeller noise (`HONEST_ACCURACY`)
- Attack aggression (`FLIP_RATE`)
- Attack semantics (whitelist vs blacklist)
- Adversary adaptation (flip-rate throttling)

**Adaptive detection** is required because static rules (e.g., “ban if one round wrong”) falsely punish noisy honest analysts and miss cautious adversaries who reduce flip rate to match consensus.

## 1.3 Motivation

**Why this project was built:** To provide a reproducible, end-to-end research artefact connecting **network security concepts** (threat sharing, insider threat, Byzantine limits) with **implementable algorithms** (EMA, Isolation Forest, weighted voting) and **empirical evaluation** (phased experiments, plots, interactive sandbox).

| Motivation dimension | Explanation |
|---------------------|-------------|
| **Real-world relevance** | ISACs and commercial feeds face supply-chain and insider risk |
| **Security impact** | Poisoned URLs cause breaches (FN) or outages (FP) |
| **Research significance** | Demonstrates evasion–damage tradeoff and role of external anchoring |
| **Resilience engineering** | Quantifies graceful degradation vs cliff failure |
| **Pedagogy** | Supports viva, demos, and comparative parameter studies |

## 1.4 Objectives

### 1.4.1 Technical objectives

| ID | Objective | Implementation mapping |
|----|-----------|------------------------|
| T1 | Model collaborative URL threat labelling | `participant.py`, `simulation.py` |
| T2 | Ingest and freeze malicious/benign URL ground truth | `download_data.py`, `ground_truth.csv` |
| T3 | Simulate static and adaptive poisoning attacks | `main.py` phases 2, 4 |
| T4 | Detect anomalous participants | `defence.py` — Isolation Forest on EMA features |
| T5 | Mitigate via trust-weighted consensus and quarantine | `defence.py`, weighted `get_consensus()` |
| T6 | Compute round-wise evaluation metrics | `measure_accuracy()` |
| T7 | Persist experimental results | `database.py` — SQLite |
| T8 | Generate analytical visualisations | `evaluate.py` — eight plots |
| T9 | Provide interactive dashboard | `app.py`, `templates/`, `dashboard.js` |
| T10 | Support reproducible experiments | `SEED=42`, `init_db()`, phased conditions |

### 1.4.2 Research objectives

| ID | Objective | Evaluation method |
|----|-----------|-------------------|
| R1 | Establish honest-consortium baseline performance | Phase 1 — mean accuracy ≥ 0.90 |
| R2 | Quantify attack impact by poisoning type | Phase 2 — precision/recall separation |
| R3 | Measure defence effectiveness | Phase 3 — defended vs undefended drop |
| R4 | Compare static vs adaptive adversary | Phase 4 — damage and evasion |
| R5 | Estimate empirical Byzantine breakdown | Phase 5 — threshold sweep f = 0…10 |
| R6 | Analyse cumulative operational harm | Plot 6 — cumulative FN/FP proxies |
| R7 | Characterise mitigation latency | Plot 8 — time to 0.95 accuracy recovery |

## 1.5 Scope and Relevance

### 1.5.1 In scope

- Binary URL labels (malicious/safe)
- Twenty participants, sixty rounds per phase, thirty URLs per round (default)
- Insider label-flipping attacks; delayed activation at round 11
- Trust scoring, quarantine, SQLite logging, Matplotlib plots, Flask sandbox

### 1.5.2 Out of scope

- Live HTTP fetching, sandbox detonation, TLS inspection
- Cryptographic identity, federated learning, blockchain consensus
- Real-time streaming at production scale
- Automated SIEM/EDR deployment

### 1.5.3 Relevance

| Domain | Relevance |
|--------|-----------|
| **Academic** | Bridges security, distributed systems, and unsupervised ML |
| **Industrial** | Informs feed-trust policies for TIP platforms (MISP, OpenCTI-class systems) |
| **Simulation research** | Parameterised testbed for poisoning defences |
| **Future scalability** | Modular design allows replacement of SQLite, addition of robust aggregators |

---

# CHAPTER 2 — REQUIREMENT SPECIFICATION

## 2.1 Specific Requirements

### 2.1.1 Functional Requirements

The following functional requirements are **derived from implemented behaviour** in the codebase.

| FR ID | Requirement | Source module(s) |
|-------|-------------|------------------|
| FR-01 | The system shall build or load a ground-truth URL dataset with binary labels. | `download_data.py`, `load_ground_truth()` |
| FR-02 | The system shall initialise a fresh SQLite database for each experiment run. | `database.init_db()` |
| FR-03 | The system shall create N participants with configurable honest/malicious roles. | `create_participants()` |
| FR-04 | Each simulation round shall sample K URLs without replacement from ground truth. | `run_round()` |
| FR-05 | Each participant shall submit one label per URL per round. | `label_indicator()` |
| FR-06 | Malicious participants shall remain honest until `round > ATTACK_START_ROUND`. | `participant.py` |
| FR-07 | The system shall support whitelist and blacklist poisoning modes. | `_should_flip()` |
| FR-08 | The system shall support adaptive flip-rate adjustment based on consensus agreement. | `update_agreement_rate()` |
| FR-09 | The system shall compute unweighted or trust-weighted majority consensus per URL. | `get_consensus()` |
| FR-10 | The system shall compute accuracy, precision, recall, and F1 per round. | `measure_accuracy()` |
| FR-11 | The system shall log metrics with experiment condition tags. | `log_accuracy()` |
| FR-12 | The defence shall compute EMA behavioural features per participant. | `_update_ema_features()` |
| FR-13 | The defence shall compute cumulative external accuracy vs ground truth. | `_compute_external_scores()` |
| FR-14 | The defence shall score participants using Isolation Forest. | `_compute_isolation_forest_scores()` |
| FR-15 | The defence shall combine IF and external scores (30%/70%). | `DefenseEngine.update()` |
| FR-16 | The defence shall quarantine participants below trust threshold for three consecutive rounds. | `_update_quarantine()` |
| FR-17 | The system shall execute phased experiments (baseline, attack, defended, adaptive, sweep). | `main.py` |
| FR-18 | The system shall generate eight analytical plots from stored results. | `evaluate.generate_all_plots()` |
| FR-19 | The web dashboard shall trigger a reduced simulation via REST API. | `POST /api/run` → `sandbox_run.py` |
| FR-20 | The dashboard shall display results, charts, and rule-based inferences. | `dashboard.js` |
| FR-21 | The system shall accept JSON configuration overrides for sandbox runs. | `--config run_config.json` |

### 2.1.2 Non-Functional Requirements

| NFR ID | Category | Requirement | How addressed |
|--------|----------|-------------|---------------|
| NFR-01 | **Modularity** | Separation of agents, simulation, defence, storage, UI | `modules/` package structure |
| NFR-02 | **Reproducibility** | Identical runs with same seed and dataset | `SEED=42`, frozen CSV, `init_db()` |
| NFR-03 | **Usability** | Non-expert exploration via sliders and charts | Flask sandbox + inference text |
| NFR-04 | **Maintainability** | Single responsibility per module | Orchestration in `main.py` only |
| NFR-05 | **Extensibility** | New attack types/phases without rewriting core | Condition strings, factory parameters |
| NFR-06 | **Performance** | Interactive demo completes in ~90 seconds | `sandbox_run.py` subset |
| NFR-07 | **Reliability** | Deterministic metrics from persisted DB | SQLite as source of truth for plots |
| NFR-08 | **Scalability** | Limited to small consortium (n≈20) | Architectural constraint documented |

## 2.2 Hardware Requirements

Requirements are inferred for a typical student development machine running full `main.py` plus Flask.

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| Processor | Dual-core x64, 2.0 GHz | Quad-core, 2.5+ GHz |
| RAM | 4 GB | 8 GB |
| Storage | 500 MB free (venv, DB, plots) | 1 GB |
| Display | 1280×720 (dashboard) | 1920×1080 |
| Network | Required once for `download_data.py` | Stable connection for URLhaus fetch |

No GPU is required. Phase 5 threshold sweep is CPU-bound (11 × 60 defended rounds).

## 2.3 Software Requirements

| Category | Specification |
|----------|---------------|
| **Language** | Python 3.10 or higher (3.11+ recommended) |
| **Operating system** | Windows 10/11, Linux, or macOS |
| **Web framework** | Flask 3.1.x |
| **Data processing** | pandas 3.x, NumPy 2.x |
| **Machine learning** | scikit-learn 1.8.x (Isolation Forest) |
| **Visualisation** | matplotlib 3.10.x, seaborn 0.13.x |
| **HTTP client** | requests 2.33.x (dataset build only) |
| **Database** | SQLite 3 (stdlib `sqlite3`) |
| **Frontend** | HTML5, CSS3, Chart.js 4.4 (CDN), vanilla JavaScript |
| **Dependencies** | Listed in `requirements.txt` |

---

# CHAPTER 3 — ARCHITECTURE

## 3.1 Architecture Diagram

### 3.1.1 Logical layered architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ LAYER 4 — PRESENTATION                                                       │
│  index.html │ dashboard.css │ dashboard.js (Chart.js)                        │
│  KPI cards │ sandbox controls │ reference plot gallery │ inference blocks      │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │ HTTP/JSON
┌───────────────────────────────────▼─────────────────────────────────────────┐
│ LAYER 3 — APPLICATION / API                                                  │
│  app.py                                                                      │
│  Routes: /api/run, /api/results, /api/trust, /api/threshold, /api/status     │
│  Subprocess launcher → sandbox_run.py                                        │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼─────────────────────────────────────────┐
│ LAYER 2 — EXPERIMENT ORCHESTRATION                                           │
│  main.py (full 6-phase study)    │    sandbox_run.py (5-phase subset)        │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼─────────────────────────────────────────┐
│ LAYER 1 — DOMAIN / SIMULATION CORE                                           │
│ ┌─────────────┐ ┌──────────────┐ ┌─────────────┐ ┌──────────────┐         │
│ │ participant │ │ simulation   │ │ defence     │ │ evaluate     │         │
│ │ (agents)    │ │ (rounds,     │ │ (trust, IF, │ │ (matplotlib  │         │
│ │             │ │  consensus,  │ │  quarantine)│ │  plots)      │         │
│ │             │ │  metrics)    │ │             │ │              │         │
│ └──────┬──────┘ └──────┬───────┘ └──────┬──────┘ └──────┬───────┘         │
│        └───────────────┴────────────────┴───────────────┘                   │
│                                    │                                         │
│                         ┌──────────▼──────────┐                              │
│                         │ database.py (SQLite) │                              │
│                         └──────────┬──────────┘                              │
└────────────────────────────────────┼────────────────────────────────────────┘
                                     │
┌────────────────────────────────────▼────────────────────────────────────────┐
│ LAYER 0 — DATA INGESTION (OFFLINE)                                           │
│  download_data.py → URLhaus feed + benign URLs → data/ground_truth.csv       │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 3.1.2 Simulation engine internal flow

```
                    ┌──────────────────┐
                    │  Ground truth G  │
                    │  url → {0,1}     │
                    └────────┬─────────┘
                             │
         ┌───────────────────▼───────────────────┐
         │  FOR round r = 1 .. N_ROUNDS          │
         │    Sample URLs U ⊂ G, |U|=30          │
         │    FOR each participant p             │
         │      FOR each url ∈ U                 │
         │        label ← p.label_indicator()    │
         │        INSERT submissions             │
         │    IF adaptive: consensus → update flip│
         │    IF defended: trust ← DefenseEngine  │
         │    metrics ← measure_accuracy(trust)   │
         │    INSERT accuracy_log                │
         └───────────────────────────────────────┘
```

## 3.2 Detailed Description

### 3.2.1 Module interactions

| From | To | Interaction |
|------|-----|-------------|
| `main.py` | `participant` | Factory creates cohort per phase |
| `main.py` | `simulation` | `run_round`, `measure_accuracy`, `log_accuracy` |
| `main.py` | `defence` | `DefenseEngine.update` after submissions (phase 3+) |
| `simulation` | `database` | Bulk insert submissions; read for consensus |
| `defence` | `database` | Read submissions; write trust_scores |
| `evaluate` | `database` | Read accuracy_log, trust_scores |
| `app.py` | `sandbox_run` | Subprocess with `run_config.json` |
| `dashboard.js` | `app.py` | REST fetch for charts |

### 3.2.2 Data flow

1. **Static data:** CSV → in-memory dict at experiment start.  
2. **Transactional data:** Per-round submissions (600 rows/round).  
3. **Aggregated metrics:** One accuracy_log row per round per condition.  
4. **Trust audit:** Twenty trust_score rows per defended round.  
5. **Presentation:** API serialises DB → Chart.js datasets.

### 3.2.3 Simulation lifecycle

| Stage | Description |
|-------|-------------|
| **Initialisation** | `init_db()` wipes `threat_intel.db`; load ground truth |
| **Cohort creation** | `create_participants(n_malicious, attack_type, adaptive)` |
| **Pre-attack rounds** | 1–10: all behave honestly (malicious included) |
| **Attack rounds** | 11–60: malicious targeted flipping |
| **Defence pass** | After submissions: trust computed; metrics use weights |
| **Termination** | Phase completes; next phase uses new `round_offset` |

### 3.2.4 Design philosophy and tradeoffs

**Philosophy:** *Separate mechanism (how labels are produced) from policy (how trust is applied) from measurement (how quality is scored).*

| Design decision | Rationale | Tradeoff |
|-----------------|-----------|----------|
| SQLite file DB | Zero ops overhead for academic project | Not horizontally scalable |
| Round offsets in one DB | Single query across conditions | Large files; round ID confusion risk |
| Oracle external anchoring | Clean isolation of defence logic | Overstates production observability |
| Unweighted consensus for IF features | Avoid circular trust dependency | Adaptive attacker feedback mismatch |
| Equal trust rounds 1–5 | Cold start for EMA/IF | No early attack detection |
| Majority tie → malicious | Security-conservative ties | Slight malicious bias on ties only |

### 3.2.5 Modular decomposition

The decomposition mirrors **domain-driven boundaries** suitable for extension: replace `DefenseEngine` with robust aggregators (Krum, trimmed mean) without altering participant models; swap SQLite for PostgreSQL for multi-user dashboard access; add URL **feature-based** classifiers as a parallel module without conflating with consortium voting.

### 3.2.6 Conceptual operation of the simulation

Each **round** is a synchronous epoch. All participants observe the **same URL batch**—modeling a consortium meeting where indicators for the day are tabled. **Consensus** is not truth; it is the **operational group decision**. **Ground truth** exists only for the experimenter (and for the external anchoring module), analogous to a gold-standard audit set maintained by a trusted third party (e.g., URLhaus).

**Damage** manifests when consensus disagrees with ground truth on malicious URLs (FN) or safe URLs (FP). **Mitigation** reduces the influence of participants whose cumulative behaviour and labels diverge from external truth and peer norms.

---

# CHAPTER 4 — IMPLEMENTATION

## 4.1 Implementation Requirements

### 4.1.1 Environment

Development and execution assume a Python virtual environment with dependencies from `requirements.txt`. The project root is the working directory for all CLI invocations.

### 4.1.2 Setup pipeline

```text
1. python -m venv .venv && activate
2. pip install -r requirements.txt
3. python download_data.py          # once
4. python main.py                   # full study
   OR python app.py                 # dashboard → sandbox
```

### 4.1.3 Runtime pipeline (defended phase)

```text
init_db → load_ground_truth → create_participants → DefenseEngine(ids)
  loop r in 1..60:
    run_round(db_round, ..., sim_round=r)
    trust = defense.update(r, db_round, ground_truth)
    metrics = measure_accuracy(db_round, ground_truth, trust_scores=trust)
    log_accuracy(db_round, metrics, condition)
generate_all_plots(threshold_results)
```

## 4.2 Implementation Details of Functionalities

### 4.2.1 Data ingestion — `download_data.py`

**Purpose:** Construct balanced `data/ground_truth.csv` from URLhaus malicious feed and curated benign URLs.

**Workflow:**
1. HTTP GET `https://urlhaus.abuse.ch/downloads/text/`
2. Filter comment lines; sample up to 500 malicious URLs (`seed=42`)
3. Append 250 malicious, ~50 known-safe domains, 200 synthetic safe domains
4. Deduplicate by URL; export CSV columns `url,label`

**Rationale:** Real malicious URLs increase ecological validity; balancing classes prevents trivial 99% accuracy on skewed data. **Limitation:** Synthetic safe URLs are not HTTP-validated.

### 4.2.2 Participant model — `modules/participant.py`

**Honest labelling** implements Bernoulli correctness:

\[
P(\text{submit true label}) = \text{HONEST\_ACCURACY} = 0.85
\]

**Malicious labelling** after activation:

\[
\text{submit} = \begin{cases}
1 - \text{true} & \text{if targeted and } U(0,1) < \text{flip\_rate} \\
\text{true} & \text{otherwise}
\end{cases}
\]

**Targeting function:**
- Whitelist: target iff `true_label == 1`
- Blacklist: target iff `true_label == 0`

**Adaptive control law** (after each round, for malicious adaptive only):

| Agreement with consensus | Flip rate |
|--------------------------|-----------|
| &lt; 0.60 | 0.20 |
| &gt; 0.75 | 0.80 |
| else | 0.50 |

**Cybersecurity significance:** Models **low-and-slow** adversaries (SolarWinds-style) who optimize visibility vs impact.

### 4.2.3 Simulation engine — `modules/simulation.py`

**Consensus weighting:**

\[
\text{score}(url, label) = \sum_{p} w_p \cdot \mathbb{1}[\text{submit}_p = label]
\]

where \(w_p = \text{trust\_scores}[p]\) or 1.0 if absent. Decision: label 1 if \(\text{score}(url,1) \geq \text{score}(url,0)\).

**Metrics** (standard binary classification on consensus vs ground truth for URLs in round):

\[
\text{Accuracy} = \frac{TP+TN}{TP+TN+FP+FN},\quad
\text{Precision} = \frac{TP}{TP+FP},\quad
\text{Recall} = \frac{TP}{TP+FN}
\]

\[
F1 = \frac{2PR}{P+R}
\]

**Implementation note:** `measure_accuracy` only evaluates URLs present in that round’s consensus—typically all 30 sampled.

### 4.2.4 Defence engine — `modules/defence.py`

#### EMA update

For feature \(x\) at round \(t\):

\[
\text{EMA}_t = \alpha \cdot x_t + (1-\alpha)\cdot \text{EMA}_{t-1},\quad \alpha = 0.2
\]

Features: agreement rate with **raw** consensus, std of submission counts, trend in agreement.

#### External anchoring

\[
\text{EXT}_p = \frac{\sum \mathbb{1}[\text{label}_{p,i}=\text{truth}_i]}{\text{total submissions}_p}
\]

Cumulative over all rounds—**cannot be instantly reset** by brief honest behaviour.

#### Isolation Forest

- `n_estimators=100`, `contamination=0.25`, `random_state=42`
- Output normalised to \([0,1]\) per round via min-max on `score_samples`

#### Trust combination

\[
T_p = 0.3 \cdot \text{IF}_p + 0.7 \cdot \text{EXT}_p
\]

then quarantine overrides applied.

#### Quarantine state machine

- If \(T_p < 0.2\) for 3 consecutive rounds → \(T_p := 0\)
- Recovery: agreement EMA &gt; 0.8 for 5 rounds → exit quarantine at 0.1, cap 0.6 for 10 rounds

**Why 70% external weight:** At 85% honest accuracy, peer-relative IF features poorly separate honest noise from malicious flipping; cumulative external accuracy separates ~0.85 vs ~0.20–0.35 post-attack (documented design finding in UI copy).

### 4.2.5 Database — `modules/database.py`

**Schema:**

```sql
submissions(round_num, participant_id, url, label, is_malicious)
accuracy_log(round_num, condition, accuracy, precision, recall, f1)
trust_scores(round_num, participant_id, if_score, ext_score, final_score)
```

`init_db()` deletes existing DB—ensures no cross-experiment contamination.

### 4.2.6 Experiment orchestration — `main.py`

**Default scale per full run (approximate):**

| Quantity | Value |
|----------|-------|
| Phases | 6 (+ plot generation) |
| Submissions (order of magnitude) | ~600 × 60 × (10+ phases) |
| Checkpoint Phase 1 | avg accuracy ≥ 0.90 |
| Checkpoint Phase 2 | pre-post drop ≥ 0.03 |
| Phase 5 | f = 0…10 malicious, defended each |

**Round offset scheme** prevents primary key collisions while preserving `sim_round` for attack timing.

### 4.2.7 Visualisation — `modules/evaluate.py`

| Plot | Filename | Interpretation |
|------|----------|----------------|
| 1 | plot1_baseline.png | Honest consortium stability |
| 2 | plot2_attack_comparison.png | Attack-specific metric damage |
| 3 | plot3_defense_recovery.png | Mitigation lift |
| 4 | plot4_threshold_curve.png | Byzantine sweep |
| 5 | plot5_static_vs_adaptive.png | Evasion–damage tradeoff |
| 6 | plot6_cumulative_damage.png | Operational harm index |
| 7 | plot7_trust_evolution.png | Mechanism validation |
| 8 | plot8_time_to_mitigation.png | Recovery latency |

### 4.2.8 Web dashboard — `app.py`, `dashboard.js`

- **POST /api/run:** validates sliders (malicious 0–15, accuracy/flip 0.5–1.0), writes config, runs `sandbox_run.py` (300 rounds of data, ~90s).
- **Inference engine:** rule-based HTML narratives from API metrics—not ML-generated text.
- **Threshold API:** full sweep from DB if Phase 5 ran; else embedded reference values from reference study.

## 4.3 Challenges During Implementation

| Challenge | Manifestation | Mitigation in code |
|-----------|---------------|-------------------|
| **Balanced dataset** | Skewed accuracy | ~50/50 malicious/safe in CSV builder |
| **Reproducibility** | Drifting results | `SEED=42`, frozen CSV, wipe DB |
| **Live feed instability** | URLhaus format changes | One-time download; committed CSV for demos |
| **Simulation realism** | No network layer | Explicit scope; focus on voting |
| **Threshold tuning** | False quarantine | 3-round hysteresis; recovery EMA &gt; 0.8 |
| **Visualization sync** | Dashboard vs full run | Separate sandbox; reference PNG gallery |
| **Mitigation timing** | Cold start vulnerability | Documented rounds 1–5 equal trust |
| **Database consistency** | Offset confusion | `db_round` vs `sim_round` parameters |
| **False positives on honest** | Noisy 85% accuracy | EMA smoothing; external dominates |
| **Module integration** | Circular trust risk | Raw consensus for feature extraction |
| **Scaling Phase 5** | Long runtime | Optional; reference curve in API |
| **IF on small n** | Unstable scores | Combined with external anchoring |

---

# CHAPTER 5 — TESTING AND RESULTS

## 5.1 Test Cases for System Testing

### 5.1.1 Unit-level and component tests

| TC ID | Component | Input | Expected behaviour | Verification method |
|-------|-----------|-------|-------------------|---------------------|
| TC-U01 | `load_ground_truth` | Valid CSV path | Dict with url→label | `debug.py` sample match |
| TC-U02 | `create_participants` | n_mal=0 | All `is_malicious=False` | Phase 1 baseline |
| TC-U03 | `create_participants` | n_mal=8 | IDs 12–19 malicious | `debug2.py` PID typing |
| TC-U04 | `label_indicator` | Honest, round 5 | ~85% match truth | Statistical over rounds |
| TC-U05 | `label_indicator` | Malicious, round 15, whitelist | Flips only label=1 URLs | Inspect submissions |
| TC-U06 | `get_consensus` | Equal weights, 12 honest | High accuracy | `measure_accuracy` |
| TC-U07 | `DefenseEngine` | sim_round ≤ 5 | All trust 1.0 | Log trust_scores |
| TC-U08 | `init_db` | Second call | Empty prior data | File delete + recreate |

### 5.1.2 System integration test cases

| TC ID | Scenario | Input configuration | Expected behaviour | Result criterion |
|-------|----------|---------------------|-------------------|------------------|
| TC-S01 | Ground truth build | Run `download_data.py` | CSV with ~500 rows, balanced labels | File exists; counts printed |
| TC-S02 | Full pipeline | `python main.py` | DB populated; 8 PNGs in `results/` | Exit 0; checkpoints print |
| TC-S03 | Baseline phase | Phase 1 only metrics | Mean accuracy ≥ 0.90 | Checkpoint ✅ |
| TC-S04 | Whitelist attack | Phase 2a | Recall drops post round 10 | Visible in plot2 |
| TC-S05 | Blacklist attack | Phase 2b | Precision drops post round 10 | Visible in plot2 |
| TC-S06 | Defended whitelist | Phase 3a | Defended drop &lt; undefended | Checkpoint ✅ |
| TC-S07 | Sandbox API | POST `/api/run` default | DB + API results in ~90s | HTTP 200 |
| TC-S08 | Dashboard load | GET `/api/results` | JSON grouped by condition | Charts render |
| TC-S09 | Threshold sweep | Phase 5 complete | `threshold_N_malicious` conditions | plot4 generated |
| TC-S10 | Plot regeneration | `python -m modules.evaluate` | PNGs overwritten from DB | Files timestamp update |
| TC-S11 | Quarantine | Defended, malicious PID | trust→0 after sustained low | plot7 separation |
| TC-S12 | Adaptive attack | Phase 4a | Lower drop than static | plot5 comparison |

### 5.1.3 Representative detailed test case table

| TC ID | Test | Input | Expected | Actual (reference run) | Status |
|-------|------|-------|----------|------------------------|--------|
| TC-S03 | Honest baseline | 20 honest, 60 rounds | Accuracy ≥ 0.90 | ~0.95+ mean | Pass |
| TC-S04 | Whitelist FN | 8 mal, flip 0.8, WL | Recall ↓ after R10 | Recall dip in attack_whitelist | Pass |
| TC-S05 | Blacklist FP | 8 mal, flip 0.8, BL | Precision ↓ after R10 | Precision dip in attack_blacklist | Pass |
| TC-S06 | Defence mitigation | Defended WL | Smaller post-attack drop | Drop ~0.035 vs ~0.065 undefended | Pass |
| TC-S09 | Byzantine f=10 | 10 malicious defended | Avg acc &lt; 0.90 | ~0.8773 (reference) | Pass (breakdown) |
| TC-S09b | Byzantine f=8 | 8 malicious defended | Avg acc ≥ 0.90 | ~0.9647 (reference) | Pass |

*Note: “Actual” values for threshold sweep correspond to embedded reference results in `app.py` and `evaluate.py` from the project's documented full study; individual runs may vary slightly with stochastic sampling.*

## 5.2 Results

### 5.2.1 Experimental configuration (reference study)

| Parameter | Value |
|-----------|-------|
| Participants (n) | 20 |
| Malicious (f) | 8 |
| Honest accuracy | 0.85 |
| Flip rate | 0.80 |
| Attack start | Round 11 |
| Rounds per phase | 60 |
| URLs per round | 30 |
| Random seed | 42 |

### 5.2.2 Phase-wise findings

#### Phase 1 — Baseline

All participants honest. Majority vote amplifies individual 85% accuracy to **group accuracy typically above 0.90**, validating the consortium model before introducing adversaries.

**Implication:** The experimental apparatus correctly models **wisdom of crowds** under benign conditions.

#### Phase 2 — Undefended attacks

| Attack type | Primary metric impact | Typical accuracy narrative |
|-------------|----------------------|----------------------------|
| **Whitelist** | **Recall decreases** — malicious URLs labeled safe | Headline accuracy may remain high (~0.91) |
| **Blacklist** | **Precision decreases** — safe URLs labeled malicious | Larger accuracy drop (~0.12+) |

**Implication:** **Single-metric monitoring is insufficient.** Security operations must track precision and recall separately for shared feeds.

Reference checkpoint magnitudes (from `main.py` design targets): undefended whitelist drop ≈ **0.0647**; blacklist ≈ **0.1267**.

#### Phase 3 — Defended runs

Trust-weighted consensus with `DefenseEngine` **reduces post-attack accuracy drop** relative to undefended for both attack types. Blacklist scenarios often show **larger absolute recovery** in precision (documented ~0.63 → ~0.87 precision narrative in dashboard copy).

**Mechanism:** Malicious PIDs (12–19) receive lower `final_score`; honest majority regains effective control of weighted vote.

**Trust separation (Plot 7):** Honest participants maintain trust ~**0.82**; malicious ~**0.62** after activation—a modest gap that nonetheless shifts weighted outcomes over 60 rounds with 12 vs 8 effective voters.

#### Phase 4 — Adaptive adversary

| Mode | Typical drop (reference) | Interpretation |
|------|--------------------------|----------------|
| Static undefended | ~0.043 (whitelist ref.) | Higher sustained damage |
| Adaptive undefended | ~0.014 | Lower per-round damage |

**Research insight:** **Evasion and damage are antagonistic.** Adaptive attackers reduce flip rate when agreement falls—evading behavioural detection while external cumulative accuracy remains poor.

Defended adaptive runs: defense **holds** if adaptive defended drop ≤ static defended drop (checkpoint in `run_phase4b_adaptive_defended`).

#### Phase 5 — Byzantine threshold sweep

Reference defended post-attack average accuracy (rounds 11–60):

| f (malicious) | Avg defended accuracy |
|---------------|----------------------|
| 0–4 | 1.0000 |
| 5 | 0.9973 |
| 6 | 0.9947 |
| 7 | 0.9867 |
| 8 | 0.9647 |
| 9 | 0.9133 |
| 10 | 0.8773 (**breakdown** &lt; 0.90) |

**Interpretation:**
- **Graceful degradation** from f=7–9 provides operator warning before failure.
- **Empirical breakdown at f=10** aligns with classical **honest majority** requirement (need &gt; n/2 honest for naive majority).
- Trust defense **does not repeal information-theoretic limits**—at majority malicious, external anchoring alone cannot restore consensus without independent honest evidence.

### 5.2.3 Visualisation interpretation

#### Plot 6 — Cumulative damage

Computes cumulative \(\sum (1 - \text{recall})\) or \(\sum (1 - \text{precision})\) across rounds.

**Meaning:** Even when **accuracy appears acceptable**, **operational harm accumulates**—missed threats and wrongful blocks stack over 60 rounds. Defended curves typically **sublinear** vs undefended—demonstrating **risk reduction** not captured by per-round accuracy alone.

#### Plot 8 — Time to mitigation (TTM)

Measures rounds from first post-attack accuracy dip below **0.95** to recovery ≥ **0.95**.

**Meaning:** Quantifies **detection and recovery latency** of the trust system. TTM = 0 indicates defense prevented visible dip—strong mitigation. Large TTM indicates slow trust convergence or persistent attack pressure.

### 5.2.4 Dashboard sandbox results

Sandbox runs (baseline + 2 attacks + 2 defended) produce **live** curves for user-selected parameters. Threshold chart may **blend reference sweep** with one updated point at current `N_MALICIOUS`—users must distinguish partial re-sweep from full Phase 5.

### 5.2.5 Strengths of experimental outcomes

1. Reproducible phased ablation isolating attack and defence contributions.  
2. Clear attack typology linked to metric semantics (FN vs FP).  
3. Demonstrated value of **external anchoring** under noisy honest participants.  
4. Byzantine sweep connects simulation to distributed systems theory.  
5. Dual outputs (plots + interactive UI) support academic presentation.

### 5.2.6 Weaknesses and caveats

1. Oracle ground truth used for anchoring—overstates production observability.  
2. Small sample (30 URLs/round) → stochastic variance; no confidence intervals.  
3. Single seed—multi-seed trials needed for publication-grade statistics.  
4. Isolation Forest on 20 points—weak standalone detector.  
5. Submissions not retroactively removed—only down-weighted at measurement.  

### 5.2.7 Cyber-defence implications

| Finding | Operational takeaway |
|---------|---------------------|
| Recall/precision split | Monitor feed health metrics by attack hypothesis |
| External anchoring dominance | Maintain independent gold-standard feeds for feed scoring |
| f=10 breakdown | Enforce participant governance before majority compromise |
| Adaptive attacker | Behavioural ML insufficient; reputation over long windows required |
| Cumulative harm | Report rolling FN/FP burden, not snapshot accuracy |

---

# CHAPTER 6 — CONCLUSION

## 6.0 Conclusion

This project designed and implemented **TrustShield**, a collaborative malicious URL threat-intelligence simulation with an integrated trust-based defence stack. The system successfully models a twenty-member consortium labeling shared URL batches over discrete rounds, introduces realistic insider poisoning (delayed activation, whitelist/blacklist semantics, adaptive evasion), and applies a defence combining **EMA behavioural features**, **Isolation Forest anomaly detection**, **cumulative external anchoring**, and **quarantine-based mitigation** before measuring consensus quality against ground truth.

### 6.0.1 System achievements

- End-to-end pipeline from URLhaus-derived dataset through SQLite persistence to eight analytical plots and a Flask dashboard.  
- Phased experimental harness with automated checkpoints validating baseline, attack, defence, adaptive, and Byzantine hypotheses.  
- Demonstrated reduction in attack-induced accuracy drop under defence for both poisoning types.  
- Empirical characterization of breakdown near **f = n/2** with gradual degradation preceding failure.

### 6.0.2 Defence capabilities

The `DefenseEngine` provides (i) continuous trust scoring, (ii) hard exclusion via quarantine, (iii) gradual re-admission with probationary caps, and (iv) auditable decomposition into IF vs external components stored per round. Weighted voting integrates trust into consensus measurement, materially reducing poisoned influence while honest majority remains.

### 6.0.3 Simulation insights

The simulation teaches that **collective security is a voting and reputation problem**, not only a classification problem. Attackers optimize different objectives (stealth vs damage); metrics must align with attack semantics; and **majority compromise** remains the fundamental limit of peer-only defences.

### 6.0.4 Architectural contributions

Modular separation of participants, simulation, defence, persistence, orchestration, and presentation yields an extensible testbed suitable for coursework, viva demonstration, and future research prototypes (robust aggregators, partial participation, streaming feeds).

### 6.0.5 Research and practical value

Academically, the project unifies cybersecurity, distributed systems, and unsupervised learning in one reproducible artefact. Practically, it informs **feed-trust policies** for collaborative platforms—emphasizing external validation, multi-metric monitoring, and participant quarantine before blacklist corruption compounds.

## 6.1 Limitations

| Category | Limitation |
|----------|------------|
| **Simulation assumptions** | Synchronous rounds; all participants label all URLs; no dropout |
| **Realism** | No HTTP/TLS analysis; labels drawn from oracle at attack decision time |
| **Dataset** | Static CSV; synthetic safe URLs; no TTL or feed staleness |
| **Scalability** | SQLite single-file; Phase 5 runtime O(11 × 60 defended rounds) |
| **Detection** | IF on n=20; refit every round; limited feature space |
| **Infrastructure** | No distributed deployment, signing, or Byzantine consensus protocol |
| **Evaluation** | Single seed; no statistical tests; hardcoded reference thresholds in some checkpoints |
| **Anchoring** | Oracle ground truth unavailable in production at full scale |

## 6.2 Future Enhancements

| Direction | Description |
|-----------|-------------|
| **Machine learning** | URL-level feature classifier (entropy, lexical, WHOIS) fused with reputation |
| **Robust aggregation** | Krum, trimmed mean, median-based label aggregation |
| **Distributed deployment** | Microservices per participant; message queue between rounds |
| **Streaming telemetry** | Kafka-style event ingestion; sliding-window trust |
| **Graph methods** | Graph neural networks on participant–URL bipartite graphs |
| **SIEM integration** | Export trust events and consensus shifts to Splunk/QRadar |
| **Cloud deployment** | Containerised Flask + managed DB; horizontal read replicas |
| **Adaptive AI mitigation** | Reinforcement learning for dynamic trust weights |
| **Partial external labels** | Anchoring only on URLhaus-intersection subset (realistic noise) |
| **Multi-seed batch runner** | Confidence bands on plots; hypothesis testing |
| **Advanced visualization** | Real-time WebSocket dashboard; 3D trust surfaces |
| **Larger-scale simulation** | 100+ participants; stratified industry sectors |

---

## References (Suggested)

1. URLhaus Abuse.ch — Malicious URL Feed. `https://urlhaus.abuse.ch/`  
2. Lamport, L., Shostak, R., Pease, M. — The Byzantine Generals Problem.  
3. Liu, F. T., Ting, K. M., Zhou, Z. H. — Isolation Forest. ICDM 2008.  
4. MISP Project — Threat Intelligence Sharing Platform.  
5. Miller, S. et al. — Data Poisoning in Machine Learning (survey literature).  

---

## Appendix A — Source File Inventory

| File | Role |
|------|------|
| `main.py` | Full experiment orchestration |
| `sandbox_run.py` | Dashboard-fast simulation |
| `app.py` | Flask API and UI server |
| `download_data.py` | Dataset construction |
| `modules/participant.py` | Agent behaviour |
| `modules/simulation.py` | Rounds, consensus, metrics |
| `modules/defence.py` | Trust and quarantine |
| `modules/database.py` | SQLite schema |
| `modules/evaluate.py` | Plot generation |
| `templates/index.html` | Dashboard markup |
| `static/js/dashboard.js` | Client logic |
| `static/css/dashboard.css` | Presentation styles |
| `debug.py`, `debug2.py` | Diagnostic utilities |

---

## Appendix B — Glossary

| Term | Definition |
|------|------------|
| **Consensus** | Group label per URL from weighted or unweighted vote |
| **Whitelist poisoning** | Mark malicious URLs as safe (FN attack) |
| **Blacklist poisoning** | Mark safe URLs as malicious (FP attack) |
| **External anchoring** | Trust from cumulative agreement with ground truth |
| **Condition** | Experiment tag in `accuracy_log` (e.g., `defended_whitelist`) |
| **Byzantine limit** | Maximum malicious nodes before honest majority lost (f &lt; n/2) |

---

*End of Report*

*Companion document: [TrustShield-Research-and-Viva-Guide.md](TrustShield-Research-and-Viva-Guide.md)*  
*Setup instructions: [README.md](../README.md)*
