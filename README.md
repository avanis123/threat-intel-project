# TrustShield — Collaborative Threat Intelligence Simulation

TrustShield simulates a **consortium of organizations** that share URL threat labels each round. When insiders are compromised and **poison** the shared database (whitelist or blacklist attacks), a **trust-based defense** detects anomalous participants, down-weights their votes, and quarantines persistent offenders—keeping consensus accuracy closer to ground truth.

This is a **research simulation**, not a production URL classifier. It models collaborative threat intelligence, Byzantine-style voting, and defense mechanisms using real malicious URLs from [URLhaus](https://urlhaus.abuse.ch/).

---

## Features

- **Multi-phase experiment pipeline** — baseline, static attacks, defended runs, adaptive adversary, Byzantine threshold sweep, and automated plots
- **Two attack models** — whitelist poisoning (hurts recall) and blacklist poisoning (hurts precision)
- **Adaptive attacker** — flip rate throttles based on consensus agreement (SolarWinds-style evasion)
- **Two-layer defense** — Isolation Forest on behavioral EMA features + external anchoring (cumulative accuracy vs ground truth), with quarantine/recovery
- **SQLite persistence** — submissions, per-round metrics, and trust scores for analysis
- **Flask dashboard** — interactive sandbox with Chart.js visualizations and natural-language inferences

---

## Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Participants   │────▶│  simulation.py   │────▶│  SQLite DB      │
│  (honest/mal)   │     │  rounds, consensus│     │  submissions    │
└─────────────────┘     └────────┬─────────┘     └────────┬────────┘
                                 │                        │
                                 ▼                        ▼
                        ┌──────────────────┐     ┌─────────────────┐
                        │  defence.py      │     │  evaluate.py    │
                        │  trust + IF      │     │  plots (PNG)    │
                        └────────┬─────────┘     └─────────────────┘
                                 │
                                 ▼
                        ┌──────────────────┐
                        │  app.py          │
                        │  Flask dashboard │
                        └──────────────────┘
```

| Layer | Module | Role |
|-------|--------|------|
| Data | `download_data.py`, `data/ground_truth.csv` | Malicious URLs from URLhaus + benign URLs |
| Agents | `modules/participant.py` | Honest labelers and malicious poisoners |
| Engine | `modules/simulation.py` | Rounds, weighted consensus, metrics |
| Storage | `modules/database.py` | SQLite schema and connections |
| Defense | `modules/defence.py` | EMA features, Isolation Forest, external anchoring, quarantine |
| Experiments | `main.py` | Full 6-phase study |
| Fast run | `sandbox_run.py` | Subset for dashboard (~90s) |
| UI | `app.py`, `templates/`, `static/` | Web dashboard |

---

## Requirements

- Python 3.10+ (3.11+ recommended)
- Dependencies in `requirements.txt` (Flask, pandas, scikit-learn, matplotlib, requests, etc.)

---

## Installation

```bash
git clone <repository-url>
cd threat-intel-project

python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate

pip install -r requirements.txt
```

---

## Quick Start

### 1. Ground truth data

If `data/ground_truth.csv` is missing, build it once from URLhaus:

```bash
python download_data.py
```

Do **not** re-run this during experiments—it changes the dataset and breaks reproducibility.

### 2. Full experiment (~8+ minutes)

Runs all phases, writes to `data/threat_intel.db`, and saves plots to `results/`:

```bash
python main.py
```

Optional custom config (same keys as `run_config.json`):

```bash
python main.py --config run_config.json
```

### 3. Web dashboard

Start the server, then open [http://localhost:5000](http://localhost:5000):

```bash
python app.py
```

Use **Run simulation** in the sandbox to execute `sandbox_run.py` with your sliders (malicious count, honest accuracy, flip rate). Reference plots from a full `main.py` run appear in the **Reference study** section if `results/` exists.

### 4. Regenerate plots only

After `main.py` has populated the database:

```bash
python -m modules.evaluate
```

---

## Experiment Phases (`main.py`)

| Phase | Description |
|-------|-------------|
| **1** | Baseline — all honest, no attack |
| **2** | Static attack — whitelist and blacklist, no defense |
| **3** | Defended — same attacks with `DefenseEngine` |
| **4a** | Adaptive attacker, no defense |
| **4b** | Adaptive attacker + defense |
| **5** | Threshold sweep — 0 to 10 malicious participants (defended) |
| **6** | Generate eight plots in `results/` |

Default parameters: 20 participants, 8 malicious, honest accuracy 0.85, flip rate 0.80, attack starts round 11, 60 rounds, 30 URLs per round, seed 42.

---

## Configuration

| Parameter | Default | Meaning |
|-----------|---------|---------|
| `N_TOTAL` | 20 | Consortium size |
| `N_MALICIOUS` | 8 | Number of attackers (last N participant IDs) |
| `HONEST_ACCURACY` | 0.85 | Probability an honest label is correct |
| `FLIP_RATE` | 0.80 | Attack flip probability when targeting |
| `ATTACK_START_ROUND` | 10 | Attack active when `round > 10` (round 11+) |
| `N_ROUNDS` | 60 | Rounds per phase |
| `URLS_PER_ROUND` | 30 | URLs sampled per round |
| `SEED` | 42 | Random seed |

Example `run_config.json`:

```json
{
  "N_TOTAL": 20,
  "N_MALICIOUS": 8,
  "HONEST_ACCURACY": 0.85,
  "FLIP_RATE": 0.80,
  "ATTACK_START_ROUND": 10,
  "N_ROUNDS": 60,
  "URLS_PER_ROUND": 30,
  "SEED": 42
}
```

---

## Project Structure

```
threat-intel-project/
├── main.py                 # Full experiment orchestrator
├── sandbox_run.py          # Fast run for dashboard
├── app.py                  # Flask server
├── download_data.py        # Build ground_truth.csv from URLhaus
├── debug.py                # DB / consensus sanity checks
├── debug2.py               # Per-participant trust diagnostics
├── run_config.json         # Last sandbox config
├── requirements.txt
├── data/
│   ├── ground_truth.csv    # url, label (0=safe, 1=malicious)
│   └── threat_intel.db     # Created at runtime (gitignored)
├── modules/
│   ├── participant.py      # Honest / static / adaptive agents
│   ├── simulation.py       # Rounds, consensus, metrics
│   ├── defence.py          # Trust scoring and quarantine
│   ├── database.py         # SQLite schema
│   └── evaluate.py         # Matplotlib plots
├── results/                # PNG outputs from evaluate.py
├── templates/
│   └── index.html
└── static/
    ├── css/dashboard.css
    └── js/dashboard.js
```

---

## Output Plots (`results/`)

| File | Content |
|------|---------|
| `plot1_baseline.png` | Honest-only accuracy over 60 rounds |
| `plot2_attack_comparison.png` | Whitelist vs blacklist damage |
| `plot3_defense_recovery.png` | Undefended vs defended |
| `plot4_threshold_curve.png` | Byzantine threshold (f vs accuracy) |
| `plot5_static_vs_adaptive.png` | Static vs adaptive attacker |
| `plot6_cumulative_damage.png` | Cumulative FN / FP harm |
| `plot7_trust_evolution.png` | Per-participant trust scores |
| `plot8_time_to_mitigation.png` | Rounds to recover accuracy |

---

## Defense Overview

Each round (after a 5-round cold start), `DefenseEngine`:

1. Computes **EMA features** per participant: agreement with raw consensus, submission volume std, agreement trend
2. Scores **external anchoring** — cumulative accuracy vs ground truth (simulates independent feeds like URLhaus)
3. Fits **Isolation Forest** on behavioral features (unsupervised anomaly detection)
4. Combines scores: **30% IF + 70% external**
5. Applies **quarantine** if trust &lt; 0.2 for 3 consecutive rounds; gradual recovery with probationary cap

Weighted trust scores feed into `get_consensus()` when measuring defended accuracy.

---

## API Endpoints (Flask)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Dashboard UI |
| `/api/status` | GET | DB and plot availability |
| `/api/results` | GET | Accuracy log by condition |
| `/api/trust` | GET | Trust scores (defended whitelist run) |
| `/api/threshold` | GET | Threshold sweep data |
| `/api/config` | GET | Default simulation config |
| `/api/run` | POST | Run sandbox with JSON body |
| `/results/<filename>` | GET | Serve plot PNGs |

---

## Key Findings (from reference study)

1. **External anchoring** is the primary detection signal at 85% honest accuracy; Isolation Forest alone separates poorly.
2. **Attack type matters** — whitelist hurts recall; blacklist hurts precision; accuracy alone hides the failure mode.
3. **Adaptive attackers** trade damage for evasion (lower sustained flip rate).
4. **Empirical Byzantine breakdown** near **f = 10** malicious out of 20, matching the classical honest-majority limit.

---

## Debugging

```bash
# After main.py — check submission counts and sample consensus
python debug.py

# Inspect agreement vs external accuracy at peak attack round
python debug2.py
```

---

## Limitations

- Simulation uses **oracle ground truth** for metrics and external anchoring; production would use external reputation feeds without labels for every URL.
- No URL feature extraction (ML classifier)—labels are simulated from known truth.
- Isolation Forest is refit each round on only 20 participants.
- Full threshold sweep in `main.py` is time-consuming; the dashboard threshold chart uses reference data unless you run Phase 5.


