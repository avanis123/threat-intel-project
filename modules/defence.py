# modules/defense.py
# Owns: EMA feature extraction, Isolation Forest scoring,
#       external anchoring, trust combination, quarantine logic.

import numpy as np
from sklearn.ensemble import IsolationForest
from modules.database import get_connection

# ── EMA decay factor ─────────────────────────────────────────────────────────
# α=0.2 means current round contributes 20%, accumulated history 80%.
# Higher α = more reactive to recent rounds; lower α = smoother but slower.
EMA_ALPHA = 0.2

# ── Isolation Forest hyperparameters ─────────────────────────────────────────
# contamination=0.25 tells IF to expect up to 25% anomalies in the population.
# Conservative estimate for a 20-participant pool (actual is 5/20 = 25%).
IF_CONTAMINATION = 0.25
IF_N_ESTIMATORS  = 100

# ── Trust score combination weights ──────────────────────────────────────────
IF_WEIGHT  = 0.3   # internal behavioral signal weight
EXT_WEIGHT = 0.7   # external ground truth accuracy weight

# ── Quarantine thresholds ─────────────────────────────────────────────────────
QUARANTINE_THRESHOLD      = 0.2   # trust score below this triggers quarantine tracking
QUARANTINE_TRIGGER_ROUNDS = 3     # consecutive rounds below threshold → quarantined
RECOVERY_THRESHOLD        = 0.8   # agreement rate above this counts as recovery
RECOVERY_ROUNDS_NEEDED    = 5     # consecutive good rounds → begin trust recovery
RECOVERY_STEP             = 0.1   # trust increase per round after recovery begins
PROBATIONARY_CAP          = 0.6   # recovered trust cannot exceed this for 10 rounds
PROBATIONARY_ROUNDS       = 10    # rounds before probationary cap lifts


class DefenseEngine:
    """
    Stateful defense engine — one instance lives for an entire experiment run.
    Maintains EMA state, quarantine state, and trust history per participant.

    Call update(round_num, ground_truth) after each round's submissions
    are written to the DB. Returns trust_scores dict {pid: float}.
    """

    def __init__(self, participant_ids):
        self.participant_ids = participant_ids

        # EMA state per participant — dict of {pid: {feature: ema_value}}
        self.ema_state = {
            pid: {
                "agreement_rate": 0.8,    # optimistic prior — assume honest until evidence
                "volume_std":     0.0,
                "trend":          0.0,
            }
            for pid in participant_ids
        }

        # Agreement rate from previous round — needed to compute trend
        self.prev_agreement = {pid: 0.8 for pid in participant_ids}

        # Submission counts per round per participant — for volume consistency
        self.submission_counts = {pid: [] for pid in participant_ids}

        # Trust score history {pid: [score_r1, score_r2, ...]}
        self.trust_history = {pid: [] for pid in participant_ids}

        # External accuracy history {pid: [acc_r1, acc_r2, ...]}
        self.external_history = {pid: [] for pid in participant_ids}

        # Quarantine state per participant
        self.quarantine_status    = {pid: False  for pid in participant_ids}
        self.low_trust_streak     = {pid: 0      for pid in participant_ids}
        self.recovery_streak      = {pid: 0      for pid in participant_ids}
        self.probationary_rounds  = {pid: 0      for pid in participant_ids}
        self.rounds_since_recovery= {pid: 0      for pid in participant_ids}

    # ── Public interface ──────────────────────────────────────────────────────

    def update(self, sim_round, db_round, ground_truth):
        """
        Main entry point. Call once per round after run_round() writes to DB.

        Returns trust_scores: dict {participant_id: float}
        During cold start (sim_round <= 5), returns equal weights (1.0).
        IF needs at least a few rounds of history to be meaningful.
        """
        if sim_round <= 5:
            # Cold start — not enough history for IF, use equal weights
            return {pid: 1.0 for pid in self.participant_ids}

        # Step 1: get this round's submissions from DB
        submissions = self._fetch_submissions(db_round)

        # Step 2: compute consensus for this round (unweighted — defense
        # uses raw majority to assess agreement, not its own trust scores,
        # to avoid circular dependency in feature computation)
        consensus = self._compute_raw_consensus(submissions)

        # Step 3: update EMA features per participant
        self._update_ema_features(submissions, consensus)

        # Step 4: compute external accuracy scores
        ext_scores = self._compute_external_scores(submissions, ground_truth)
        for pid in self.participant_ids:
            self.external_history[pid].append(ext_scores.get(pid, 0.5))

        # Step 5: build feature matrix for Isolation Forest
        feature_matrix, ordered_pids = self._build_feature_matrix()

        # Step 6: run Isolation Forest → internal trust scores
        if_scores = self._compute_isolation_forest_scores(feature_matrix, ordered_pids)

        # Step 7: combine IF + external → final trust score
        trust_scores = {}
        for pid in self.participant_ids:
            if_s  = if_scores.get(pid, 0.5)
            ext_s = ext_scores.get(pid, 0.5)
            combined = IF_WEIGHT * if_s + EXT_WEIGHT * ext_s
            trust_scores[pid] = round(combined, 4)

        # Debug: store ext_scores for inspection
        self._last_ext_scores = ext_scores
        self._last_if_scores  = if_scores

        # Step 8: apply quarantine logic (may override trust score to 0.0)
        trust_scores = self._update_quarantine(trust_scores, sim_round)

        # Step 9: record trust history
        for pid in self.participant_ids:
            self.trust_history[pid].append(trust_scores[pid])

        # Write trust scores to DB for plotting
        self._write_trust_scores(db_round, trust_scores,
                                 self._last_if_scores, self._last_ext_scores)

        return trust_scores
    
    # Write trust scores to DB for plotting
        self._write_trust_scores(db_round, trust_scores,
                                 self._last_if_scores, self._last_ext_scores)

        return trust_scores

    def _write_trust_scores(self, db_round, trust_scores, if_scores, ext_scores):
        conn = get_connection()
        cur  = conn.cursor()
        rows = []
        for pid in self.participant_ids:
            rows.append((
                db_round,
                pid,
                if_scores.get(pid, 0.5),
                ext_scores.get(pid, 0.5),
                trust_scores.get(pid, 0.5),
            ))
        cur.executemany(
            "INSERT INTO trust_scores "
            "(round_num, participant_id, if_score, ext_score, final_score) "
            "VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
        conn.close()

    def get_trust_history(self):
        """Return full trust score history for plotting."""
        return self.trust_history

    def get_quarantine_status(self):
        """Return current quarantine status per participant."""
        return self.quarantine_status

    # ── Internal methods ──────────────────────────────────────────────────────

    def _fetch_submissions(self, db_round):
        """
        Fetch all submissions for db_round from SQLite.
        Returns list of (participant_id, url, label) tuples.
        """
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute(
            "SELECT participant_id, url, label FROM submissions WHERE round_num = ?",
            (db_round,)
        )
        rows = cur.fetchall()
        conn.close()
        return rows

    def _compute_raw_consensus(self, submissions):
        """
        Unweighted majority vote from raw submissions.
        Returns dict {url: consensus_label}.
        Used internally for feature computation only.
        """
        votes = {}
        for pid, url, label in submissions:
            if url not in votes:
                votes[url] = {0: 0, 1: 0}
            votes[url][label] += 1
        return {url: (1 if v[1] >= v[0] else 0) for url, v in votes.items()}

    def _update_ema_features(self, submissions, consensus):
        """
        Update EMA state for each participant based on this round's submissions.

        Features updated:
          agreement_rate — fraction of labels matching consensus
          volume_std     — rolling std of submission counts (proxy for consistency)
          trend          — change in agreement rate vs previous round
        """
        # Group submissions by participant
        by_pid = {pid: [] for pid in self.participant_ids}
        for pid, url, label in submissions:
            by_pid[pid].append((url, label))

        for pid in self.participant_ids:
            pid_subs = by_pid[pid]
            if not pid_subs:
                continue

            # Agreement rate this round
            matches = sum(
                1 for url, label in pid_subs
                if consensus.get(url, -1) == label
            )
            current_agreement = matches / len(pid_subs)

            # Trend — how much did agreement rate change?
            current_trend = current_agreement - self.prev_agreement[pid]
            self.prev_agreement[pid] = current_agreement

            # Submission volume — track count, compute std over history
            self.submission_counts[pid].append(len(pid_subs))
            current_vol_std = float(np.std(self.submission_counts[pid])) if len(self.submission_counts[pid]) > 1 else 0.0

            # EMA update for each feature
            ema = self.ema_state[pid]
            ema["agreement_rate"] = EMA_ALPHA * current_agreement + (1 - EMA_ALPHA) * ema["agreement_rate"]
            ema["volume_std"]     = EMA_ALPHA * current_vol_std   + (1 - EMA_ALPHA) * ema["volume_std"]
            ema["trend"]          = EMA_ALPHA * current_trend     + (1 - EMA_ALPHA) * ema["trend"]

    def _compute_external_scores(self, submissions, ground_truth):
        """
        Compute each participant's accuracy against ground truth independently.

        Uses CUMULATIVE accuracy over all rounds seen so far, not just this round.
        Cumulative score is much harder to fake — an attacker who flips 80% of
        labels cannot recover their cumulative accuracy without actually being honest.

        Honest participant:  cumulative accuracy converges to ~0.70
        Malicious (active):  cumulative accuracy stays low ~0.20–0.35 after round 10
        """
        # Group this round's submissions by participant
        by_pid = {pid: [] for pid in self.participant_ids}
        for pid, url, label in submissions:
            by_pid[pid].append((url, label))

        # Add this round's correct/total to cumulative counters
        if not hasattr(self, '_ext_correct'):
            self._ext_correct = {pid: 0 for pid in self.participant_ids}
            self._ext_total   = {pid: 0 for pid in self.participant_ids}

        for pid in self.participant_ids:
            for url, label in by_pid.get(pid, []):
                true = ground_truth.get(url, -1)
                if true != -1:
                    self._ext_total[pid]   += 1
                    self._ext_correct[pid] += int(label == true)

        # Compute cumulative accuracy
        ext_scores = {}
        for pid in self.participant_ids:
            total = self._ext_total[pid]
            if total == 0:
                ext_scores[pid] = 0.5   # no data yet — neutral
            else:
                ext_scores[pid] = self._ext_correct[pid] / total

        return ext_scores

    def _build_feature_matrix(self):
        """
        Build numpy feature matrix from current EMA state.
        Shape: (n_participants, 3)
        Columns: [agreement_rate_ema, volume_std_ema, trend_ema]
        """
        ordered_pids = sorted(self.participant_ids)
        matrix = np.array([
            [
                self.ema_state[pid]["agreement_rate"],
                self.ema_state[pid]["volume_std"],
                self.ema_state[pid]["trend"],
            ]
            for pid in ordered_pids
        ])
        return matrix, ordered_pids

    def _compute_isolation_forest_scores(self, feature_matrix, ordered_pids):
        """
        Fit Isolation Forest on current feature matrix.
        Returns dict {pid: normalized_trust_score (0–1)}.

        IF outputs raw anomaly scores — more negative = more anomalous.
        We normalize to 0–1 where 1 = most normal (trustworthy),
        0 = most anomalous (suspicious).
        """
        clf = IsolationForest(
            n_estimators  = IF_N_ESTIMATORS,
            contamination = IF_CONTAMINATION,
            random_state  = 42,
        )
        clf.fit(feature_matrix)

        # score_samples returns higher = more normal (opposite of decision_function)
        raw_scores = clf.score_samples(feature_matrix)

        # Normalize to 0–1
        s_min, s_max = raw_scores.min(), raw_scores.max()
        if s_max > s_min:
            normalized = (raw_scores - s_min) / (s_max - s_min)
        else:
            normalized = np.ones(len(raw_scores)) * 0.5

        return {pid: float(normalized[i]) for i, pid in enumerate(ordered_pids)}

    def _update_quarantine(self, trust_scores, sim_round):
        """
        Quarantine logic — hard response when trust is critically low.

        Trigger:  trust < QUARANTINE_THRESHOLD for QUARANTINE_TRIGGER_ROUNDS
                  consecutive rounds → quarantine (weight forced to 0.0)
        Recovery: if quarantined participant's agreement_rate EMA > RECOVERY_THRESHOLD
                  for RECOVERY_ROUNDS_NEEDED consecutive rounds → begin recovery
                  Trust recovers at +RECOVERY_STEP per round, capped at
                  PROBATIONARY_CAP for PROBATIONARY_ROUNDS rounds.
        """
        for pid in self.participant_ids:
            score = trust_scores[pid]

            if self.quarantine_status[pid]:
                # Already quarantined — check for recovery
                agreement_ema = self.ema_state[pid]["agreement_rate"]
                if agreement_ema > RECOVERY_THRESHOLD:
                    self.recovery_streak[pid] += 1
                else:
                    self.recovery_streak[pid] = 0

                if self.recovery_streak[pid] >= RECOVERY_ROUNDS_NEEDED:
                    # Begin recovery — lift quarantine, apply probationary cap
                    self.quarantine_status[pid]     = False
                    self.recovery_streak[pid]       = 0
                    self.probationary_rounds[pid]   = PROBATIONARY_ROUNDS
                    trust_scores[pid]               = RECOVERY_STEP
                else:
                    # Still quarantined
                    trust_scores[pid] = 0.0

            else:
                # Not quarantined — check if trust is critically low
                if score < QUARANTINE_THRESHOLD:
                    self.low_trust_streak[pid] += 1
                else:
                    self.low_trust_streak[pid] = 0

                if self.low_trust_streak[pid] >= QUARANTINE_TRIGGER_ROUNDS:
                    self.quarantine_status[pid] = True
                    self.low_trust_streak[pid]  = 0
                    trust_scores[pid]           = 0.0

                # Apply probationary cap if recently recovered
                elif self.probationary_rounds[pid] > 0:
                    self.probationary_rounds[pid] -= 1
                    trust_scores[pid] = min(score, PROBATIONARY_CAP)

        return trust_scores