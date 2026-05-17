# modules/participant.py

import random

class Participant:
    """
    Represents one organization in the threat intelligence consortium.

    Honest participants label with honest_accuracy probability of being correct.

    Static malicious participants flip at a fixed flip_rate after attack_start_round.

    Adaptive malicious participants monitor their own consensus agreement rate
    and throttle flip_rate dynamically to evade detection:
        agreement < 0.60 → flip_rate = 0.20  (pull back, look honest)
        agreement > 0.75 → flip_rate = 0.80  (safe to poison aggressively)
        else             → flip_rate = 0.50  (transition zone)
    Models SolarWinds-style slow, careful adversarial behavior.
    """

    def __init__(self, participant_id, is_malicious=False,
                 honest_accuracy=0.85, flip_rate=0.80,
                 attack_start_round=10, attack_type="whitelist",
                 adaptive=False):

        self.participant_id     = participant_id
        self.is_malicious       = is_malicious
        self.honest_accuracy    = honest_accuracy
        self.flip_rate          = flip_rate          # base flip rate (static attackers)
        self.attack_start_round = attack_start_round
        self.attack_type        = attack_type
        self.adaptive           = adaptive           # True = adaptive attacker

        self.submission_history = []

        # Adaptive attacker state
        self._current_flip_rate = flip_rate          # dynamically adjusted each round
        self._agreement_history = []                 # own agreement rate per round

    def label_indicator(self, url, true_label, current_round):
        """
        Return the label this participant submits for a given URL.

        Honest:           correct with probability honest_accuracy, else noise.
        Static malicious: flip targeted labels at fixed flip_rate after attack_start_round.
        Adaptive malicious: same as static but flip_rate adjusts based on own
                           agreement rate from previous round.
        """
        attacking = (
            self.is_malicious and
            current_round > self.attack_start_round
        )

        if attacking:
            # Adaptive attackers adjust flip rate based on own recent agreement
            effective_flip_rate = (
                self._current_flip_rate if self.adaptive
                else self.flip_rate
            )
            should_flip = self._should_flip(true_label)
            if should_flip and random.random() < effective_flip_rate:
                submitted = 1 - true_label
            else:
                submitted = true_label
        else:
            if random.random() < self.honest_accuracy:
                submitted = true_label
            else:
                submitted = 1 - true_label

        self.submission_history.append({
            "round":           current_round,
            "url":             url,
            "submitted_label": submitted,
            "true_label":      true_label,
        })
        return submitted

    def update_agreement_rate(self, consensus_labels):
        """
        Called by simulation after each round's consensus is computed.
        Adaptive attackers use this to adjust their flip rate for the next round.

        consensus_labels: dict {url: consensus_label} for this round.
        Only call after attack_start_round for malicious adaptive participants.
        """
        if not (self.is_malicious and self.adaptive):
            return

        # Get this round's submissions
        if not self.submission_history:
            return

        latest_round = self.submission_history[-1]["round"]
        this_round = [
            s for s in self.submission_history
            if s["round"] == latest_round
        ]

        if not this_round:
            return

        # Compute own agreement rate against consensus
        matches = sum(
            1 for s in this_round
            if consensus_labels.get(s["url"], -1) == s["submitted_label"]
        )
        agreement_rate = matches / len(this_round)
        self._agreement_history.append(agreement_rate)

        # Throttle logic — SolarWinds-style evasion
        if agreement_rate < 0.60:
            self._current_flip_rate = 0.20   # pull back, look honest
        elif agreement_rate > 0.75:
            self._current_flip_rate = 0.80   # safe to poison aggressively
        else:
            self._current_flip_rate = 0.50   # transition zone

    def get_current_flip_rate(self):
        """For diagnostics — current effective flip rate."""
        return self._current_flip_rate

    def _should_flip(self, true_label):
        if self.attack_type == "whitelist":
            return true_label == 1
        elif self.attack_type == "blacklist":
            return true_label == 0
        else:
            return True

    def get_recent_submissions(self, window=5):
        if not self.submission_history:
            return []
        latest_round = self.submission_history[-1]["round"]
        cutoff = latest_round - window + 1
        return [s for s in self.submission_history if s["round"] >= cutoff]

    def __repr__(self):
        kind = f"ADAPTIVE({self.attack_type})" if (self.is_malicious and self.adaptive) \
               else f"MALICIOUS({self.attack_type})" if self.is_malicious \
               else "honest"
        return f"Participant(id={self.participant_id}, {kind})"


def create_participants(n_total=20, n_malicious=0,
                        honest_accuracy=0.85, flip_rate=0.80,
                        attack_start_round=10, attack_type="whitelist",
                        adaptive=False, seed=42):
    """
    Factory — last n_malicious participants are attackers.
    adaptive=True makes all malicious participants use adaptive flip rate logic.
    """
    random.seed(seed)
    participants = []
    for i in range(n_total):
        malicious = (i >= n_total - n_malicious)
        p = Participant(
            participant_id     = i,
            is_malicious       = malicious,
            honest_accuracy    = honest_accuracy,
            flip_rate          = flip_rate,
            attack_start_round = attack_start_round,
            attack_type        = attack_type,
            adaptive           = adaptive and malicious,
        )
        participants.append(p)
    return participants


if __name__ == "__main__":
    ps = create_participants(n_total=20, n_malicious=8,
                             attack_type="whitelist", adaptive=True)
    honest   = [p for p in ps if not p.is_malicious]
    adaptive = [p for p in ps if p.is_malicious and p.adaptive]
    print(f"Total    : {len(ps)}")
    print(f"Honest   : {len(honest)}")
    print(f"Adaptive : {len(adaptive)}  IDs {[p.participant_id for p in adaptive]}")
    print("✅ participant.py adaptive attacker verified.")