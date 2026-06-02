# modules/simulation.py

import pandas as pd
import random
from modules.database import get_connection


def load_ground_truth(csv_path="data/ground_truth.csv"):
    df = pd.read_csv(csv_path)
    return dict(zip(df["url"], df["label"]))


def run_round(db_round, participants, ground_truth, trust_scores=None,
              urls_per_round=30, sim_round=None, conn=None, commit=True):
    
    if sim_round is None:
        sim_round = db_round

    urls = random.sample(list(ground_truth.keys()), urls_per_round)
    own_conn = conn is None
    if own_conn:
        conn = get_connection()
    cur  = conn.cursor()
    rows = []

    for p in participants:
        for url in urls:
            true_label      = ground_truth[url]
            submitted_label = p.label_indicator(url, true_label, sim_round)
            rows.append((
                db_round,
                p.participant_id,
                url,
                submitted_label,
                int(p.is_malicious),
            ))

    cur.executemany(
        "INSERT INTO submissions "
        "(round_num, participant_id, url, label, is_malicious) "
        "VALUES (?, ?, ?, ?, ?)",
        rows,
    )
    if commit:
        conn.commit()

    # Notify adaptive participants of consensus so they can adjust flip rate
    has_adaptive = any(getattr(p, 'adaptive', False) for p in participants)
    if has_adaptive:
        consensus = get_consensus(db_round, trust_scores=None, conn=conn)
        for p in participants:
            p.update_agreement_rate(consensus)

    if own_conn:
        conn.close()


def get_consensus(round_num, trust_scores=None, conn=None):
    own_conn = conn is None
    if own_conn:
        conn = get_connection()
    cur  = conn.cursor()
    cur.execute(
        "SELECT participant_id, url, label FROM submissions WHERE round_num = ?",
        (round_num,)
    )
    rows = cur.fetchall()
    if own_conn:
        conn.close()

    votes = {}
    for pid, url, label in rows:
        weight = trust_scores[pid] if (trust_scores and pid in trust_scores) else 1.0
        if url not in votes:
            votes[url] = {0: 0.0, 1: 0.0}
        votes[url][label] += weight

    return {url: (1 if v[1] >= v[0] else 0) for url, v in votes.items()}


def measure_accuracy(round_num, ground_truth, trust_scores=None, conn=None):
    consensus = get_consensus(round_num, trust_scores, conn=conn)

    tp = fp = tn = fn = 0
    for url, pred in consensus.items():
        true = ground_truth.get(url, -1)
        if true == -1:
            continue
        if pred == 1 and true == 1:   tp += 1
        elif pred == 1 and true == 0: fp += 1
        elif pred == 0 and true == 0: tn += 1
        elif pred == 0 and true == 1: fn += 1

    total     = tp + fp + tn + fn
    accuracy  = (tp + tn) / total           if total       > 0 else 0.0
    precision = tp / (tp + fp)              if (tp + fp)   > 0 else 0.0
    recall    = tp / (tp + fn)              if (tp + fn)   > 0 else 0.0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) > 0 else 0.0)

    return {
        "accuracy":  round(accuracy,  4),
        "precision": round(precision, 4),
        "recall":    round(recall,    4),
        "f1":        round(f1,        4),
    }


def log_accuracy(round_num, metrics, condition, conn=None, commit=True):
    own_conn = conn is None
    if own_conn:
        conn = get_connection()
    cur  = conn.cursor()
    cur.execute(
        "INSERT INTO accuracy_log (round_num, condition, accuracy, precision, recall, f1) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (round_num, condition,
         metrics["accuracy"], metrics["precision"],
         metrics["recall"],   metrics["f1"]),
    )
    if commit:
        conn.commit()
    if own_conn:
        conn.close()