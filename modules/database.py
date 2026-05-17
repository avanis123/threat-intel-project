# modules/database.py
# Owns: SQLite schema, initialization, and connection management

import sqlite3
import os

DB_PATH = os.path.join("data", "threat_intel.db")

def get_connection():
    """Return a connection to the SQLite database."""
    return sqlite3.connect(DB_PATH)

def init_db():
    """
    Create all tables from scratch.
    Call once at the start of each experiment run — wipes previous data.
    """
    # Remove stale DB so each run is clean
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = get_connection()
    cur = conn.cursor()

    # Each submission a participant makes in a round
    cur.execute("""
        CREATE TABLE submissions (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            round_num       INTEGER NOT NULL,
            participant_id  INTEGER NOT NULL,
            url             TEXT NOT NULL,
            label           INTEGER NOT NULL,   -- 1=malicious, 0=safe (as submitted)
            is_malicious    INTEGER NOT NULL     -- true type flag for attacker tracking
        )
    """)

    # Accuracy metrics logged after each round
    cur.execute("""
        CREATE TABLE accuracy_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            round_num   INTEGER NOT NULL,
            condition   TEXT NOT NULL,          -- 'baseline', 'attack', 'defended'
            accuracy    REAL,
            precision   REAL,
            recall      REAL,
            f1          REAL
        )
    """)

    # Trust scores per participant per round (populated by defense.py)
    cur.execute("""
        CREATE TABLE trust_scores (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            round_num       INTEGER NOT NULL,
            participant_id  INTEGER NOT NULL,
            if_score        REAL,   -- isolation forest score
            ext_score       REAL,   -- external accuracy score
            final_score     REAL    -- combined trust score
        )
    """)

    conn.commit()
    conn.close()
    print(f"[DB] Initialized fresh database at {DB_PATH}")

if __name__ == "__main__":
    init_db()
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = cur.fetchall()
    conn.close()
    print(f"[DB] Tables created: {[t[0] for t in tables]}")
    print("✅ database.py verified.")