import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.environ.get("DATABASE_URL", "history.db")

@contextmanager
def get_db_connection():
    """Provides a thread-safe connection context manager for SQLite database interactions."""
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise e
    finally:
        conn.close()

def init_db():
    """Initializes schema optimizations and execution indexes, resetting mismatched old structures."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # Guard: Reset database dynamically if the column 'is_phishing' is missing
        try:
            cursor.execute("SELECT is_phishing FROM scans LIMIT 1")
        except sqlite3.OperationalError:
            print("[*] Outdated database schema detected. Performing migration reset...")
            cursor.execute("DROP TABLE IF EXISTS scans")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                is_phishing INTEGER NOT NULL,
                domain_age TEXT,
                risk_score INTEGER NOT NULL,
                threat_level TEXT NOT NULL,
                scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_is_phishing ON scans(is_phishing)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_id_desc ON scans(id DESC)")

def save_scan(url, prediction, domain_age, risk_score, threat_level):
    """Persists a new URL threat scan record to historical logs."""
    is_phishing = 1 if "Phishing" in str(prediction) else 0
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO scans (url, is_phishing, domain_age, risk_score, threat_level)
            VALUES (?, ?, ?, ?, ?)
        """, (url, is_phishing, str(domain_age), risk_score, threat_level))

def get_history(limit=5):
    """Retrieves the most recent search history rows formatted for template injection."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT url, is_phishing, risk_score, scan_time
            FROM scans
            ORDER BY id DESC LIMIT ?
        """, (limit,))
        history = []
        for row in cursor.fetchall():
            pred_text = "⚠️ Phishing Website" if row["is_phishing"] == 1 else "✅ Legitimate Website"
            history.append((row["url"], pred_text, row["risk_score"], row["scan_time"]))
        return history

def get_stats():
    """Aggregates historical metadata records in a single pass to insulate system performance."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT 
                COUNT(*) as total,
                SUM(CASE WHEN is_phishing = 1 THEN 1 ELSE 0 END) as phishing,
                SUM(CASE WHEN is_phishing = 0 THEN 1 ELSE 0 END) as legit,
                AVG(risk_score) as avg_risk
            FROM scans
        """)
        row = cursor.fetchone()
        
        # Safely extract values to pass dictionary mapping checks cleanly
        total = row["total"] or 0
        phishing = row["phishing"] or 0
        legit = row["legit"] or 0
        avg_risk = row["avg_risk"] or 0.0

        return {
            "total_scans": total,
            "phishing_count": phishing,
            "legit_count": legit,
            "avg_risk": round(avg_risk, 2)
        }