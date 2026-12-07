import sqlite3
from datetime import datetime

DB_NAME = "history.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT,
            status TEXT,
            risk INTEGER,
            scan_time TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_scan(scan_type, result):
    conn = sqlite3.connect(DB_NAME)
    conn.execute(
        "INSERT INTO scans (scan_type, status, risk, scan_time) VALUES (?, ?, ?, ?)",
        (
            scan_type,
            result["status"],
            result["risk"],
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
    )
    conn.commit()
    conn.close()

def get_history():
    conn = sqlite3.connect(DB_NAME)
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC"
    ).fetchall()
    conn.close()
    return rows

def get_stats():
    conn = sqlite3.connect(DB_NAME)

    total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    suspicious = conn.execute("SELECT COUNT(*) FROM scans WHERE status = 'Suspicious'").fetchone()[0]
    dangerous = conn.execute("SELECT COUNT(*) FROM scans WHERE status = 'Dangerous'").fetchone()[0]
    low_risk = conn.execute("SELECT COUNT(*) FROM scans WHERE status = 'Low Risk'").fetchone()[0]

    conn.close()

    return {
        "total": total,
        "suspicious": suspicious,
        "dangerous": dangerous,
        "low_risk": low_risk
    }
