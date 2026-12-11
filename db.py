import sqlite3, threading, os, time

DB_PATH = os.environ.get("SYSLOG_DB", os.path.join(os.path.dirname(__file__), "data", "syslog.db"))
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,          -- received time (epoch seconds)
  host TEXT, source_ip TEXT, facility INTEGER, severity INTEGER,
  program TEXT, message TEXT, proto TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS idx_logs_host ON logs(host);
CREATE INDEX IF NOT EXISTS idx_logs_sev ON logs(severity);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
"""

def conn():
    c = getattr(_local, "c", None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        _local.c = c
    return c

def init():
    conn().executescript(SCHEMA)
    conn().commit()

def get_setting(key, default=None):
    r = conn().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default

def set_setting(key, value):
    conn().execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    conn().commit()

def insert_many(rows):
    c = conn()
    c.executemany("INSERT INTO logs(ts,host,source_ip,facility,severity,program,message,proto) VALUES(?,?,?,?,?,?,?,?)", rows)
    c.commit()

def cleanup():
    days = int(get_setting("retention_days", "30"))
    max_rows = int(get_setting("max_rows", "1000000"))
    c = conn()
    if days > 0:
        c.execute("DELETE FROM logs WHERE ts < ?", (int(time.time()) - days * 86400,))
    if max_rows > 0:
        c.execute("DELETE FROM logs WHERE id <= (SELECT MAX(id) FROM logs) - ?", (max_rows,))
    c.commit()
