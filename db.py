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
CREATE TABLE IF NOT EXISTS alert_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  keywords TEXT NOT NULL DEFAULT '', regex TEXT NOT NULL DEFAULT '',
  severity INTEGER NOT NULL DEFAULT 7,          -- 只匹配 severity <= 此值的日志
  host TEXT NOT NULL DEFAULT '', program TEXT NOT NULL DEFAULT '',
  threshold INTEGER NOT NULL DEFAULT 1,          -- 窗口内命中次数达到此值才告警
  window_seconds INTEGER NOT NULL DEFAULT 300,
  silence_seconds INTEGER NOT NULL DEFAULT 1800, -- 同规则同主机静默期
  created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS alert_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id INTEGER, rule_name TEXT, ts INTEGER NOT NULL,
  host TEXT, source_ip TEXT, hit_count INTEGER, window_seconds INTEGER,
  sample_message TEXT, send_status TEXT, send_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_alert_events_ts ON alert_events(ts);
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
        c.execute("DELETE FROM alert_events WHERE ts < ?", (int(time.time()) - days * 86400,))
    if max_rows > 0:
        c.execute("DELETE FROM logs WHERE id <= (SELECT MAX(id) FROM logs) - ?", (max_rows,))
    c.commit()

RULE_FIELDS = ("name", "enabled", "keywords", "regex", "severity", "host", "program",
               "threshold", "window_seconds", "silence_seconds")

def list_alert_rules(enabled_only=False):
    sql = "SELECT * FROM alert_rules" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY id"
    return [dict(r) for r in conn().execute(sql)]

def get_alert_rule(rule_id):
    r = conn().execute("SELECT * FROM alert_rules WHERE id=?", (rule_id,)).fetchone()
    return dict(r) if r else None

def create_alert_rule(d):
    now = int(time.time())
    cols = ", ".join(RULE_FIELDS)
    cur = conn().execute(
        f"INSERT INTO alert_rules({cols}, created_at, updated_at) VALUES({','.join('?' * len(RULE_FIELDS))}, ?, ?)",
        [d[k] for k in RULE_FIELDS] + [now, now])
    conn().commit()
    return get_alert_rule(cur.lastrowid)

def update_alert_rule(rule_id, d):
    sets = ", ".join(f"{k}=?" for k in RULE_FIELDS)
    cur = conn().execute(f"UPDATE alert_rules SET {sets}, updated_at=? WHERE id=?",
                         [d[k] for k in RULE_FIELDS] + [int(time.time()), rule_id])
    conn().commit()
    return get_alert_rule(rule_id) if cur.rowcount else None

def delete_alert_rule(rule_id):
    cur = conn().execute("DELETE FROM alert_rules WHERE id=?", (rule_id,))
    conn().commit()
    return cur.rowcount > 0

def insert_alert_event(ev, send_status, send_error):
    conn().execute(
        "INSERT INTO alert_events(rule_id, rule_name, ts, host, source_ip, hit_count,"
        " window_seconds, sample_message, send_status, send_error) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (ev["rule_id"], ev["rule_name"], ev["ts"], ev["host"], ev["source_ip"],
         ev["hit_count"], ev["window_seconds"], ev["sample_message"], send_status, send_error or ""))
    conn().commit()

def list_alert_events(limit=50):
    rows = conn().execute("SELECT * FROM alert_events ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in rows]
