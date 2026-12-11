import sqlite3, threading, os, time, hashlib, collections

DB_PATH = os.environ.get("SYSLOG_DB", os.path.join(os.path.dirname(__file__), "data", "syslog.db"))
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,          -- received time (epoch seconds)
  host TEXT, source_ip TEXT, facility INTEGER, severity INTEGER,
  program TEXT, message TEXT, proto TEXT,
  repeat_count INTEGER NOT NULL DEFAULT 1,  -- 聚合窗口内重复次数
  first_ts INTEGER,                          -- 首次出现时间
  msg_hash TEXT                              -- host/program/message 等聚合键的哈希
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
CREATE TABLE IF NOT EXISTS ai_reports(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL, finished_at INTEGER,
  start_ts INTEGER NOT NULL, end_ts INTEGER NOT NULL,
  trigger TEXT NOT NULL DEFAULT 'manual',   -- manual / schedule
  model TEXT, status TEXT NOT NULL DEFAULT 'running',  -- running/done/failed
  summary TEXT,                              -- 本地聚类摘要 JSON
  result TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS idx_ai_reports_created ON ai_reports(created_at);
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
    c = conn()
    c.executescript(SCHEMA)
    # 旧库迁移：补聚合列（新库 SCHEMA 已含）
    cols = {r[1] for r in c.execute("PRAGMA table_info(logs)")}
    for name, ddl in (("repeat_count", "INTEGER NOT NULL DEFAULT 1"),
                      ("first_ts", "INTEGER"), ("msg_hash", "TEXT")):
        if name not in cols:
            c.execute(f"ALTER TABLE logs ADD COLUMN {name} {ddl}")
    c.execute("UPDATE logs SET first_ts=ts WHERE first_ts IS NULL")
    c.execute("CREATE INDEX IF NOT EXISTS idx_logs_agg ON logs(msg_hash, ts)")
    c.commit()

def get_setting(key, default=None):
    r = conn().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default

def set_setting(key, value):
    conn().execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    conn().commit()

def _msg_hash(row):
    ts, host, ip, facility, severity, prog, msg, proto = row
    key = "\x1f".join(str(x) for x in (host, ip, facility, severity, prog, msg))
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()

def insert_many(rows):
    """入库并做重复聚合。

    相同 host+source_ip+facility+severity+program+message 的日志，若在
    repeat_window_seconds（默认 3600，0=关闭）内再次出现，只更新已有行的
    repeat_count 并把 ts 刷新为最近一次时间，first_ts 保留首次时间。
    注意：告警引擎在 receiver.writer 里按每条原始日志独立匹配计数，
    聚合只影响存储/展示，不丢告警计数。
    """
    if not rows:
        return
    try:
        window = int(get_setting("repeat_window_seconds", "3600"))
    except (TypeError, ValueError):
        window = 3600
    # 先把本批内完全相同的行合并计数
    grouped = {}
    order = []
    for row in rows:
        h = _msg_hash(row)
        if h in grouped:
            g = grouped[h]
            g[0] = min(g[0], row[0]); g[1] = max(g[1], row[0]); g[2] += 1
        else:
            grouped[h] = [row[0], row[0], 1, row]
            order.append(h)
    c = conn()
    for h in order:
        first_ts, last_ts, count, row = grouped[h]
        ts, host, ip, facility, severity, prog, msg, proto = row
        existing = None
        if window > 0:
            existing = c.execute(
                "SELECT id FROM logs WHERE msg_hash=? AND ts>=? ORDER BY ts DESC LIMIT 1",
                (h, last_ts - window)).fetchone()
        if existing:
            c.execute("UPDATE logs SET repeat_count=repeat_count+?, ts=?, proto=? WHERE id=?",
                      (count, last_ts, proto, existing["id"]))
        else:
            c.execute(
                "INSERT INTO logs(ts,host,source_ip,facility,severity,program,message,proto,"
                "repeat_count,first_ts,msg_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (last_ts, host, ip, facility, severity, prog, msg, proto,
                 count, first_ts, h))
    c.commit()

def cleanup():
    days = int(get_setting("retention_days", "30"))
    max_rows = int(get_setting("max_rows", "1000000"))
    c = conn()
    if days > 0:
        c.execute("DELETE FROM logs WHERE ts < ?", (int(time.time()) - days * 86400,))
        c.execute("DELETE FROM alert_events WHERE ts < ?", (int(time.time()) - days * 86400,))
        c.execute("DELETE FROM ai_reports WHERE created_at < ?", (int(time.time()) - days * 86400,))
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


# ---- AI 分析报告 ----
def create_ai_report(start_ts, end_ts, trigger, model):
    cur = conn().execute(
        "INSERT INTO ai_reports(created_at,start_ts,end_ts,trigger,model,status)"
        " VALUES(?,?,?,?,?,'running')",
        (int(time.time()), start_ts, end_ts, trigger, model))
    conn().commit()
    return cur.lastrowid

def finish_ai_report(report_id, status, summary=None, result=None, error=None):
    conn().execute(
        "UPDATE ai_reports SET status=?, summary=?, result=?, error=?, finished_at=? WHERE id=?",
        (status, summary, result, error, int(time.time()), report_id))
    conn().commit()

def list_ai_reports(limit=50):
    rows = conn().execute("SELECT * FROM ai_reports ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in rows]

def get_ai_report(report_id):
    r = conn().execute("SELECT * FROM ai_reports WHERE id=?", (report_id,)).fetchone()
    return dict(r) if r else None
