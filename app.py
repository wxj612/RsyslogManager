import os, io, csv, re, time, secrets, functools
from flask import Flask, request, jsonify, session, redirect, render_template, Response
from werkzeug.security import generate_password_hash, check_password_hash
import db, receiver, alerting, ai

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
SEV = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
FAC = ["kern","user","mail","daemon","auth","syslog","lpr","news","uucp","cron","authpriv","ftp","ntp","audit","alert","clock","local0","local1","local2","local3","local4","local5","local6","local7"]

def init_app():
    db.init()
    key = db.get_setting("secret_key")
    if not key:
        key = secrets.token_hex(32); db.set_setting("secret_key", key)
    app.secret_key = key
    if not db.get_setting("admin_hash"):
        pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(9)
        db.set_setting("admin_hash", generate_password_hash(pw))
        print(f"\n*** 初始管理员账号: admin  密码: {pw}  (请登录后在设置中修改) ***\n", flush=True)
    alerting.reload_rules()
    alerting.start_sender()
    ai.start_scheduler()
    receiver.start(os.environ.get("SYSLOG_BIND", "0.0.0.0"),
                   int(os.environ.get("SYSLOG_UDP_PORT", 5514)),
                   int(os.environ.get("SYSLOG_TCP_PORT", 5514)))

def login_required(f):
    @functools.wraps(f)
    def w(*a, **k):
        if not session.get("u"):
            if request.path.startswith("/api/"):
                return jsonify(error="unauthorized"), 401
            return redirect("/login")
        return f(*a, **k)
    return w

@app.route("/login", methods=["GET", "POST"])
def login():
    err = None
    if request.method == "POST":
        if request.form.get("username") == "admin" and check_password_hash(db.get_setting("admin_hash"), request.form.get("password", "")):
            session["u"] = "admin"; return redirect("/")
        err = "用户名或密码错误"; time.sleep(1)
    return render_template("login.html", err=err)

@app.route("/logout")
def logout():
    session.clear(); return redirect("/login")

@app.route("/")
@login_required
def index():
    return render_template("index.html")

def build_where(a):
    w, p = [], []
    if a.get("q"):
        for term in a["q"].split():
            w.append("(message LIKE ? OR program LIKE ?)"); p += [f"%{term}%"] * 2
    if a.get("host"): w.append("(host=? OR source_ip=?)"); p += [a["host"]] * 2
    if a.get("program"): w.append("program=?"); p.append(a["program"])
    if a.get("severity") not in (None, ""): w.append("severity<=?"); p.append(int(a["severity"]))
    if a.get("facility") not in (None, ""): w.append("facility=?"); p.append(int(a["facility"]))
    if a.get("from"): w.append("ts>=?"); p.append(int(a["from"]))
    if a.get("to"): w.append("ts<=?"); p.append(int(a["to"]))
    return (" WHERE " + " AND ".join(w)) if w else "", p

def fmt(r):
    d = dict(r); d.pop("msg_hash", None); d["sev"] = SEV[d["severity"]]; d["fac"] = FAC[d["facility"]] if d["facility"] < len(FAC) else str(d["facility"]); return d

@app.route("/api/logs")
@login_required
def logs():
    a = request.args
    where, p = build_where(a)
    limit = min(int(a.get("limit", 100)), 1000)
    if a.get("after_id"):  # live tail
        where += (" AND" if where else " WHERE") + " id>?"; p.append(int(a["after_id"]))
        rows = db.conn().execute(f"SELECT * FROM logs{where} ORDER BY id DESC LIMIT ?", p + [limit]).fetchall()
        return jsonify(rows=[fmt(r) for r in rows])
    offset = int(a.get("offset", 0))
    total = db.conn().execute(f"SELECT COUNT(*) c FROM logs{where}", p).fetchone()["c"]
    rows = db.conn().execute(f"SELECT * FROM logs{where} ORDER BY id DESC LIMIT ? OFFSET ?", p + [limit, offset]).fetchall()
    return jsonify(total=total, rows=[fmt(r) for r in rows])

@app.route("/api/export")
@login_required
def export():
    where, p = build_where(request.args)
    rows = db.conn().execute(f"SELECT * FROM logs{where} ORDER BY id DESC LIMIT 100000", p).fetchall()
    def gen():
        o = io.StringIO(); w = csv.writer(o)
        w.writerow(["time", "first_time", "host", "source_ip", "facility", "severity", "program", "repeat_count", "message"])
        yield o.getvalue()
        for r in rows:
            r = fmt(r); o.seek(0); o.truncate()
            w.writerow([time.strftime("%F %T", time.localtime(r["ts"])), time.strftime("%F %T", time.localtime(r.get("first_ts") or r["ts"])), r["host"], r["source_ip"], r["fac"], r["sev"], r["program"], r.get("repeat_count", 1), r["message"]])
            yield o.getvalue()
    return Response(gen(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=syslog.csv"})

@app.route("/api/meta")
@login_required
def meta():
    c = db.conn()
    return jsonify(hosts=[r[0] for r in c.execute("SELECT DISTINCT host FROM logs ORDER BY host LIMIT 500")],
                   programs=[r[0] for r in c.execute("SELECT DISTINCT program FROM logs WHERE program!='' ORDER BY program LIMIT 500")],
                   severities=SEV, facilities=FAC)

@app.route("/api/stats")
@login_required
def stats():
    c = db.conn(); now = int(time.time()); since = now - 24 * 3600
    hourly = {r["h"]: r["c"] for r in c.execute("SELECT ts/3600 h, SUM(repeat_count) c FROM logs WHERE ts>=? GROUP BY h", (since,))}
    cur = now // 3600
    series = [{"t": (h) * 3600, "c": hourly.get(h, 0)} for h in range(cur - 23, cur + 1)]
    sev = [{"name": SEV[r["severity"]], "c": r["c"]} for r in c.execute("SELECT severity, SUM(repeat_count) c FROM logs WHERE ts>=? GROUP BY severity ORDER BY severity", (since,))]
    top = [{"name": r["host"], "c": r["c"]} for r in c.execute("SELECT host, SUM(repeat_count) c FROM logs WHERE ts>=? GROUP BY host ORDER BY c DESC LIMIT 10", (since,))]
    total = c.execute("SELECT COALESCE(SUM(repeat_count),0) c FROM logs").fetchone()["c"]
    last_min = c.execute("SELECT COALESCE(SUM(repeat_count),0) c FROM logs WHERE ts>=?", (now - 60,)).fetchone()["c"]
    size = os.path.getsize(db.DB_PATH) if os.path.exists(db.DB_PATH) else 0
    return jsonify(series=series, severity=sev, top_hosts=top, total=total, last_min=last_min, db_size=size,
                   receiver={k: v for k, v in receiver.STATS.items()}, queue=receiver.Q.qsize())

@app.route("/api/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        d = request.get_json(force=True)
        for k in ("retention_days", "max_rows", "repeat_window_seconds"):
            if k in d: db.set_setting(k, max(0, int(d[k])))
        if d.get("new_password"):
            if not check_password_hash(db.get_setting("admin_hash"), d.get("old_password", "")):
                return jsonify(error="旧密码错误"), 400
            if len(d["new_password"]) < 6: return jsonify(error="新密码至少6位"), 400
            db.set_setting("admin_hash", generate_password_hash(d["new_password"]))
        return jsonify(ok=True)
    return jsonify(retention_days=int(db.get_setting("retention_days", 30)), max_rows=int(db.get_setting("max_rows", 1000000)), repeat_window_seconds=int(db.get_setting("repeat_window_seconds", 3600)))

@app.route("/api/purge", methods=["POST"])
@login_required
def purge():
    where, p = build_where(request.get_json(force=True) or {})
    c = db.conn(); n = c.execute(f"DELETE FROM logs{where}", p).rowcount; c.commit()
    return jsonify(deleted=n)

@app.route("/api/test", methods=["POST"])
@login_required
def test():
    receiver.enqueue("<14>test-web: 这是一条来自 Web 管理页面的测试日志".encode(), "127.0.0.1", "udp")
    return jsonify(ok=True)

# ---- 告警规则 + 飞书 ----
def _validate_rule(d):
    name = str(d.get("name") or "").strip()
    if not name:
        return None, "规则名称不能为空"
    regex = str(d.get("regex") or "").strip()
    if regex:
        try:
            re.compile(regex)
        except re.error as e:
            return None, f"正则不合法: {e}"
    try:
        severity = int(d.get("severity", 7))
        threshold = int(d.get("threshold", 1))
        window = int(d.get("window_seconds", 300))
        silence = int(d.get("silence_seconds", 1800))
    except (TypeError, ValueError):
        return None, "级别/阈值/窗口/静默期必须是数字"
    if not 0 <= severity <= 7:
        return None, "严重级别须在 0-7 之间"
    if threshold < 1 or window < 1 or silence < 0:
        return None, "阈值和窗口须 >=1，静默期须 >=0"
    return {
        "name": name, "enabled": 1 if d.get("enabled", True) else 0,
        "keywords": str(d.get("keywords") or "").strip(), "regex": regex,
        "severity": severity, "host": str(d.get("host") or "").strip(),
        "program": str(d.get("program") or "").strip(),
        "threshold": threshold, "window_seconds": window, "silence_seconds": silence,
    }, None

@app.route("/api/alerts/rules", methods=["GET", "POST"])
@login_required
def alert_rules():
    if request.method == "POST":
        rule, err = _validate_rule(request.get_json(force=True) or {})
        if err:
            return jsonify(error=err), 400
        created = db.create_alert_rule(rule)
        alerting.reload_rules()
        return jsonify(rule=created), 201
    return jsonify(rules=db.list_alert_rules())

@app.route("/api/alerts/rules/<int:rule_id>", methods=["PUT", "DELETE"])
@login_required
def alert_rule_item(rule_id):
    if request.method == "DELETE":
        if not db.delete_alert_rule(rule_id):
            return jsonify(error="规则不存在"), 404
        alerting.reload_rules()
        return jsonify(ok=True)
    rule, err = _validate_rule(request.get_json(force=True) or {})
    if err:
        return jsonify(error=err), 400
    updated = db.update_alert_rule(rule_id, rule)
    if not updated:
        return jsonify(error="规则不存在"), 404
    alerting.reload_rules()
    return jsonify(rule=updated)

@app.route("/api/alerts/rules/<int:rule_id>/toggle", methods=["POST"])
@login_required
def alert_rule_toggle(rule_id):
    existing = db.get_alert_rule(rule_id)
    if not existing:
        return jsonify(error="规则不存在"), 404
    d = request.get_json(force=True) or {}
    existing["enabled"] = 1 if d.get("enabled", not existing["enabled"]) else 0
    rule = {k: existing[k] for k in db.RULE_FIELDS}
    updated = db.update_alert_rule(rule_id, rule)
    alerting.reload_rules()
    return jsonify(rule=updated)

@app.route("/api/alerts/events")
@login_required
def alert_events():
    limit = min(int(request.args.get("limit", 50)), 500)
    return jsonify(events=db.list_alert_events(limit))

@app.route("/api/alerts/config", methods=["GET", "POST"])
@login_required
def alert_config():
    if request.method == "POST":
        d = request.get_json(force=True) or {}
        if "feishu_webhook" in d:
            webhook = str(d["feishu_webhook"] or "").strip()
            if webhook and not webhook.startswith(("https://", "http://")):
                return jsonify(error="Webhook 须以 https:// 开头"), 400
            db.set_setting("feishu_webhook", webhook)
        if d.get("clear_secret"):
            db.set_setting("feishu_secret", "")
        elif d.get("feishu_secret"):
            db.set_setting("feishu_secret", str(d["feishu_secret"]).strip())
        return jsonify(ok=True)
    return jsonify(feishu_webhook=db.get_setting("feishu_webhook", "") or "",
                   feishu_secret_set=bool(db.get_setting("feishu_secret", "")))

@app.route("/api/alerts/test", methods=["POST"])
@login_required
def alert_test():
    d = request.get_json(silent=True) or {}
    webhook = str(d.get("feishu_webhook") or "").strip() or (db.get_setting("feishu_webhook", "") or "")
    secret = str(d.get("feishu_secret") or "").strip() or (db.get_setting("feishu_secret", "") or "")
    if not webhook:
        return jsonify(error="未配置飞书 Webhook"), 400
    text = ("【Syslog 告警】测试消息\n这是一条来自 Syslog 管理界面的飞书测试告警，"
            "收到说明 Webhook 配置正确。\n时间: " + time.strftime("%F %T"))
    ok, err = alerting.send_feishu(webhook, secret, text)
    if not ok:
        return jsonify(error=err), 502
    return jsonify(ok=True)


# ---- AI 日志分析 ----
@app.route("/api/ai/config", methods=["GET", "POST"])
@login_required
def ai_config():
    if request.method == "POST":
        try:
            return jsonify(config=ai.save_config(request.get_json(force=True) or {}))
        except ai.AIError as e:
            return jsonify(error=str(e)), 400
    return jsonify(config=ai.get_config())

@app.route("/api/ai/analyze", methods=["POST"])
@login_required
def ai_analyze():
    d = request.get_json(force=True) or {}
    now = int(time.time())
    rng = str(d.get("range") or "24h")
    try:
        if rng == "1h":
            start, end = now - 3600, now
        elif rng == "24h":
            start, end = now - 24 * 3600, now
        elif rng == "custom":
            start, end = int(d["from"]), int(d["to"])
        else:
            return jsonify(error="range 须为 1h/24h/custom"), 400
        report_id = ai.start_analysis(start, end, trigger="manual",
                                      push_feishu=bool(d.get("push_feishu")))
    except ai.AIError as e:
        return jsonify(error=str(e)), 400
    except (KeyError, TypeError, ValueError):
        return jsonify(error="自定义范围须提供 from/to 时间戳"), 400
    return jsonify(report_id=report_id, status="running"), 202

@app.route("/api/ai/reports")
@login_required
def ai_reports():
    limit = min(int(request.args.get("limit", 50)), 200)
    return jsonify(reports=db.list_ai_reports(limit))

init_app()
if __name__ == "__main__":
    app.run(host=os.environ.get("WEB_HOST", "0.0.0.0"), port=int(os.environ.get("WEB_PORT", 8080)), threaded=True)
