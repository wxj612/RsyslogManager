"""告警规则引擎 + 飞书自定义机器人发送。

匹配在 receiver.writer 入库后调用：只做内存匹配和计数，命中后把发送任务
丢进独立线程队列，飞书请求慢或失败都不会阻塞日志接收。
窗口计数和静默状态保存在内存中，服务重启后清零。
"""
import base64, collections, hashlib, hmac, json, queue, re, threading, time
import urllib.request, urllib.error
import db

SEV = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]


def feishu_sign(timestamp, secret):
    # 飞书签名: key = timestamp + "\n" + secret, HMAC-SHA256 后 base64
    key = "{}\n{}".format(timestamp, secret).encode("utf-8")
    digest = hmac.new(key, b"", hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def send_feishu(webhook, secret, text, timeout=5):
    """发送一条飞书 text 消息，返回 (ok, error)。不抛异常。"""
    if not webhook:
        return False, "未配置飞书 Webhook"
    payload = {"msg_type": "text", "content": {"text": text}}
    if secret:
        ts = str(int(time.time()))
        payload["timestamp"] = ts
        payload["sign"] = feishu_sign(ts, secret)
    req = urllib.request.Request(
        webhook,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return False, "HTTP {}: {}".format(e.code, e.read().decode("utf-8", "replace")[:200])
    except Exception as e:
        return False, str(e)
    try:
        data = json.loads(body)
    except ValueError:
        return False, "飞书返回非 JSON: {}".format(body[:200])
    code = data.get("code", data.get("StatusCode"))
    if code == 0:
        return True, ""
    return False, "飞书返回 code={}: {}".format(
        code, data.get("msg") or data.get("StatusMessage") or body[:200])


def _row_dict(row):
    if isinstance(row, dict):
        return row
    ts, host, ip, facility, severity, prog, msg, proto = row
    return {"ts": ts, "host": host, "source_ip": ip, "facility": facility,
            "severity": severity, "program": prog, "message": msg, "proto": proto}


def match_rule(rule, row):
    """单条日志是否命中规则。row 为 receiver.parse 的元组或同名字段 dict。"""
    r = _row_dict(row)
    if r["severity"] > rule.get("severity", 7):
        return False
    host_filter = (rule.get("host") or "").strip()
    if host_filter and host_filter not in (r["host"], r["source_ip"]):
        return False
    prog_filter = (rule.get("program") or "").strip()
    if prog_filter and prog_filter != r["program"]:
        return False
    haystack = "{} {}".format(r["program"], r["message"]).lower()
    for kw in (rule.get("keywords") or "").split():
        if kw.lower() not in haystack:
            return False
    pattern = rule.get("_regex_compiled")
    if pattern is None and rule.get("regex"):
        try:
            pattern = re.compile(rule["regex"], re.I)
        except re.error:
            return False
    if pattern is not None and not pattern.search(r["message"]):
        return False
    return True


class AlertEngine:
    """规则缓存 + 窗口计数 + 静默期。process() 返回本次触发的告警列表。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._rules = []
        self._hits = collections.defaultdict(collections.deque)
        self._silenced_until = {}

    def reload(self, rules=None):
        if rules is None:
            rules = db.list_alert_rules(enabled_only=True)
        compiled = []
        for rule in rules:
            rule = dict(rule)
            rule["_regex_compiled"] = None
            if rule.get("regex"):
                try:
                    rule["_regex_compiled"] = re.compile(rule["regex"], re.I)
                except re.error:
                    continue
            compiled.append(rule)
        with self._lock:
            self._rules = compiled
            valid = {r["id"] for r in compiled}
            self._hits = collections.defaultdict(
                collections.deque,
                {k: v for k, v in self._hits.items() if k[0] in valid})
            self._silenced_until = {k: v for k, v in self._silenced_until.items()
                                    if k[0] in valid}

    def process(self, row, now=None):
        r = _row_dict(row)
        now = r["ts"] if now is None else now
        triggered = []
        with self._lock:
            rules = list(self._rules)
        for rule in rules:
            if not match_rule(rule, r):
                continue
            key = (rule["id"], r["host"] or r["source_ip"])
            with self._lock:
                if now < self._silenced_until.get(key, 0):
                    continue
                hits = self._hits[key]
                window = max(1, int(rule.get("window_seconds") or 300))
                while hits and hits[0] <= now - window:
                    hits.popleft()
                hits.append(now)
                threshold = max(1, int(rule.get("threshold") or 1))
                if len(hits) < threshold:
                    continue
                hit_count = len(hits)
                hits.clear()
                silence = max(0, int(rule.get("silence_seconds") or 0))
                if silence:
                    self._silenced_until[key] = now + silence
            triggered.append({
                "rule_id": rule["id"], "rule_name": rule["name"], "ts": now,
                "host": r["host"], "source_ip": r["source_ip"],
                "hit_count": hit_count, "window_seconds": window,
                "severity": r["severity"], "program": r["program"],
                "sample_message": r["message"],
            })
        return triggered


engine = AlertEngine()
_send_q = queue.Queue(maxsize=10000)
_sender_started = False
_sender_lock = threading.Lock()


def reload_rules():
    engine.reload()


def format_alert_text(ev):
    when = time.strftime("%F %T", time.localtime(ev["ts"]))
    sample = (ev["sample_message"] or "")[:500]
    sev = SEV[ev["severity"]] if 0 <= ev["severity"] < len(SEV) else str(ev["severity"])
    lines = [
        "【Syslog 告警】{}".format(ev["rule_name"]),
        "主机: {} ({})".format(ev["host"], ev["source_ip"]),
        "命中: {} 秒内 {} 次".format(ev["window_seconds"], ev["hit_count"]),
        "级别: {}".format(sev) + ("  程序: {}".format(ev["program"]) if ev.get("program") else ""),
        "时间: {}".format(when),
        "最新日志: {}".format(sample),
    ]
    return "\n".join(lines)


def _deliver(ev):
    webhook = db.get_setting("feishu_webhook", "") or ""
    secret = db.get_setting("feishu_secret", "") or ""
    if not webhook:
        status, error = "skipped", "未配置飞书 Webhook"
    else:
        ok, error = send_feishu(webhook, secret, format_alert_text(ev))
        status = "sent" if ok else "failed"
    try:
        db.insert_alert_event(ev, status, error)
    except Exception as e:
        print("[alert] 告警事件落库失败: {}".format(e), flush=True)
    if status != "sent":
        print("[alert] 规则「{}」告警发送{}: {}".format(ev["rule_name"], status, error), flush=True)


def _sender_loop():
    while True:
        ev = _send_q.get()
        try:
            _deliver(ev)
        except Exception as e:
            print("[alert] 告警发送异常: {}".format(e), flush=True)
        finally:
            _send_q.task_done()


def start_sender():
    global _sender_started
    with _sender_lock:
        if _sender_started:
            return
        _sender_started = True
    threading.Thread(target=_sender_loop, daemon=True, name="alert-sender").start()


def process_batch(rows):
    """writer 入库后调用。匹配同步做（纯内存），发送异步丢队列。"""
    start_sender()
    for row in rows:
        try:
            for ev in engine.process(row):
                try:
                    _send_q.put_nowait(ev)
                except queue.Full:
                    print("[alert] 发送队列已满，丢弃一条告警", flush=True)
        except Exception as e:
            print("[alert] 规则匹配异常: {}".format(e), flush=True)
