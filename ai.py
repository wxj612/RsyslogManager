"""AI 日志分析：本地聚类摘要 + OpenAI 兼容接口调用。

只用标准库。API Key 用 HMAC 流加密 + Encrypt-then-MAC 加密后存 settings 表，
主密钥取环境变量 AI_ENCRYPTION_KEY，未设则用数据库里的 secret_key 派生；
注意主密钥与密文同库时主要是防明文直读，生产环境建议设置 AI_ENCRYPTION_KEY
并保护好数据库文件。分析在独立线程执行，不阻塞日志接收。
"""
import base64, collections, hashlib, hmac, json, os, re, secrets, threading, time
import urllib.request, urllib.error
import db

SEV = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
MAX_ROWS = 20000
MAX_CLUSTERS = 30
_sched_started = False
_sched_lock = threading.Lock()


class AIError(Exception):
    pass


def _master_key():
    raw = os.environ.get("AI_ENCRYPTION_KEY") or db.get_setting("secret_key") or ""
    if not raw:
        raw = secrets.token_hex(32)
        db.set_setting("secret_key", raw)
    return hashlib.sha256(("rsyslog-ai-key:" + raw).encode()).digest()


def _stream(key, nonce, n):
    out = b""
    counter = 0
    while len(out) < n:
        out += hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:n]


def encrypt_key(plain):
    if not plain:
        return ""
    key = _master_key()
    nonce = secrets.token_bytes(16)
    data = plain.encode("utf-8")
    cipher = bytes(a ^ b for a, b in zip(data, _stream(key, nonce, len(data))))
    mac = hmac.new(key, b"mac" + nonce + cipher, hashlib.sha256).digest()
    return "v1:" + ":".join(base64.b64encode(x).decode() for x in (nonce, cipher, mac))


def decrypt_key(stored):
    if not stored:
        return ""
    try:
        ver, n, c, m = stored.split(":")
        if ver != "v1":
            return ""
        nonce, cipher, mac = (base64.b64decode(x) for x in (n, c, m))
    except Exception:
        return ""
    key = _master_key()
    expect = hmac.new(key, b"mac" + nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expect):
        return ""
    plain = bytes(a ^ b for a, b in zip(cipher, _stream(key, nonce, len(cipher))))
    return plain.decode("utf-8", "replace")


def _int_setting(key, default):
    try:
        return int(db.get_setting(key, str(default)))
    except (TypeError, ValueError):
        return default


def get_config(include_key=False):
    cfg = {
        "base_url": db.get_setting("ai_base_url", "https://api.openai.com/v1") or "",
        "model": db.get_setting("ai_model", "") or "",
        "timeout": max(5, min(_int_setting("ai_timeout", 120), 600)),
        "api_key_set": bool(db.get_setting("ai_api_key_enc", "")),
        "schedule_enabled": db.get_setting("ai_schedule_enabled", "0") == "1",
        "schedule_interval_hours": _int_setting("ai_schedule_interval_hours", 24),
        "schedule_range_hours": _int_setting("ai_schedule_range_hours", 24),
        "schedule_push_feishu": db.get_setting("ai_schedule_push_feishu", "1") == "1",
    }
    if include_key:
        cfg["api_key"] = decrypt_key(db.get_setting("ai_api_key_enc", "") or "")
    return cfg


def save_config(d):
    if "base_url" in d:
        url = str(d["base_url"] or "").strip()
        if url and not url.startswith(("https://", "http://")):
            raise AIError("API 地址须以 https:// 或 http:// 开头")
        db.set_setting("ai_base_url", url)
    if "model" in d:
        db.set_setting("ai_model", str(d["model"] or "").strip())
    if "timeout" in d:
        try:
            timeout = int(d["timeout"])
        except (TypeError, ValueError):
            raise AIError("超时必须是数字（秒）")
        db.set_setting("ai_timeout", max(5, min(timeout, 600)))
    if d.get("clear_key"):
        db.set_setting("ai_api_key_enc", "")
    elif d.get("api_key"):
        db.set_setting("ai_api_key_enc", encrypt_key(str(d["api_key"]).strip()))
    if "schedule_enabled" in d:
        db.set_setting("ai_schedule_enabled", "1" if d["schedule_enabled"] else "0")
    if "schedule_push_feishu" in d:
        db.set_setting("ai_schedule_push_feishu", "1" if d["schedule_push_feishu"] else "0")
    for k in ("schedule_interval_hours", "schedule_range_hours"):
        if k in d:
            try:
                v = int(d[k])
            except (TypeError, ValueError):
                raise AIError("定时分析间隔/范围必须是数字（小时）")
            if not 1 <= v <= 24 * 30:
                raise AIError("定时分析间隔/范围须在 1-720 小时之间")
            db.set_setting(k, v)
    return get_config()


def endpoint(base_url):
    url = (base_url or "").strip().rstrip("/")
    if not url:
        raise AIError("未配置 AI API 地址")
    if url.endswith("/chat/completions"):
        return url
    return url + "/chat/completions"


_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
_NUM = re.compile(r"\b\d+(?:\.\d+)?\b")
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


def normalize_message(msg):
    s = _UUID.sub("<uuid>", msg or "")
    s = _IP.sub("<ip>", s)
    s = _HEX.sub("<hex>", s)
    s = _NUM.sub("<n>", s)
    return re.sub(r"\s+", " ", s).strip()[:300]


def cluster_logs(rows):
    total = 0
    sev_dist = collections.Counter()
    host_count = collections.Counter()
    groups = {}
    for r in rows:
        n = int(r.get("repeat_count") or 1)
        total += n
        sev = int(r.get("severity", 6))
        sev_name = SEV[sev] if 0 <= sev < len(SEV) else str(sev)
        sev_dist[sev_name] += n
        host = r.get("host") or r.get("source_ip") or ""
        host_count[host] += n
        key = (r.get("program") or "", normalize_message(r.get("message")))
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "program": key[0], "pattern": key[1], "count": 0,
                "severity": sev_name, "min_severity": sev,
                "hosts": collections.Counter(),
                "sample": (r.get("message") or "")[:500],
                "first_ts": r.get("first_ts") or r.get("ts"),
                "last_ts": r.get("ts"),
            }
        g["count"] += n
        g["hosts"][host] += n
        if sev < g["min_severity"]:
            g["min_severity"] = sev
            g["severity"] = sev_name
        if r.get("ts") and (g["last_ts"] is None or r["ts"] > g["last_ts"]):
            g["last_ts"] = r["ts"]
            g["sample"] = (r.get("message") or "")[:500]
        ft = r.get("first_ts") or r.get("ts")
        if ft and (g["first_ts"] is None or ft < g["first_ts"]):
            g["first_ts"] = ft
    clusters = sorted(groups.values(), key=lambda g: (g["min_severity"], -g["count"]))[:MAX_CLUSTERS]
    for g in clusters:
        g["hosts"] = [{"host": h, "count": c} for h, c in g["hosts"].most_common(5)]
        del g["min_severity"]
    return {
        "total_logs": total,
        "aggregated_rows": len(rows),
        "severity_distribution": dict(sev_dist),
        "top_hosts": [{"host": h, "count": c} for h, c in host_count.most_common(10)],
        "clusters": clusters,
        "cluster_total": len(groups),
    }


def build_prompt(summary, start_ts, end_ts):
    fmt = lambda t: time.strftime("%F %T", time.localtime(t))
    lines = [
        "你是资深运维工程师。下面是 Syslog 服务器在 {} 至 {} 期间的日志本地聚类摘要"
        "（已按程序+消息模式归一化分组计数，IP/数字已替换为占位符）。".format(fmt(start_ts), fmt(end_ts)),
        "日志总数（计重复）: {}，聚合行数: {}，异常模式数: {}".format(
            summary["total_logs"], summary["aggregated_rows"], summary["cluster_total"]),
        "级别分布: " + json.dumps(summary["severity_distribution"], ensure_ascii=False),
        "Top 主机: " + json.dumps(summary["top_hosts"], ensure_ascii=False),
        "",
        "异常模式（按严重级别、次数排序，最多 {} 条）:".format(MAX_CLUSTERS),
    ]
    for i, g in enumerate(summary["clusters"], 1):
        lines.append("{}. [{}] {} 出现 {} 次，主机 {}，最近 {}".format(
            i, g["severity"], g["program"] or "(无程序)", g["count"],
            json.dumps(g["hosts"], ensure_ascii=False),
            fmt(g["last_ts"]) if g["last_ts"] else "-"))
        lines.append("   模式: " + g["pattern"])
        lines.append("   样例: " + g["sample"])
    lines += [
        "",
        "请用中文输出分析报告，包含：",
        "1. 总体结论与风险等级（高/中/低，并说明依据）；",
        "2. 主要异常逐条分析：可能根因、影响范围、是真故障还是噪声；",
        "3. 处置建议：按优先级列出可执行步骤（含需要核查的命令或配置方向）；",
        "4. 建议新增的告警规则（如有）。",
        "不要编造摘要里没有的日志细节；信息不足时明确说需要补充什么。",
    ]
    return "\n".join(lines)


def call_model(cfg, prompt, opener=None):
    if not cfg.get("api_key"):
        raise AIError("未配置 AI API Key，请先在 AI 分析页保存 Key")
    if not cfg.get("model"):
        raise AIError("未配置 AI 模型名")
    payload = {
        "model": cfg["model"],
        "messages": [
            {"role": "system", "content": "你是资深运维工程师，擅长 Syslog/网络设备日志分析，回答用中文，结论要有依据。"},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }
    req = urllib.request.Request(
        endpoint(cfg.get("base_url")),
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + cfg["api_key"]},
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=cfg.get("timeout", 120)) as resp:
            body = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        raise AIError("AI 接口 HTTP {}: {}".format(e.code, detail))
    except AIError:
        raise
    except Exception as e:
        raise AIError("AI 接口调用失败: {}".format(e))
    try:
        data = json.loads(body)
        content = data["choices"][0]["message"]["content"]
    except Exception:
        raise AIError("AI 接口返回格式异常: " + body[:300])
    if not content:
        raise AIError("AI 接口返回空内容")
    return content


def _fetch_rows(start_ts, end_ts):
    rows = db.conn().execute(
        "SELECT * FROM logs WHERE ts>=? AND COALESCE(first_ts,ts)<=? "
        "ORDER BY severity ASC, repeat_count DESC LIMIT ?",
        (start_ts, end_ts, MAX_ROWS)).fetchall()
    return [dict(r) for r in rows]


def run_analysis(report_id, start_ts, end_ts, trigger="manual", push_feishu=False):
    try:
        cfg = get_config(include_key=True)
        rows = _fetch_rows(start_ts, end_ts)
        summary = cluster_logs(rows)
        if summary["total_logs"] == 0:
            raise AIError("所选时间范围内没有日志")
        result = call_model(cfg, build_prompt(summary, start_ts, end_ts))
        db.finish_ai_report(report_id, "done",
                            summary=json.dumps(summary, ensure_ascii=False),
                            result=result)
        if push_feishu:
            _push_feishu(result, start_ts, end_ts)
    except Exception as e:
        try:
            db.finish_ai_report(report_id, "failed", error=str(e))
        except Exception:
            print("[ai] 报告状态落库失败: {}".format(e), flush=True)
        print("[ai] 分析失败 report={}: {}".format(report_id, e), flush=True)


def _push_feishu(result, start_ts, end_ts):
    try:
        import alerting
        webhook = db.get_setting("feishu_webhook", "") or ""
        if not webhook:
            return
        fmt = lambda t: time.strftime("%F %T", time.localtime(t))
        text = "【Syslog AI 分析摘要】{} 至 {}\n\n{}".format(
            fmt(start_ts), fmt(end_ts), result[:3500])
        ok, err = alerting.send_feishu(
            webhook, db.get_setting("feishu_secret", "") or "", text, timeout=10)
        if not ok:
            print("[ai] 飞书推送失败: {}".format(err), flush=True)
    except Exception as e:
        print("[ai] 飞书推送异常: {}".format(e), flush=True)


def start_analysis(start_ts, end_ts, trigger="manual", push_feishu=False):
    cfg = get_config(include_key=True)
    if not cfg.get("api_key"):
        raise AIError("未配置 AI API Key，请先在 AI 分析页保存 Key")
    if not cfg.get("model"):
        raise AIError("未配置 AI 模型名")
    if end_ts <= start_ts:
        raise AIError("结束时间须晚于开始时间")
    report_id = db.create_ai_report(start_ts, end_ts, trigger, cfg["model"])
    threading.Thread(target=run_analysis,
                     args=(report_id, start_ts, end_ts, trigger, push_feishu),
                     daemon=True, name="ai-analysis").start()
    return report_id


def _schedule_loop():
    while True:
        time.sleep(60)
        try:
            cfg = get_config()
            if not cfg["schedule_enabled"]:
                continue
            last = _int_setting("ai_schedule_last_run", 0)
            now = int(time.time())
            if now - last < cfg["schedule_interval_hours"] * 3600:
                continue
            db.set_setting("ai_schedule_last_run", now)
            start_analysis(now - cfg["schedule_range_hours"] * 3600, now,
                           trigger="schedule",
                           push_feishu=cfg["schedule_push_feishu"])
        except AIError as e:
            print("[ai] 定时分析未启动: {}".format(e), flush=True)
        except Exception as e:
            print("[ai] 定时分析异常: {}".format(e), flush=True)


def start_scheduler():
    global _sched_started
    with _sched_lock:
        if _sched_started:
            return
        _sched_started = True
    threading.Thread(target=_schedule_loop, daemon=True, name="ai-scheduler").start()
