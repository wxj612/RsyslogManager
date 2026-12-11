"""告警功能测试。运行: python3 -m unittest discover -s tests -v"""
import base64, hashlib, hmac, json, os, socket, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

# 必须在 import db/app 之前设定：临时库、关闭默认监听端口、固定管理员密码
_tmp = tempfile.mkdtemp(prefix="rsyslog-test-")
os.environ["SYSLOG_DB"] = os.path.join(_tmp, "test.db")
os.environ["SYSLOG_UDP_PORT"] = "0"
os.environ["SYSLOG_TCP_PORT"] = "0"
os.environ["ADMIN_PASSWORD"] = "test-admin-pass"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import alerting, db, receiver  # noqa: E402
import app as webapp  # noqa: E402


def row(ts=1000, host="fw01", ip="192.0.2.1", severity=3, prog="sshd",
        msg="login failed for admin"):
    return (ts, host, ip, 4, severity, prog, msg, "udp")


def rule(**kw):
    base = {"id": 1, "name": "测试规则", "enabled": 1, "keywords": "", "regex": "",
            "severity": 7, "host": "", "program": "", "threshold": 1,
            "window_seconds": 300, "silence_seconds": 0}
    base.update(kw)
    return base


class MatchTest(unittest.TestCase):
    def test_keywords_and_case_insensitive(self):
        r = rule(keywords="Login FAILED")
        self.assertTrue(alerting.match_rule(r, row()))
        self.assertFalse(alerting.match_rule(r, row(msg="login ok")))

    def test_severity_filter(self):
        r = rule(severity=3)  # 只告警 err 及以上
        self.assertTrue(alerting.match_rule(r, row(severity=3)))
        self.assertTrue(alerting.match_rule(r, row(severity=0)))
        self.assertFalse(alerting.match_rule(r, row(severity=6)))

    def test_host_and_program_filter(self):
        self.assertTrue(alerting.match_rule(rule(host="fw01"), row()))
        self.assertTrue(alerting.match_rule(rule(host="192.0.2.1"), row()))
        self.assertFalse(alerting.match_rule(rule(host="fw02"), row()))
        self.assertTrue(alerting.match_rule(rule(program="sshd"), row()))
        self.assertFalse(alerting.match_rule(rule(program="nginx"), row()))

    def test_regex(self):
        r = rule(regex=r"denied|拒绝")
        self.assertTrue(alerting.match_rule(r, row(msg="packet DENIED by policy")))
        self.assertFalse(alerting.match_rule(r, row(msg="packet permitted")))


class EngineTest(unittest.TestCase):
    def test_threshold_and_window(self):
        eng = alerting.AlertEngine()
        eng.reload([rule(keywords="failed", threshold=3, window_seconds=60)])
        self.assertEqual(eng.process(row(ts=1000)), [])
        self.assertEqual(eng.process(row(ts=1010)), [])
        got = eng.process(row(ts=1020))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["hit_count"], 3)
        # 窗口外旧命中过期：隔 200 秒再来 1 次不应触发
        self.assertEqual(eng.process(row(ts=1300)), [])

    def test_silence_period(self):
        eng = alerting.AlertEngine()
        eng.reload([rule(keywords="failed", threshold=1, silence_seconds=600)])
        self.assertEqual(len(eng.process(row(ts=1000))), 1)
        self.assertEqual(eng.process(row(ts=1100)), [])   # 静默期内
        self.assertEqual(eng.process(row(ts=1599)), [])
        self.assertEqual(len(eng.process(row(ts=1601))), 1)  # 静默期后恢复

    def test_silence_is_per_host(self):
        eng = alerting.AlertEngine()
        eng.reload([rule(keywords="failed", threshold=1, silence_seconds=600)])
        self.assertEqual(len(eng.process(row(ts=1000, host="fw01"))), 1)
        self.assertEqual(len(eng.process(row(ts=1001, host="fw02"))), 1)


class FeishuSignTest(unittest.TestCase):
    def test_sign_algorithm(self):
        ts, secret = "1700000000", "test-secret"
        expected = base64.b64encode(hmac.new(
            "{}\n{}".format(ts, secret).encode(), b"", hashlib.sha256).digest()).decode()
        self.assertEqual(alerting.feishu_sign(ts, secret), expected)


class FakeWebhook:
    def __init__(self):
        self.requests = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append(json.loads(body))
                data = b'{"code":0,"msg":"success"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:{}/hook/test".format(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()


class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = webapp.app.test_client()

    def login(self):
        return self.client.post("/login", data={"username": "admin",
                                                 "password": "test-admin-pass"})

    def test_unauthorized_401(self):
        c = webapp.app.test_client()
        self.assertEqual(c.get("/api/alerts/rules").status_code, 401)
        self.assertEqual(c.get("/api/alerts/config").status_code, 401)
        self.assertEqual(c.post("/api/alerts/test", json={}).status_code, 401)

    def test_rule_crud_and_config(self):
        self.login()
        r = self.client.post("/api/alerts/rules", json={
            "name": "登录失败", "keywords": "login failed", "severity": 4,
            "threshold": 5, "window_seconds": 300, "silence_seconds": 1800})
        self.assertEqual(r.status_code, 201)
        rid = r.get_json()["rule"]["id"]

        r = self.client.post("/api/alerts/rules", json={"name": "坏正则", "regex": "([bad"})
        self.assertEqual(r.status_code, 400)

        r = self.client.put("/api/alerts/rules/{}".format(rid), json={
            "name": "登录失败改", "keywords": "failed", "threshold": 3})
        self.assertEqual(r.get_json()["rule"]["name"], "登录失败改")

        r = self.client.post("/api/alerts/rules/{}/toggle".format(rid), json={"enabled": False})
        self.assertEqual(r.get_json()["rule"]["enabled"], 0)

        # 飞书配置：密钥不回显明文
        self.client.post("/api/alerts/config", json={
            "feishu_webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/example",
            "feishu_secret": "example-secret"})
        cfg = self.client.get("/api/alerts/config").get_json()
        self.assertTrue(cfg["feishu_secret_set"])
        self.assertNotIn("example-secret", json.dumps(cfg))
        # 留空保存不清除密钥
        self.client.post("/api/alerts/config", json={"feishu_secret": ""})
        self.assertTrue(self.client.get("/api/alerts/config").get_json()["feishu_secret_set"])

        r = self.client.delete("/api/alerts/rules/{}".format(rid))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.delete("/api/alerts/rules/{}".format(rid)).status_code, 404)


class EndToEndTest(unittest.TestCase):
    def test_tcp_log_triggers_feishu(self):  # 沙箱禁 UDP 发送，用 TCP 走同一条接收链路
        hook = FakeWebhook()
        try:
            db.set_setting("feishu_webhook", hook.url)
            db.set_setting("feishu_secret", "e2e-secret")
            created = db.create_alert_rule({
                "name": "E2E 登录失败", "enabled": 1, "keywords": "login failed",
                "regex": "", "severity": 7, "host": "", "program": "",
                "threshold": 2, "window_seconds": 60, "silence_seconds": 600})
            alerting.reload_rules()

            # 找一个空闲 TCP 端口启动接收
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            receiver.start("127.0.0.1", 0, port)
            time.sleep(0.3)

            sender = socket.create_connection(("127.0.0.1", port), timeout=5)
            for _ in range(2):
                sender.sendall(b"<131>Dec 11 17:30:00 fw01 sshd: login failed for admin\n")
            sender.close()

            deadline = time.time() + 10
            while time.time() < deadline and not hook.requests:
                time.sleep(0.1)
            self.assertEqual(len(hook.requests), 1, "假飞书 Webhook 应收到 1 条告警")
            payload = hook.requests[0]
            self.assertEqual(payload["msg_type"], "text")
            self.assertIn("E2E 登录失败", payload["content"]["text"])
            self.assertIn("fw01", payload["content"]["text"])
            # 签名校验
            self.assertEqual(payload["sign"],
                             alerting.feishu_sign(payload["timestamp"], "e2e-secret"))
            # 事件落库且状态 sent
            deadline = time.time() + 5
            events = []
            while time.time() < deadline:
                events = [e for e in db.list_alert_events(10)
                          if e["rule_id"] == created["id"]]
                if events:
                    break
                time.sleep(0.1)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["send_status"], "sent")
            self.assertEqual(events[0]["hit_count"], 2)
        finally:
            db.delete_alert_rule(created["id"])
            alerting.reload_rules()
            hook.stop()


if __name__ == "__main__":
    unittest.main()
