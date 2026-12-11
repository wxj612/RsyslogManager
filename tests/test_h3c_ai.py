"""H3C 解析 / GBK / 聚合 / AI 分析 / 告警链路测试。"""
import io, json, os, sys, tempfile, time, unittest
import urllib.error

_tmp = tempfile.mkdtemp(prefix="rsyslog-test2-")
os.environ.setdefault("SYSLOG_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("SYSLOG_UDP_PORT", "0")
os.environ.setdefault("SYSLOG_TCP_PORT", "0")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-pass")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ai, alerting, db, receiver  # noqa: E402
import app as webapp  # noqa: E402

IKE = (b"<190>Dec 11 17:28:41 2026 BJ-FW01-New %%10IKE/6/IKE_P2_SA_ESTABLISH_FAIL: "
       b"Failed to establish phase 2 SA for the reason of invalid ID information.")
LOGIN_GBK = ("<189>Dec 11 18:02:11 2026 BJ-FW01-New %%10WEB/5/LOGIN_FAILED: "
             "admin 从 10.16.17.220 登录失败。").encode("gbk")


class H3CParseTest(unittest.TestCase):
    def test_ike(self):
        ts, host, ip, fac, sev, prog, msg, proto = receiver.parse(IKE, "192.0.2.1", "tcp")
        self.assertEqual(host, "BJ-FW01-New")
        self.assertEqual(prog, "IKE/IKE_P2_SA_ESTABLISH_FAIL")
        self.assertEqual((fac, sev), (23, 6))
        self.assertTrue(msg.startswith("Failed to establish"))

    def test_login_gbk_chinese(self):
        ts, host, ip, fac, sev, prog, msg, proto = receiver.parse(LOGIN_GBK, "192.0.2.1", "udp")
        self.assertEqual(host, "BJ-FW01-New")
        self.assertEqual(prog, "WEB/LOGIN_FAILED")
        self.assertEqual(sev, 5)
        self.assertIn("从 10.16.17.220 登录失败", msg)

    def test_h3c_without_pri(self):
        raw = "BJ-FW01-New %%10WEB/5/LOGIN_FAILED: admin 登录失败".encode("gbk")
        r = receiver.parse(raw, "192.0.2.1", "udp")
        self.assertEqual(r[1], "BJ-FW01-New")
        self.assertEqual(r[4], 5)
        self.assertEqual(r[5], "WEB/LOGIN_FAILED")

    def test_generic_formats_not_regressed(self):
        r = receiver.parse(b"<131>Dec 11 17:30:00 fw01 sshd: login failed", "192.0.2.1", "udp")
        self.assertEqual((r[1], r[5], r[6]), ("fw01", "sshd", "login failed"))
        r = receiver.parse(b"<165>1 2026-12-11T18:02:11+08:00 fw01 sshd 123 - - login failed",
                           "192.0.2.1", "udp")
        self.assertEqual((r[1], r[5], r[6]), ("fw01", "sshd", "login failed"))
        # UTF-8 中文不被 GBK fallback 破坏
        r = receiver.parse("<14>Dec 11 17:30:00 fw01 app: 中文正常".encode("utf-8"),
                           "192.0.2.1", "udp")
        self.assertIn("中文正常", r[6])


class AlertChainTest(unittest.TestCase):
    def test_login_failed_rule_triggers(self):
        # 用户现场规则：关键词 LOGIN_FAILED、级别<=notice、300秒1次、静默1800
        eng = alerting.AlertEngine()
        eng.reload([{"id": 99, "name": "防火墙登录失败", "enabled": 1,
                     "keywords": "LOGIN_FAILED", "regex": "", "severity": 5,
                     "host": "", "program": "", "threshold": 1,
                     "window_seconds": 300, "silence_seconds": 1800}])
        row = receiver.parse(LOGIN_GBK, "192.0.2.1", "udp")
        got = eng.process(row)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["host"], "BJ-FW01-New")
        # 静默期内第二条不重复触发
        self.assertEqual(eng.process(row), [])


class AggregationTest(unittest.TestCase):
    def test_repeat_aggregation_and_alert_counting(self):
        db.init()
        db.set_setting("repeat_window_seconds", 3600)
        marker = "agg-test-{}".format(time.time_ns())
        base = int(time.time())
        rows = [(base + i, "agghost", "192.0.2.9", 23, 6, "IKE/FAIL", marker, "udp")
                for i in range(5)]
        # 告警按原始条数计数，不受聚合影响
        eng = alerting.AlertEngine()
        eng.reload([{"id": 98, "name": "聚合计数", "enabled": 1, "keywords": marker,
                     "regex": "", "severity": 7, "host": "", "program": "",
                     "threshold": 5, "window_seconds": 300, "silence_seconds": 0}])
        triggered = [eng.process(r) for r in rows]
        self.assertEqual(len(triggered[-1]), 1)
        self.assertEqual(triggered[-1][0]["hit_count"], 5)
        # 入库聚合为一行 repeat_count=5
        db.insert_many(rows[:2])
        db.insert_many(rows[2:])
        got = db.conn().execute(
            "SELECT * FROM logs WHERE message=?", (marker,)).fetchall()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["repeat_count"], 5)
        self.assertEqual(got[0]["first_ts"], base)
        self.assertEqual(got[0]["ts"], base + 4)


class ClusterTest(unittest.TestCase):
    def test_cluster_normalizes_and_weights_repeat(self):
        rows = [
            {"host": "fw01", "source_ip": "192.0.2.1", "severity": 5,
             "program": "WEB/LOGIN_FAILED", "repeat_count": 3,
             "message": "admin 从 10.0.0.1 登录失败", "ts": 2000, "first_ts": 1000},
            {"host": "fw01", "source_ip": "192.0.2.1", "severity": 5,
             "program": "WEB/LOGIN_FAILED", "repeat_count": 2,
             "message": "admin 从 10.0.0.2 登录失败", "ts": 2100, "first_ts": 1100},
            {"host": "fw02", "source_ip": "192.0.2.2", "severity": 6,
             "program": "IKE/FAIL", "repeat_count": 1,
             "message": "phase 2 failed", "ts": 2200, "first_ts": 2200},
        ]
        s = ai.cluster_logs(rows)
        self.assertEqual(s["total_logs"], 6)
        self.assertEqual(s["severity_distribution"]["notice"], 5)
        self.assertEqual(s["top_hosts"][0], {"host": "fw01", "count": 5})
        self.assertEqual(s["clusters"][0]["program"], "WEB/LOGIN_FAILED")
        self.assertEqual(s["clusters"][0]["count"], 5)
        prompt = ai.build_prompt(s, 1000, 2200)
        self.assertIn("WEB/LOGIN_FAILED", prompt)
        self.assertIn("风险等级", prompt)


class FakeResp:
    def __init__(self, body):
        self._body = body
    def read(self):
        return self._body
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


class CallModelTest(unittest.TestCase):
    def test_request_construction_and_parse(self):
        seen = {}
        def opener(req, timeout=None):
            seen["url"] = req.full_url
            seen["auth"] = req.headers.get("Authorization")
            seen["timeout"] = timeout
            seen["payload"] = json.loads(req.data.decode("utf-8"))
            body = json.dumps({"choices": [{"message": {"content": "分析结论"}}]}).encode()
            return FakeResp(body)
        cfg = {"base_url": "https://example.invalid/v1", "model": "m1",
               "api_key": "sk-test", "timeout": 120}
        self.assertEqual(ai.call_model(cfg, "提示", opener=opener), "分析结论")
        self.assertEqual(seen["url"], "https://example.invalid/v1/chat/completions")
        self.assertEqual(seen["auth"], "Bearer sk-test")
        self.assertEqual(seen["timeout"], 120)
        self.assertEqual(seen["payload"]["model"], "m1")
        # 已带完整路径不重复拼接
        self.assertEqual(ai.endpoint("https://x.invalid/v1/chat/completions"),
                         "https://x.invalid/v1/chat/completions")

    def test_no_key_and_http_error(self):
        with self.assertRaises(ai.AIError):
            ai.call_model({"base_url": "https://x.invalid/v1", "model": "m",
                           "api_key": ""}, "p")
        def opener(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 401, "unauthorized",
                                         {}, io.BytesIO(b'{"error":"bad key"}'))
        with self.assertRaises(ai.AIError) as cm:
            ai.call_model({"base_url": "https://x.invalid/v1", "model": "m",
                           "api_key": "sk-bad"}, "p", opener=opener)
        self.assertIn("401", str(cm.exception))
        self.assertNotIn("sk-bad", str(cm.exception))


class KeyCryptoTest(unittest.TestCase):
    def test_encrypt_roundtrip_and_tamper(self):
        db.init()
        enc = ai.encrypt_key("sk-secret-123")
        self.assertNotIn("sk-secret-123", enc)
        self.assertEqual(ai.decrypt_key(enc), "sk-secret-123")
        tampered = enc[:-4] + "AAAA"
        self.assertEqual(ai.decrypt_key(tampered), "")


class AiApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = webapp.app.test_client()

    def login(self):
        return self.client.post("/login", data={"username": "admin",
                                                 "password": "test-admin-pass"})

    def test_ai_config_key_not_echoed(self):
        c = webapp.app.test_client()
        self.assertEqual(c.get("/api/ai/config").status_code, 401)
        self.login()
        r = self.client.post("/api/ai/config", json={
            "base_url": "https://example.invalid/v1", "model": "m1",
            "api_key": "sk-do-not-echo", "timeout": 120})
        self.assertEqual(r.status_code, 200)
        cfg = self.client.get("/api/ai/config").get_json()["config"]
        self.assertTrue(cfg["api_key_set"])
        self.assertNotIn("sk-do-not-echo", json.dumps(cfg))
        self.assertNotIn("sk-do-not-echo", db.get_setting("ai_api_key_enc", ""))
        # 留空不清除
        self.client.post("/api/ai/config", json={"api_key": ""})
        self.assertTrue(self.client.get("/api/ai/config").get_json()["config"]["api_key_set"])
        # 单独清除后分析应明确报错（无 Key）
        self.client.post("/api/ai/config", json={"clear_key": True})
        self.assertFalse(self.client.get("/api/ai/config").get_json()["config"]["api_key_set"])
        r = self.client.post("/api/ai/analyze", json={"range": "1h"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("API Key", r.get_json()["error"])
        r = self.client.get("/api/ai/reports")
        self.assertEqual(r.status_code, 200)


if __name__ == "__main__":
    unittest.main()
