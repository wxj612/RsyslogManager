"""UDP + TCP syslog receiver (RFC3164 / RFC5424, newline or octet-counted framing)."""
import re, socket, socketserver, threading, time, queue
import db, alerting

Q = queue.Queue(maxsize=200000)
STATS = {"received": 0, "dropped": 0, "udp_port": None, "tcp_port": None, "errors": []}

R5424 = re.compile(r"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\](?=\s|$)(?:\[.*?\])*)\s?(.*)$", re.S)
R3164 = re.compile(r"^(?:<(\d{1,3})>)?(?:([A-Z][a-z]{2}\s+\d+\s\d\d:\d\d:\d\d)\s)?(?:(\S+)\s)?(?:([^\s:\[]+)(?:\[\d+\])?:\s?)?(.*)$", re.S)
# H3C Comware: "<主机名> %%10<模块>/<级别>/<事件名>: <消息>"
# 例: BJ-FW01-New %%10WEB/5/LOGIN_FAILED: admin ... 登录失败。
RH3C = re.compile(r"^(?:(\S+)\s+)?%%\d+([A-Za-z0-9_-]+)/(\d)/([A-Za-z0-9_.-]+):\s?(.*)$", re.S)

def decode(raw):
    """先按 UTF-8 严格解码，失败则按 GB18030（兼容 GBK）解码。"""
    if isinstance(raw, str):
        return raw
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gb18030", "replace")

def parse(raw, ip, proto):
    text = decode(raw).strip("\x00\r\n ")
    if not text:
        return None
    pri, host, prog, msg = None, ip, "", text
    m = R5424.match(text)
    if m:
        pri, host, prog, msg = int(m.group(1)), m.group(3), m.group(4), m.group(8)
        host = ip if host == "-" else host
        prog = "" if prog == "-" else prog
    else:
        m = R3164.match(text)
        if m:
            pri = int(m.group(1)) if m.group(1) else None
            if m.group(2):
                host = m.group(3) or ip
                prog = m.group(4) or ""
                msg = m.group(5)
            else:
                msg = (m.group(3) + " " if m.group(3) else "") + (m.group(4) + ": " if m.group(4) else "") + m.group(5) if m.group(1) else text
    # H3C: 通用解析会把时间戳后的年份当主机名、真主机名和模块挤进正文。
    # 在正文（或整行）里识别 %%10模块/级别/事件 结构后纠正 host/program/message。
    # program 取 "模块/事件名"（如 WEB/LOGIN_FAILED），便于按事件过滤和 AI 聚类；
    # 告警关键字同时匹配 program+message，原有 LOGIN_FAILED 规则仍可命中。
    for candidate in (msg, text):
        hm = RH3C.match(candidate.strip())
        if hm:
            if hm.group(1):
                host = hm.group(1)
            prog = "{}/{}".format(hm.group(2), hm.group(4))
            msg = hm.group(5)
            if pri is None or pri > 191:
                pri = 23 * 8 + int(hm.group(3))  # 无 PRI 时按 local7 + H3C 级别
            break
    if pri is None or pri > 191:
        pri = 13  # user.notice
    return (int(time.time()), host, ip, pri >> 3, pri & 7, prog, msg.strip(), proto)

def enqueue(raw, ip, proto):
    try:
        r = parse(raw, ip, proto)
        if r:
            Q.put_nowait(r)
            STATS["received"] += 1
    except queue.Full:
        STATS["dropped"] += 1
    except Exception:
        pass

class UDPH(socketserver.BaseRequestHandler):
    def handle(self):
        enqueue(self.request[0], self.client_address[0], "udp")

class TCPH(socketserver.StreamRequestHandler):
    def handle(self):
        ip = self.client_address[0]
        buf = b""
        while True:
            try:
                d = self.request.recv(65536)
            except OSError:
                break
            if not d:
                break
            buf += d
            while buf:
                m = re.match(rb"^(\d+) ", buf)
                if m:  # octet counting
                    n = int(m.group(1)); s = m.end()
                    if len(buf) < s + n:
                        break
                    enqueue(buf[s:s + n], ip, "tcp"); buf = buf[s + n:]
                else:
                    i = buf.find(b"\n")
                    if i < 0:
                        if len(buf) > 65536:
                            enqueue(buf, ip, "tcp"); buf = b""
                        break
                    enqueue(buf[:i], ip, "tcp"); buf = buf[i + 1:]
        if buf.strip():
            enqueue(buf, ip, "tcp")

class TCPS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

class UDPS(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True
    max_packet_size = 65535

def writer():
    last_clean = 0
    while True:
        batch = [Q.get()]
        t = time.time()
        while len(batch) < 1000 and time.time() - t < 0.3:
            try:
                batch.append(Q.get(timeout=0.1))
            except queue.Empty:
                break
        try:
            db.insert_many(batch)
        except Exception as e:
            STATS["errors"] = (STATS["errors"] + [str(e)])[-5:]
        try:
            alerting.process_batch(batch)
        except Exception as e:
            print("[alert] 告警处理异常: {}".format(e), flush=True)
        if time.time() - last_clean > 600:
            last_clean = time.time()
            try: db.cleanup()
            except Exception as e: STATS["errors"] = (STATS["errors"] + [str(e)])[-5:]

def start(host, udp_port, tcp_port):
    threading.Thread(target=writer, daemon=True).start()
    for cls, h, port, key in ((UDPS, UDPH, udp_port, "udp_port"), (TCPS, TCPH, tcp_port, "tcp_port")):
        if not port:
            continue
        try:
            srv = cls((host, port), h)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            STATS[key] = port
        except OSError as e:
            msg = f"{key} {port}: {e}"
            STATS["errors"].append(msg)
            print(f"*** Syslog 监听启动失败: {msg}（该协议将收不到日志，请检查端口占用/权限）***", flush=True)
