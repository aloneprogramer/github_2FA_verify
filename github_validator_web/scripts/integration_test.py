#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GitHub 2FA Validator 前后端分离集成测试（API + CORS + 前端静态服务 + 日志脱敏）。

特点：
  - 仅使用 Python 标准库，无第三方依赖；
  - 使用独立的 Python 实现（hmac + hashlib + base64）计算 TOTP，与 Java 后端交叉验证；
  - 后端为纯 API：验证 /api/*、CORS 白名单与 OPTIONS 预检、拒绝非白名单来源、不托管任何静态页面；
  - 前端为独立静态服务：验证首页、动态 /config.js、静态资源、HEAD/405、目录/穿越/工程文件保护；
  - 日志按本地日期写入 logs/YYYY-MM-DD/integration-test.log（--log 支持基础文件路径/目录/已带日期目录的路径）；退出码 0 表示全部通过。

用法：
  python integration_test.py --api-base http://127.0.0.1:18080 \
      --frontend-base http://127.0.0.1:15173 --allowed-origin http://127.0.0.1:15173 \
      --log logs/integration-test.log --server-log logs/test-backend.log --frontend-log logs/test-frontend.log
"""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import struct
import sys
import time
import traceback
from datetime import datetime
from urllib.parse import urlparse

UNSET = object()

DEMO_SECRET = "JBSWY3DPEHPK3PXP"
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"
GITHUB_LIKE_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


DATE_DIR_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def resolve_dated_log_path(path, default_name="integration-test.log"):
    """将日志基础路径解析为 <父目录>/YYYY-MM-DD/<文件名>；目录路径补默认文件名；已带日期目录时原样返回。"""
    if not path:
        return path
    raw = str(path).strip()
    if not raw:
        return raw
    abs_path = os.path.abspath(raw)
    if raw.endswith(("/", "\\")) or os.path.isdir(abs_path):
        abs_path = os.path.join(abs_path, default_name)
    parent = os.path.dirname(abs_path)
    base = os.path.basename(abs_path)
    if DATE_DIR_PATTERN.match(os.path.basename(parent)):
        return abs_path
    return os.path.join(parent, datetime.now().strftime("%Y-%m-%d"), base)


# --------------------------------------------------------------------------- 日志

class TestLog:
    def __init__(self, path):
        path = resolve_dated_log_path(path, "integration-test.log") if path else path
        self.path = path
        if path:
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
            self.file = open(path, "w", encoding="utf-8")
        else:
            self.file = None

    def _write(self, line):
        print(line)
        if self.file:
            self.file.write(line + "\n")
            self.file.flush()

    @staticmethod
    def _stamp():
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    def section(self, title):
        self._write("")
        self._write("=" * 78)
        self._write("[%s] == %s ==" % (self._stamp(), title))

    def info(self, message):
        self._write("[%s] INFO  %s" % (self._stamp(), message))

    def request(self, label, method, path, status, elapsed_ms):
        self._write("[%s] HTTP  [%s] %-6s %-40s -> %s (%.1f ms)" % (self._stamp(), label, method, path, status, elapsed_ms))

    def close(self):
        if self.file:
            self.file.close()


class Resp:
    def __init__(self, status, headers, raw, parsed):
        self.status = status
        self.headers = headers
        self.raw = raw
        self.json = parsed

    @property
    def text(self):
        return self.raw.decode("utf-8", "replace")

    def header(self, name, default=""):
        return self.headers.get(name.lower(), default)

    def error_code(self):
        if isinstance(self.json, dict) and isinstance(self.json.get("error"), dict):
            return self.json["error"].get("code")
        return None

    def error_message(self):
        if isinstance(self.json, dict) and isinstance(self.json.get("error"), dict):
            return self.json["error"].get("message") or ""
        return ""


# --------------------------------------------------------------------------- HTTP 客户端

class Client:
    def __init__(self, base_url, log, label):
        parsed = urlparse(base_url)
        if parsed.scheme != "http" or not parsed.hostname:
            raise ValueError("base-url 必须是 http://host:port 形式: " + base_url)
        self.host = parsed.hostname
        self.port = parsed.port or 80
        self.base_url = base_url.rstrip("/")
        self.log = log
        self.label = label
        self.origin = "%s://%s:%d" % (parsed.scheme, parsed.hostname, self.port)

    def request(self, method, path, headers=None, raw=None, json_body=UNSET):
        req_headers = dict(headers or {})
        body = None
        if json_body is not UNSET:
            body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif raw is not None:
            body = raw.encode("utf-8") if isinstance(raw, str) else raw
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        started = time.time()
        try:
            conn.request(method, path, body=body, headers=req_headers)
            response = conn.getresponse()
            data = response.read()
            status = response.status
            resp_headers = {k.lower(): v for k, v in response.getheaders()}
        finally:
            conn.close()
        elapsed_ms = (time.time() - started) * 1000.0
        self.log.request(self.label, method, path, status, elapsed_ms)
        parsed = None
        if data:
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = None
        return Resp(status, resp_headers, data, parsed)

    def get(self, path, headers=None):
        return self.request("GET", path, headers=headers)

    def head(self, path, headers=None):
        return self.request("HEAD", path, headers=headers)

    def post(self, path, payload=UNSET, headers=None, raw=None):
        return self.request("POST", path, headers=headers, raw=raw, json_body=payload)


# --------------------------------------------------------------------------- 独立 TOTP 实现

def b32_decode(secret):
    cleaned = "".join(ch for ch in secret if not ch.isspace() and ch != "-").upper().rstrip("=")
    return base64.b32decode(cleaned + "=" * ((8 - len(cleaned) % 8) % 8))


def py_totp(secret, timestamp_ms, digits=6, period=30, hash_name="sha1"):
    counter = (int(timestamp_ms) // 1000) // period
    key = b32_decode(secret)
    digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, hash_name)).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


# --------------------------------------------------------------------------- 测试套件

class Suite:
    def __init__(self, api, web, allowed_origin, log):
        self.api = api
        self.web = web
        self.allowed_origin = allowed_origin.rstrip("/")
        self.log = log
        self.passed = 0
        self.failed = 0
        self.total = 0

    def check(self, name, condition, detail=""):
        self.total += 1
        if condition:
            self.passed += 1
            self.log._write("[%s] PASS  %s" % (self.log._stamp(), name))
        else:
            self.failed += 1
            suffix = (" | " + str(detail)) if detail != "" else ""
            self.log._write("[%s] FAIL  %s%s" % (self.log._stamp(), name, suffix))
        return bool(condition)

    def check_error(self, name, resp, expected_status, expected_code):
        ok = (resp.status == expected_status and resp.error_code() == expected_code
              and bool(resp.error_message()))
        return self.check(name, ok, "期望 status=%s code=%s（message 非空）；实际 status=%s code=%s body=%s" % (
            expected_status, expected_code, resp.status, resp.error_code(), resp.text[:160]))

    def ensure_safe_window(self):
        """把校验类用例安排在 30 秒时间窗的前 26 秒内执行，避免跨窗导致偶发失败。"""
        health = self.api.get("/api/health")
        if health.status != 200 or not isinstance(health.json, dict):
            return
        server_time = health.json.get("serverTime")
        if not isinstance(server_time, (int, float)):
            return
        remaining = 30000 - (int(server_time) % 30000)
        if remaining < 3500:
            wait_seconds = (remaining + 350) / 1000.0
            self.log.info("接近 30 秒时间窗边界，等待 %.2f 秒后开始校验用例（避免跨窗干扰）" % wait_seconds)
            time.sleep(wait_seconds)


def read_version():
    version_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "VERSION")
    try:
        with open(version_path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def section_health_and_api_only(s):
    log = s.log
    log.section("1. 健康检查、纯 API 模式与安全响应头")
    expected_version = read_version()

    r = s.api.get("/api/health")
    s.check("GET /api/health 返回 200", r.status == 200, r.status)
    s.check("health Content-Type 为 JSON UTF-8", r.header("content-type").startswith("application/json"), r.header("content-type"))
    body = r.json if isinstance(r.json, dict) else {}
    s.check("health 基本字段与 mode=api-only 正确",
            body.get("status") == "ok" and body.get("app") == "github-validator-web"
            and body.get("name") == "GitHub 2FA Validator" and body.get("mode") == "api-only", body)
    s.check("health 版本与 VERSION 文件一致", bool(expected_version) and body.get("version") == expected_version,
            "health=%s VERSION=%s" % (body.get("version"), expected_version))
    s.check("运行于 Java 8（javaVersion 以 1.8 开头）", str(body.get("javaVersion", "")).startswith("1.8"),
            body.get("javaVersion"))
    github = body.get("github") if isinstance(body.get("github"), dict) else {}
    s.check("GitHub 固定参数为 SHA1 / 6 位 / 30 秒 / 默认窗口 1 / 最大窗口 2",
            github.get("algorithm") == "SHA1" and github.get("digits") == 6 and github.get("period") == 30
            and github.get("defaultWindow") == 1 and github.get("maxWindow") == 2, github)
    server_time = body.get("serverTime")
    drift_ms = abs(int(server_time) - int(time.time() * 1000)) if isinstance(server_time, (int, float)) else 10 ** 9
    s.check("serverTime 与本机时间偏差小于 5 秒", drift_ms < 5000, "drift=%sms" % drift_ms)
    csp = r.header("content-security-policy")
    s.check("后端 API 响应带 CSP 等安全头",
            "default-src 'self'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
            and r.header("x-content-type-options") == "nosniff" and r.header("x-frame-options") == "DENY"
            and r.header("referrer-policy") == "no-referrer" and "camera=(self)" in r.header("permissions-policy"),
            r.headers)
    s.check("API 响应 Cache-Control: no-store，无 Origin 请求不带 CORS 放行头，但带 Vary: Origin",
            r.header("cache-control") == "no-store" and "access-control-allow-origin" not in r.headers
            and "origin" in r.header("vary", "").lower(), r.headers)

    # 纯 API：后端不托管前端
    r_root = s.api.get("/")
    s.check("后端 GET / 不返回前端页面（404 JSON NOT_FOUND，提示纯 API）",
            r_root.status == 404 and r_root.error_code() == "NOT_FOUND"
            and "纯 API" in r_root.error_message() and "text/html" not in r_root.header("content-type"),
            "status=%s type=%s body=%s" % (r_root.status, r_root.header("content-type"), r_root.text[:160]))
    r_asset = s.api.get("/assets/js/app.js")
    s.check("后端 GET /assets/js/app.js -> 404（不托管静态资源）", r_asset.status == 404
            and r_asset.error_code() == "NOT_FOUND", r_asset.status)
    r_index = s.api.get("/index.html")
    s.check("后端 GET /index.html -> 404", r_index.status == 404 and r_index.error_code() == "NOT_FOUND", r_index.status)
    r_head = s.api.head("/")
    s.check("后端 HEAD / -> 404 且无响应体", r_head.status == 404 and r_head.raw == b"", "status=%s len=%d" % (r_head.status, len(r_head.raw)))
    r_api = s.api.get("/api")
    s.check("后端 GET /api（非 /api/*）-> 404", r_api.status == 404 and r_api.error_code() == "NOT_FOUND", r_api.status)


def section_cors(s):
    log = s.log
    log.section("2. CORS 白名单与 OPTIONS 预检（前后端分离跨域）")
    api = s.api
    allowed = s.allowed_origin

    r = api.get("/api/health", headers={"Origin": allowed})
    s.check("允许来源 GET health -> 200，回显精确 ACAO 与 Vary: Origin",
            r.status == 200 and r.header("access-control-allow-origin") == allowed
            and "origin" in r.header("vary", "").lower() and r.header("access-control-allow-origin") != "*",
            "status=%s acao=%s vary=%s" % (r.status, r.header("access-control-allow-origin"), r.header("vary")))
    s.check("允许来源响应不带 Access-Control-Allow-Credentials（无 Cookie 凭据）",
            "access-control-allow-credentials" not in r.headers, r.headers)

    r = api.post("/api/totp/generate", {"secret": DEMO_SECRET, "timestamp": 59000}, headers={"Origin": allowed})
    s.check("允许来源 POST generate -> 200 且带 ACAO", r.status == 200
            and r.header("access-control-allow-origin") == allowed,
            "status=%s acao=%s" % (r.status, r.header("access-control-allow-origin")))
    s.check("允许来源 POST 生成结果与独立 Python 实现对拍",
            r.status == 200 and (r.json or {}).get("code") == py_totp(DEMO_SECRET, 59000),
            "server=%s python=%s" % ((r.json or {}).get("code"), py_totp(DEMO_SECRET, 59000)))

    r = api.post("/api/totp/generate", {"secret": "INVALID!"}, headers={"Origin": allowed})
    s.check("允许来源的错误响应（400 INVALID_SECRET）同样带 ACAO，前端可读取错误体",
            r.status == 400 and r.error_code() == "INVALID_SECRET"
            and r.header("access-control-allow-origin") == allowed, r.headers)

    r = api.request("OPTIONS", "/api/github/verify", headers={
        "Origin": allowed,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type"
    })
    acam = r.header("access-control-allow-methods").upper()
    acah = r.header("access-control-allow-headers").lower()
    s.check("OPTIONS 预检（允许来源）-> 204 空响应体",
            r.status == 204 and r.raw == b"", "status=%s len=%d" % (r.status, len(r.raw)))
    s.check("预检响应头完整：ACAO / ACAM / ACAH / Max-Age / Vary / no-store",
            r.header("access-control-allow-origin") == allowed and "POST" in acam and "GET" in acam
            and "content-type" in acah and r.header("access-control-max-age") == "600"
            and "origin" in r.header("vary", "").lower() and r.header("cache-control") == "no-store",
            "acao=%s acam=%s acah=%s max-age=%s vary=%s" % (
                r.header("access-control-allow-origin"), r.header("access-control-allow-methods"),
                r.header("access-control-allow-headers"), r.header("access-control-max-age"), r.header("vary")))
    r = api.request("OPTIONS", "/api/totp/generate", headers={"Origin": allowed})
    s.check("其它 API 路径的 OPTIONS 预检同样返回 204 + ACAO", r.status == 204
            and r.header("access-control-allow-origin") == allowed, r.status)
    r = api.request("OPTIONS", "/foo", headers={"Origin": allowed})
    s.check("非 API 路径 OPTIONS（允许来源）-> 404，不做预检放行", r.status == 404
            and r.error_code() == "NOT_FOUND", "status=%s" % r.status)

    for label, origin in [
        ("未授权域名", "http://evil.example"),
        ("同主机不同端口", "http://127.0.0.1:15174"),
        ("错误协议", "file://"),
        ("null 来源", "null"),
    ]:
        r = api.get("/api/health", headers={"Origin": origin})
        s.check("非白名单来源（%s）GET -> 403 FORBIDDEN_ORIGIN 且无 ACAO" % label,
                r.status == 403 and r.error_code() == "FORBIDDEN_ORIGIN"
                and "access-control-allow-origin" not in r.headers,
                "status=%s acao=%s body=%s" % (r.status, r.header("access-control-allow-origin"), r.text[:140]))
    r = api.post("/api/totp/generate", {"secret": DEMO_SECRET}, headers={"Origin": "http://evil.example"})
    s.check("非白名单来源 POST -> 403 且不处理请求体（无 ACAO）", r.status == 403 and r.error_code() == "FORBIDDEN_ORIGIN",
            "status=%s" % r.status)
    r = api.request("OPTIONS", "/api/github/verify", headers={"Origin": "http://evil.example",
                                                              "Access-Control-Request-Method": "POST"})
    s.check("非白名单来源 OPTIONS 预检 -> 403 且不返回 ACAM/ACAO",
            r.status == 403 and r.error_code() == "FORBIDDEN_ORIGIN"
            and "access-control-allow-origin" not in r.headers
            and "access-control-allow-methods" not in r.headers, "status=%s" % r.status)
    r = api.request("OPTIONS", "/api/health")
    s.check("无 Origin 的 OPTIONS -> 405 METHOD_NOT_ALLOWED（Allow: GET, POST）",
            r.status == 405 and r.error_code() == "METHOD_NOT_ALLOWED" and r.header("allow") == "GET, POST",
            "status=%s allow=%s" % (r.status, r.header("allow")))


def section_generate(s):
    log = s.log
    log.section("3. 验证码生成（/api/totp/generate）与独立 Python 实现交叉验证")
    client = s.api

    r = client.post("/api/totp/generate", {"secret": RFC_SECRET, "timestamp": 59000})
    expected_keys = {"code", "nextCode", "previousCode", "counter", "period", "remainingSeconds", "evaluatedAt"}
    s.check("固定时间戳生成返回 200 与完整字段", r.status == 200 and isinstance(r.json, dict)
            and expected_keys.issubset(set(r.json.keys())), r.text[:160])
    j = r.json if isinstance(r.json, dict) else {}
    s.check("RFC 向量 T=59s：code=287082 nextCode=359152 previousCode=755224",
            j.get("code") == "287082" and j.get("nextCode") == "359152" and j.get("previousCode") == "755224", j)
    s.check("T=59s 元数据：counter=1 period=30 remainingSeconds=1 evaluatedAt=59000",
            j.get("counter") == 1 and j.get("period") == 30 and j.get("remainingSeconds") == 1
            and j.get("evaluatedAt") == 59000, j)

    r = client.post("/api/totp/generate", {"secret": RFC_SECRET, "timestamp": 1111111109000})
    s.check("前导零保留：T=1111111109s 输出 6 位 081804", r.status == 200 and (r.json or {}).get("code") == "081804",
            r.text[:160])
    s.check("独立 Python 实现对 T=1111111109s 同样得到 081804 且 nextCode 一致",
            py_totp(RFC_SECRET, 1111111109000) == "081804"
            and (r.json or {}).get("nextCode") == py_totp(RFC_SECRET, 1111111109000 + 30000), "python vs server nextCode")

    r = client.post("/api/totp/generate", {"secret": DEMO_SECRET, "timestamp": 0})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("epoch 0 边界：counter=0 remainingSeconds=30 且 previousCode 为 null",
            r.status == 200 and j.get("counter") == 0 and j.get("remainingSeconds") == 30 and j.get("previousCode") is None
            and j.get("code") == py_totp(DEMO_SECRET, 0), j)

    r1 = client.post("/api/totp/generate", {"secret": DEMO_SECRET, "timestamp": 29999})
    r2 = client.post("/api/totp/generate", {"secret": DEMO_SECRET, "timestamp": 30000})
    s.check("时间窗边界：29.999s counter=0，30.000s counter=1，remainingSeconds 分别为 1 与 30",
            r1.status == 200 and r2.status == 200 and (r1.json or {}).get("counter") == 0
            and (r1.json or {}).get("remainingSeconds") == 1 and (r2.json or {}).get("counter") == 1
            and (r2.json or {}).get("remainingSeconds") == 30, "%s | %s" % (r1.text, r2.text))

    for label, secret_input, canonical in [
        ("demo 密钥", DEMO_SECRET, DEMO_SECRET),
        ("GitHub 典型 32 位密钥", GITHUB_LIKE_SECRET, GITHUB_LIKE_SECRET),
        ("小写+空格+连字符输入", "jbsw y3dp-ehpk 3pxp", DEMO_SECRET),
        ("RFC 密钥", RFC_SECRET.lower(), RFC_SECRET),
    ]:
        r = client.post("/api/totp/generate", {"secret": secret_input})
        j = r.json if isinstance(r.json, dict) else {}
        evaluated = j.get("evaluatedAt")
        ok = (r.status == 200 and isinstance(evaluated, (int, float))
              and j.get("code") == py_totp(canonical, evaluated)
              and j.get("nextCode") == py_totp(canonical, evaluated + 30000)
              and j.get("counter") == (int(evaluated) // 1000) // 30
              and len(str(j.get("code", ""))) == 6)
        s.check("当前时间生成与独立 Python 实现一致（%s）" % label, ok,
                "server=%s python_now=%s python_next=%s" % (
                    j, py_totp(canonical, evaluated) if isinstance(evaluated, (int, float)) else "n/a",
                    py_totp(canonical, evaluated + 30000) if isinstance(evaluated, (int, float)) else "n/a"))

    r = client.post("/api/totp/generate", {"timestamp": 59000})
    s.check_error("缺少 secret -> 400 MISSING_FIELD", r, 400, "MISSING_FIELD")
    r = client.post("/api/totp/generate", {"secret": ""})
    s.check_error("空 secret -> 400 INVALID_SECRET", r, 400, "INVALID_SECRET")
    r = client.post("/api/totp/generate", {"secret": "NOT-VALID-0189"})
    s.check_error("非法字符 secret -> 400 INVALID_SECRET", r, 400, "INVALID_SECRET")
    r = client.post("/api/totp/generate", {"secret": "A"})
    s.check_error("非法长度 secret -> 400 INVALID_SECRET", r, 400, "INVALID_SECRET")
    r = client.post("/api/totp/generate", {"secret": 12345})
    s.check_error("secret 非字符串 -> 400 INVALID_FIELD", r, 400, "INVALID_FIELD")
    for bad_ts in [-1, 1.5, "59000", True, 253402300800000]:
        r = client.post("/api/totp/generate", {"secret": DEMO_SECRET, "timestamp": bad_ts})
        s.check_error("非法 timestamp=%r -> 400 INVALID_TIMESTAMP" % (bad_ts,), r, 400, "INVALID_TIMESTAMP")


def section_verify(s):
    log = s.log
    log.section("4. 验证码校验（/api/github/verify）与时间窗容差")
    client = s.api
    secret = DEMO_SECRET

    s.ensure_safe_window()
    health = client.get("/api/health")
    server_base = health.json.get("serverTime") if isinstance(health.json, dict) else None
    if not isinstance(server_base, (int, float)):
        server_base = time.time() * 1000.0
    cur = py_totp(secret, server_base)
    prev = py_totp(secret, server_base - 30000)
    nxt = py_totp(secret, server_base + 30000)
    plus2 = py_totp(secret, server_base + 60000)
    plus3 = py_totp(secret, server_base + 90000)
    minus2 = py_totp(secret, server_base - 60000)
    log.info("当前时间窗测试码（独立 Python 计算）: current=%s previous=%s next=%s +2=%s -2=%s" % (cur, prev, nxt, plus2, minus2))

    r = client.post("/api/github/verify", {"secret": secret, "code": cur, "window": 1})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("当前码 window=1 -> 通过，偏移 0，reason=VALID_CURRENT",
            r.status == 200 and j.get("valid") is True and j.get("matchedOffset") == 0
            and j.get("reason") == "VALID_CURRENT" and j.get("window") == 1, j)
    s.check("校验返回 checkedAt 与 remainingSeconds（1..30）",
            isinstance(j.get("checkedAt"), (int, float)) and abs(int(j.get("checkedAt", 0)) - int(time.time() * 1000)) < 5000
            and isinstance(j.get("remainingSeconds"), int) and 1 <= j.get("remainingSeconds") <= 30, j)

    r = client.post("/api/github/verify", {"secret": secret, "code": cur, "window": 0})
    s.check("当前码 window=0（严格）-> 通过，偏移 0", r.status == 200 and (r.json or {}).get("valid") is True
            and (r.json or {}).get("matchedOffset") == 0, r.text[:200])
    r = client.post("/api/github/verify", {"secret": secret, "code": cur, "window": 2})
    s.check("当前码 window=2 -> 通过且优先匹配当前窗（偏移 0）",
            r.status == 200 and (r.json or {}).get("valid") is True and (r.json or {}).get("matchedOffset") == 0, r.text[:200])

    r = client.post("/api/github/verify", {"secret": secret, "code": prev, "window": 1})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("上一窗验证码 window=1 -> 通过，偏移 -1，reason=VALID_PREVIOUS",
            r.status == 200 and j.get("valid") is True and j.get("matchedOffset") == -1
            and j.get("reason") == "VALID_PREVIOUS", j)
    r = client.post("/api/github/verify", {"secret": secret, "code": nxt, "window": 1})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("下一窗验证码 window=1 -> 通过，偏移 +1，reason=VALID_NEXT",
            r.status == 200 and j.get("valid") is True and j.get("matchedOffset") == 1
            and j.get("reason") == "VALID_NEXT", j)

    r = client.post("/api/github/verify", {"secret": secret, "code": prev, "window": 0})
    s.check("严格模式拒绝上一窗验证码（valid=false, CODE_MISMATCH, matchedOffset=null）",
            r.status == 200 and (r.json or {}).get("valid") is False and (r.json or {}).get("reason") == "CODE_MISMATCH"
            and (r.json or {}).get("matchedOffset") is None, r.text[:200])
    r = client.post("/api/github/verify", {"secret": secret, "code": nxt, "window": 0})
    s.check("严格模式拒绝下一窗验证码", r.status == 200 and (r.json or {}).get("valid") is False
            and (r.json or {}).get("reason") == "CODE_MISMATCH", r.text[:200])

    r = client.post("/api/github/verify", {"secret": secret, "code": plus2, "window": 1})
    s.check("window=1 拒绝 +2 窗验证码", r.status == 200 and (r.json or {}).get("valid") is False, r.text[:200])
    r = client.post("/api/github/verify", {"secret": secret, "code": plus2, "window": 2})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("window=2 接受 +2 窗验证码（偏移 +2）",
            r.status == 200 and j.get("valid") is True and j.get("matchedOffset") == 2 and j.get("reason") == "VALID_NEXT", j)
    r = client.post("/api/github/verify", {"secret": secret, "code": minus2, "window": 2})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("window=2 接受 -2 窗验证码（偏移 -2）",
            r.status == 200 and j.get("valid") is True and j.get("matchedOffset") == -2 and j.get("reason") == "VALID_PREVIOUS", j)
    r = client.post("/api/github/verify", {"secret": secret, "code": plus3, "window": 2})
    s.check("window=2 拒绝 +3 窗验证码", r.status == 200 and (r.json or {}).get("valid") is False, r.text[:200])

    blocked = {cur, prev, nxt, plus2, minus2}
    wrong_num = int(cur)
    wrong = "000000"
    for _ in range(20):
        wrong_num = (wrong_num + 1) % 1000000
        wrong = str(wrong_num).zfill(6)
        if wrong not in blocked:
            break
    r = client.post("/api/github/verify", {"secret": secret, "code": wrong, "window": 2})
    s.check("错误验证码在 window=2 下仍返回 valid=false（%s）" % wrong,
            r.status == 200 and (r.json or {}).get("valid") is False and (r.json or {}).get("reason") == "CODE_MISMATCH"
            and (r.json or {}).get("matchedOffset") is None, r.text[:200])

    r = client.post("/api/github/verify", {"secret": secret, "code": prev[:3] + " " + prev[3:], "window": 1})
    s.check("输入带空格的验证码可被接受（偏移 -1）", r.status == 200 and (r.json or {}).get("valid") is True
            and (r.json or {}).get("matchedOffset") == -1, r.text[:200])
    r = client.post("/api/github/verify", {"secret": secret, "code": cur[:3] + "-" + cur[3:], "window": 0})
    s.check("输入带连字符的当前验证码可被接受（偏移 0）", r.status == 200 and (r.json or {}).get("valid") is True
            and (r.json or {}).get("matchedOffset") == 0, r.text[:200])
    r = client.post("/api/github/verify", {"secret": secret, "code": prev})
    s.check("省略 window 时默认 ±1（上一窗通过，偏移 -1）",
            r.status == 200 and (r.json or {}).get("valid") is True and (r.json or {}).get("matchedOffset") == -1
            and (r.json or {}).get("window") == 1, r.text[:200])

    r = client.post("/api/github/verify", {"secret": secret, "code": plus3, "window": 0,
                                           "timestamp": int(server_base + 90000)})
    s.check("verify 忽略客户端 timestamp 注入（未来窗验证码仍判无效）",
            r.status == 200 and (r.json or {}).get("valid") is False, r.text[:200])

    r = client.post("/api/github/verify", {"secret": secret, "code": "12345", "window": 1})
    s.check_error("5 位验证码 -> 400 INVALID_CODE", r, 400, "INVALID_CODE")
    r = client.post("/api/github/verify", {"secret": secret, "code": "abcdef", "window": 1})
    s.check_error("非数字验证码 -> 400 INVALID_CODE", r, 400, "INVALID_CODE")
    r = client.post("/api/github/verify", {"secret": secret, "code": "", "window": 1})
    s.check_error("空验证码 -> 400 INVALID_CODE", r, 400, "INVALID_CODE")
    r = client.post("/api/github/verify", {"secret": secret, "window": 1})
    s.check_error("缺少 code -> 400 MISSING_FIELD", r, 400, "MISSING_FIELD")
    r = client.post("/api/github/verify", {"secret": secret, "code": 123456, "window": 1})
    s.check_error("code 为数字类型 -> 400 INVALID_FIELD", r, 400, "INVALID_FIELD")
    for bad_window in [-1, 3, 1.5, "1", True]:
        r = client.post("/api/github/verify", {"secret": secret, "code": cur, "window": bad_window})
        s.check_error("非法 window=%r -> 400 INVALID_WINDOW" % (bad_window,), r, 400, "INVALID_WINDOW")
    r = client.post("/api/github/verify", {"secret": "INVALID!", "code": cur, "window": 1})
    s.check_error("非法 secret -> 400 INVALID_SECRET", r, 400, "INVALID_SECRET")


def section_parse(s):
    log = s.log
    log.section("5. otpauth URI 解析（/api/totp/parse）")
    client = s.api

    uri = ("otpauth://totp/GitHub:alice?issuer=GitHub&secret=JBSWY3DPEHPK3PXP"
           "&algorithm=SHA1&digits=6&period=30")
    r = client.post("/api/totp/parse", {"uri": uri})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("完整 GitHub URI 解析字段正确",
            r.status == 200 and j.get("name") == "GitHub · alice" and j.get("issuer") == "GitHub"
            and j.get("account") == "alice" and j.get("secret") == DEMO_SECRET and j.get("algorithm") == "SHA1"
            and j.get("digits") == 6 and j.get("period") == 30 and j.get("githubCompatible") is True
            and j.get("warnings") == [], j)

    r = client.post("/api/totp/parse", {"uri": "OTPAUTH://TOTP/GitHub:alice?secret=jbsw%20y3dp-ehpk%203pxp"})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("缺省 algorithm/digits/period 默认 SHA1/6/30 且兼容 GitHub",
            r.status == 200 and j.get("algorithm") == "SHA1" and j.get("digits") == 6 and j.get("period") == 30
            and j.get("secret") == DEMO_SECRET and j.get("githubCompatible") is True, j)

    r = client.post("/api/totp/parse", {
        "uri": "otpauth://totp/GitHub%3Aalice%40example.com?issuer=GitHub&secret=MZXW6YTBOI%3D%3D%3D%3D%3D%3D"})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("百分号编码的标签与填充 secret 正确解析",
            r.status == 200 and j.get("name") == "GitHub · alice@example.com" and j.get("secret") == "MZXW6YTBOI", j)

    r = client.post("/api/totp/parse", {
        "uri": "otpauth://totp/ACME%20Corp:alice%2Btest?issuer=ACME%20Corp&secret=JBSWY3DPEHPK3PXP"})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("标签中 '+' 字面量保留且名称拼接正确",
            r.status == 200 and j.get("name") == "ACME Corp · alice+test" and j.get("account") == "alice+test", j)

    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/GitHub:%E4%B8%AD%E6%96%87%E8%B4%A6%E5%8F%B7?secret=JBSWY3DPEHPK3PXP"})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("UTF-8 中文账号标签正确解析", r.status == 200 and j.get("name") == "GitHub · 中文账号", j)

    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP"})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("未提供 issuer 时默认 GitHub 且不重复拼接", r.status == 200 and j.get("issuer") == "GitHub"
            and j.get("name") == "GitHub · alice", j)

    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/Old:alice?issuer=New&secret=JBSWY3DPEHPK3PXP"})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("查询参数 issuer 优先于标签前缀", r.status == 200 and j.get("issuer") == "New"
            and j.get("account") == "alice" and j.get("name") == "New · alice", j)

    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-1"})
    s.check("算法别名 SHA-1 归一为 SHA1 并判定兼容", r.status == 200 and (r.json or {}).get("algorithm") == "SHA1"
            and (r.json or {}).get("githubCompatible") is True, r.text[:200])

    r = client.post("/api/totp/parse", {
        "uri": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60"})
    j = r.json if isinstance(r.json, dict) else {}
    warnings = j.get("warnings") if isinstance(j.get("warnings"), list) else []
    s.check("非 GitHub 参数（SHA256/8 位/60 秒）返回 githubCompatible=false 与三条告警",
            r.status == 200 and j.get("githubCompatible") is False and j.get("algorithm") == "SHA256"
            and j.get("digits") == 8 and j.get("period") == 60 and len(warnings) == 3, j)

    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=7"})
    j = r.json if isinstance(r.json, dict) else {}
    s.check("仅 digits=7 时不兼容且仅一条告警", r.status == 200 and j.get("githubCompatible") is False
            and len(j.get("warnings") or []) == 1, j)

    r = client.post("/api/totp/parse", {"uri": "otpauth://hotp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&counter=1"})
    s.check_error("HOTP 链接 -> 400 UNSUPPORTED_OTPAUTH_TYPE", r, 400, "UNSUPPORTED_OTPAUTH_TYPE")
    r = client.post("/api/totp/parse", {"uri": "https://github.com/"})
    s.check_error("非 otpauth 协议 -> 400 INVALID_OTPAUTH", r, 400, "INVALID_OTPAUTH")
    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/GitHub:alice"})
    s.check_error("缺少 secret -> 400 INVALID_SECRET", r, 400, "INVALID_SECRET")
    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/GitHub:alice?secret=INVALID!SECRET"})
    s.check_error("secret 非 Base32 -> 400 INVALID_SECRET", r, 400, "INVALID_SECRET")
    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"})
    s.check_error("不支持的哈希算法 -> 400 INVALID_OTPAUTH", r, 400, "INVALID_OTPAUTH")
    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=5"})
    s.check_error("digits=5 -> 400 INVALID_OTPAUTH", r, 400, "INVALID_OTPAUTH")
    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=0"})
    s.check_error("period=0 -> 400 INVALID_OTPAUTH", r, 400, "INVALID_OTPAUTH")
    r = client.post("/api/totp/parse", {"uri": "otpauth://totp/%ZZ?secret=JBSWY3DPEHPK3PXP"})
    s.check_error("非法百分号编码 -> 400 INVALID_OTPAUTH", r, 400, "INVALID_OTPAUTH")
    r = client.post("/api/totp/parse", {})
    s.check_error("缺少 uri 字段 -> 400 MISSING_FIELD", r, 400, "MISSING_FIELD")
    r = client.post("/api/totp/parse", {"uri": ""})
    s.check_error("空 uri -> 400 INVALID_OTPAUTH", r, 400, "INVALID_OTPAUTH")


def section_http_semantics(s):
    log = s.log
    log.section("6. HTTP 语义、请求限制与错误映射（后端 API）")
    client = s.api
    allowed = s.allowed_origin

    r = client.get("/api/totp/generate")
    s.check("GET /api/totp/generate -> 405 METHOD_NOT_ALLOWED 且 Allow: POST",
            r.status == 405 and r.error_code() == "METHOD_NOT_ALLOWED" and r.header("allow") == "POST",
            "status=%s allow=%s" % (r.status, r.header("allow")))
    r = client.post("/api/health", {})
    s.check("POST /api/health -> 405 且 Allow: GET", r.status == 405 and r.error_code() == "METHOD_NOT_ALLOWED"
            and r.header("allow") == "GET", "status=%s allow=%s" % (r.status, r.header("allow")))
    r = client.request("DELETE", "/api/totp/parse")
    s.check("DELETE /api/totp/parse -> 405", r.status == 405 and r.error_code() == "METHOD_NOT_ALLOWED", r.status)
    r = client.get("/api/unknown")
    s.check_error("未知 API 路径 -> 404 NOT_FOUND", r, 404, "NOT_FOUND")

    raw_json = json.dumps({"secret": DEMO_SECRET, "timestamp": 59000})
    r = client.request("POST", "/api/totp/generate", raw=raw_json)
    s.check_error("缺少 Content-Type -> 415 UNSUPPORTED_MEDIA_TYPE", r, 415, "UNSUPPORTED_MEDIA_TYPE")
    r = client.request("POST", "/api/totp/generate", raw=raw_json, headers={"Content-Type": "text/plain"})
    s.check_error("Content-Type: text/plain -> 415 UNSUPPORTED_MEDIA_TYPE", r, 415, "UNSUPPORTED_MEDIA_TYPE")
    r = client.request("POST", "/api/totp/generate", raw='{"secret":', headers={"Content-Type": "application/json"})
    s.check_error("非法 JSON -> 400 INVALID_JSON", r, 400, "INVALID_JSON")
    r = client.request("POST", "/api/totp/generate", raw="", headers={"Content-Type": "application/json"})
    s.check_error("空请求体 -> 400 INVALID_JSON", r, 400, "INVALID_JSON")
    r = client.post("/api/totp/generate", [])
    s.check_error("JSON 数组请求体 -> 400 INVALID_BODY", r, 400, "INVALID_BODY")
    big = json.dumps({"secret": "A" * 17000})
    r = client.request("POST", "/api/totp/generate", raw=big, headers={"Content-Type": "application/json"})
    s.check_error("超过 16KB 请求体 -> 413 PAYLOAD_TOO_LARGE", r, 413, "PAYLOAD_TOO_LARGE")
    r = client.request("POST", "/api/totp/generate", raw='{"secret":"JBSWY3DPEHPK3PXP"} extra',
                       headers={"Content-Type": "application/json"})
    s.check_error("JSON 尾部多余内容 -> 400 INVALID_JSON", r, 400, "INVALID_JSON")
    r = client.request("POST", "/api/totp/generate", raw='{"secret":"\\ud800"}', headers={"Content-Type": "application/json"})
    s.check("畸形代理对转义作为字符串处理并返回 400 而非 500", r.status == 400, "status=%s body=%s" % (r.status, r.text[:160]))
    # 带允许来源的错误请求：CORS 头必须保留，否则浏览器前端读不到错误原因
    r = client.request("POST", "/api/totp/generate", raw=raw_json,
                       headers={"Content-Type": "text/plain", "Origin": allowed})
    s.check("带允许 Origin 的 415 错误响应仍带 ACAO", r.status == 415 and r.error_code() == "UNSUPPORTED_MEDIA_TYPE"
            and r.header("access-control-allow-origin") == allowed, r.headers)
    r = client.get("/api/unknown", headers={"Origin": allowed})
    s.check("带允许 Origin 的 404 错误响应仍带 ACAO", r.status == 404 and r.error_code() == "NOT_FOUND"
            and r.header("access-control-allow-origin") == allowed, r.headers)


def section_frontend(s):
    log = s.log
    log.section("7. 独立前端静态服务（frontend/server.js）与资源安全")
    web = s.web
    expected_api = s.api.base_url

    r = web.get("/")
    html = r.text
    s.check("前端 GET / 返回 200 text/html", r.status == 200 and r.header("content-type").startswith("text/html"), r.status)
    s.check("首页包含标题与关键界面元素",
            "GitHub 2FA Validator" in html and "验证 2FA" in html and 'id="cardsGrid"' in html
            and 'id="verifyModal"' in html and "前后端分离" in html, "len=%d" % len(html))
    s.check("index.html 在 app.js 之前加载 /config.js，静态资源均为同源本地路径且无内联事件",
            html.find('<script src="/config.js"></script>') > 0
            and html.find('<script src="/config.js"></script>') < html.find('/assets/js/app.js')
            and '/assets/vendor/jsqr/jsQR.js' in html and 'src="http' not in html
            and 'href="http' not in html.split('<body')[0] and 'onclick=' not in html,
            "config.js 或资源引用不符")
    frontend_csp = r.header("content-security-policy")
    s.check("前端 CSP：script-src 'self'，connect-src 允许 'self' 与后端 API 来源",
            "script-src 'self'" in frontend_csp and "connect-src 'self' " + expected_api in frontend_csp
            and "frame-ancestors 'none'" in frontend_csp, frontend_csp)
    s.check("前端安全响应头齐全（nosniff / DENY / no-referrer / Permissions-Policy / no-cache）",
            r.header("x-content-type-options") == "nosniff" and r.header("x-frame-options") == "DENY"
            and r.header("referrer-policy") == "no-referrer" and "camera=(self)" in r.header("permissions-policy")
            and r.header("cache-control") == "no-cache", r.headers)

    r = web.get("/config.js")
    s.check("前端 /config.js 由 --api-base 动态生成（指向独立测试后端 %s）" % expected_api,
            r.status == 200 and r.header("content-type").startswith("application/javascript")
            and ('apiBase: "' + expected_api + '"') in r.text and "http://127.0.0.1:8080" not in r.text,
            "status=%s body=%s" % (r.status, r.text[:200]))

    assets = [
        ("/assets/css/app.css", "text/css"),
        ("/assets/js/app.js", "application/javascript"),
        ("/assets/js/api.js", "application/javascript"),
        ("/assets/js/store.js", "application/javascript"),
        ("/assets/js/theme.js", "application/javascript"),
        ("/assets/vendor/qrcode-generator/qrcode.js", "application/javascript"),
        ("/assets/vendor/jsqr/jsQR.js", "application/javascript"),
        ("/assets/fonts/RobotoCondensed-Regular.woff2", "font/woff2"),
        ("/assets/fonts/RobotoCondensed-Bold.woff2", "font/woff2"),
        ("/assets/fonts/OFL.txt", "text/plain"),
        ("/assets/img/favicon.svg", "image/svg+xml"),
        ("/assets/img/logo.svg", "image/svg+xml"),
    ]
    for path, expected_type in assets:
        r = web.get(path)
        s.check("前端 GET %s -> 200 %s" % (path, expected_type),
                r.status == 200 and r.header("content-type").startswith(expected_type) and len(r.raw) > 100,
                "status=%s type=%s len=%d" % (r.status, r.header("content-type"), len(r.raw)))

    r = web.get("/index.html")
    s.check("前端 GET /index.html -> 200", r.status == 200, r.status)
    r = web.head("/")
    s.check("前端 HEAD / -> 200、无响应体、带 Content-Length 与 Content-Type",
            r.status == 200 and r.raw == b"" and int(r.header("content-length", "0")) > 5000
            and r.header("content-type").startswith("text/html"),
            "status=%s len=%s cl=%s" % (r.status, len(r.raw), r.header("content-length")))
    r = web.post("/", raw="x")
    s.check("前端 POST / -> 405 且 Allow: GET, HEAD", r.status == 405 and r.header("allow") == "GET, HEAD"
            and r.error_code() == "METHOD_NOT_ALLOWED", "status=%s allow=%s" % (r.status, r.header("allow")))
    r = web.request("DELETE", "/index.html")
    s.check("前端 DELETE /index.html -> 405", r.status == 405 and r.error_code() == "METHOD_NOT_ALLOWED", r.status)

    # 前端静态服务不代理后端 API
    r = web.get("/api/health")
    s.check("前端服务不代理 API：GET /api/health -> 404（应直接访问后端 %s）" % expected_api,
            r.status == 404 and r.error_code() == "NOT_FOUND", "status=%s" % r.status)

    blocked_paths = [
        "/server.js",
        "/package.json",
        "/../README.md",
        "/%2e%2e/README.md",
        "/%2e%2e%2fREADME.md",
        "/assets/../../backend/src/main/java/com/githubvalidator/server/AppInfo.java",
        "/assets/%2e%2e/%2e%2e/VERSION",
        "/..%5c..%5cVERSION",
        "/.%2e/.git/config",
        "/.git/config",
        "/assets/",
        "/assets/js/",
        "/assets/js/not-exist.js",
        "/not-exist.html",
    ]
    for path in blocked_paths:
        r = web.get(path)
        s.check("前端拒绝/不存在：GET %s -> 404" % path, r.status == 404, "status=%s body=%s" % (r.status, r.text[:80]))
    r = web.get("/assets/..%5c..%5cVERSION")
    s.check("前端编码反斜杠路径 -> 404 且不泄漏 VERSION", r.status == 404 and read_version().encode("utf-8") not in r.raw,
            "status=%s" % r.status)


def section_logs(s, server_log, frontend_log):
    log = s.log
    log.section("8. 后端/前端日志（按日期目录）与敏感信息脱敏")
    expected_version = read_version()
    today = datetime.now().strftime("%Y-%m-%d")
    time.sleep(0.25)

    s.check("集成测试日志按日期目录存放（YYYY-MM-DD/integration-test.log）",
            bool(s.log.path) and os.path.basename(os.path.dirname(os.path.abspath(s.log.path))) == today
            and os.path.basename(s.log.path) == "integration-test.log", s.log.path)

    if server_log and os.path.isfile(server_log):
        with open(server_log, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        backend_parent = os.path.basename(os.path.dirname(os.path.abspath(server_log)))
        backend_name = os.path.basename(server_log)
        backend_marker = os.sep + "logs" + os.sep + today + os.sep + backend_name
        s.check("后端日志按日期目录存放：%s/%s" % (today, backend_name),
                backend_parent == today and backend_name.endswith(".log"), server_log)
        s.check("后端日志启动信息记录实际日期日志文件路径", backend_marker in content, "期望包含 " + backend_marker + "，日志开头: " + content[:260])
        s.check("后端日志记录启动信息、版本、纯 API 模式与 CORS 白名单",
                ("GitHub 2FA Validator v" + expected_version) in content and "纯 API" in content
                and ("CORS 允许的前端来源: [" + s.allowed_origin) in content, content[:240])
        s.check("后端日志记录健康检查、校验、CORS 预检与拒绝请求",
                "GET /api/health -> 200" in content and "POST /api/github/verify -> 200" in content
                and "OPTIONS /api/github/verify -> 204" in content and "OPTIONS /api/health -> 405" in content
                and "-> 403 " in content and "-> 413 " in content and "-> 415 " in content and "from 127.0.0.1" in content, "")
        s.check("后端日志不包含任何密钥（demo / RFC / GitHub 形态）与请求体字段",
                DEMO_SECRET not in content and RFC_SECRET not in content and GITHUB_LIKE_SECRET not in content
                and '"secret"' not in content, "found secret-like content in backend log")
    else:
        s.check("后端日志文件存在", False, server_log or "(未指定 --server-log)")

    if frontend_log and os.path.isfile(frontend_log):
        with open(frontend_log, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        frontend_parent = os.path.basename(os.path.dirname(os.path.abspath(frontend_log)))
        frontend_name = os.path.basename(frontend_log)
        frontend_marker = os.sep + "logs" + os.sep + today + os.sep + frontend_name
        s.check("前端日志按日期目录存放：%s/%s" % (today, frontend_name),
                frontend_parent == today and frontend_name.endswith(".log"), frontend_log)
        s.check("前端日志启动信息记录实际日期日志文件路径", frontend_marker in content, "期望包含 " + frontend_marker + "，日志开头: " + content[:260])
        s.check("前端日志记录启动信息、版本与 API 根地址",
                ("GitHub 2FA Validator Frontend v" + expected_version) in content
                and ("API 根地址 (window.GITHUB_2FA_CONFIG.apiBase): " + s.api.base_url) in content, content[:240])
        s.check("前端日志记录首页、动态 config.js、静态资源与 405 请求",
                "GET / -> 200" in content and "GET /config.js -> 200" in content
                and "GET /assets/js/app.js -> 200" in content and "POST / -> 405" in content, "")
        s.check("前端日志不包含任何密钥（静态服务不接触 TOTP 密钥）",
                DEMO_SECRET not in content and RFC_SECRET not in content and GITHUB_LIKE_SECRET not in content
                and '"secret"' not in content, "found secret-like content in frontend log")
    else:
        s.check("前端日志文件存在", False, frontend_log or "(未指定 --frontend-log)")


# --------------------------------------------------------------------------- 主流程

def parse_args(argv):
    parser = argparse.ArgumentParser(description="GitHub 2FA Validator 前后端分离集成测试")
    parser.add_argument("--api-base", default="http://127.0.0.1:18080", help="测试后端 API 地址")
    parser.add_argument("--frontend-base", default="http://127.0.0.1:15173", help="测试前端静态服务地址")
    parser.add_argument("--allowed-origin", default="http://127.0.0.1:15173", help="后端 CORS 白名单中的前端来源")
    parser.add_argument("--log", default="logs/integration-test.log", help="测试日志文件")
    parser.add_argument("--server-log", default="", help="被测后端日志文件（用于脱敏断言）")
    parser.add_argument("--frontend-log", default="", help="被测前端日志文件（用于静态服务与脱敏断言）")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    log = TestLog(args.log)
    exit_code = 1
    suite = None
    try:
        log._write("GitHub 2FA Validator 前后端分离集成测试")
        log._write("开始时间: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        log._write("后端 API: %s" % args.api_base)
        log._write("前端静态服务: %s" % args.frontend_base)
        log._write("CORS 白名单来源: %s" % args.allowed_origin)
        log.info("独立 TOTP 实现：Python hmac/hashlib/base64（不复用被测 Java 代码）")

        log_ = log
        api_client = Client(args.api_base, log_, "API")
        web_client = Client(args.frontend_base, log_, "WEB")
        suite = Suite(api_client, web_client, args.allowed_origin, log)

        section_health_and_api_only(suite)
        section_cors(suite)
        section_generate(suite)
        section_verify(suite)
        section_parse(suite)
        section_http_semantics(suite)
        section_frontend(suite)
        section_logs(suite, args.server_log, args.frontend_log)

        log._write("")
        log._write("=" * 78)
        log._write("测试汇总: 共 %d 项，通过 %d，失败 %d" % (suite.total, suite.passed, suite.failed))
        log._write("结束时间: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        exit_code = 0 if suite.failed == 0 else 1
    except Exception:
        log._write("")
        log._write("[ERROR] 测试执行中断：")
        for line in traceback.format_exc().rstrip().splitlines():
            log._write("  " + line)
        if suite is not None:
            log._write("已执行 %d 项：通过 %d，失败 %d；其余用例未执行" % (suite.total, suite.passed, suite.failed))
        exit_code = 1
    finally:
        log.close()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
