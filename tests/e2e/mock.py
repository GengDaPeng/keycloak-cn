"""Independent local contracts for SMS carriers and browser identity providers."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Event, Thread
from socketserver import StreamRequestHandler, ThreadingTCPServer
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

FIXTURE = os.environ["E2E_FIXTURE"]
ORIGIN = os.environ["E2E_ORIGIN"]
CLIENT_SECRET = os.environ["E2E_IDP_SECRET"]
ALIYUN_SECRET = os.environ["E2E_ALIYUN_SECRET"]
WEBHOOK_SECRET = os.environ["E2E_WEBHOOK_SECRET"]
CONSENT_SECRET = os.environ.get("E2E_CONSENT_SECRET", "")
SIGNED_HEADERS = [
    "host", "x-acs-action", "x-acs-content-sha256", "x-acs-date",
    "x-acs-signature-nonce", "x-acs-version",
]
PROVIDERS = {"wechat", "dingtalk", "wecom", "feishu"}


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def hexhash(value):
    return hashlib.sha256(value).hexdigest()


def signature(secret, value):
    return hmac.new(secret.encode(), value, hashlib.sha256).hexdigest()


class State:
    def __init__(self):
        self.lock = Lock()
        self.sms = {}
        self.counts = Counter()
        self.codes = {}
        self.access_tokens = {}
        self.nonces = set()
        self.variants = {}
        self.consent_accept_status = 200
        self.consent_linked = {}
        self.webhook_status = {}
        self.security_events = []
        self.security_event_status = {}
        self.security_event_subject_status = {}

    def count(self, label):
        self.counts[label] += 1

    def deliver(self, provider, phone, code, request_id, scene):
        require(re.fullmatch(r"1[3-9][0-9]{9}", phone), "invalid phone")
        require(re.fullmatch(r"[0-9]{6}", code), "invalid SMS code")
        require(request_id not in self.nonces, "reused delivery nonce")
        self.nonces.add(request_id)
        self.count(provider)
        self.sms[phone] = {"code": code, "provider": provider, "requestId": request_id, "scene": scene}


STATE = State()
SLOW_SEND = Event()
POOL_SEND = Event()


class Mock(BaseHTTPRequestHandler):
    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def dispatch(self):
        path = urlsplit(self.path)
        pairs = parse_qsl(path.query, keep_blank_values=True, strict_parsing=True)
        query = dict(pairs)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.deferred_ack = None
        self.receipt_gate = SLOW_SEND
        if path.path == "/mock/release-delivery" and hmac.compare_digest(self.headers.get("X-E2E-Fixture", ""), FIXTURE):
            SLOW_SEND.set()
            self.reply(200, {})
            return
        try:
            require(len(query) == len(pairs), "duplicate query fields")
            with STATE.lock:
                self.handle_request(path.path, path.query, query, body)
            if self.deferred_ack is not None:
                # Release the state lock so the test can inspect accepted SMS while the HTTP receipt is pending.
                if self.receipt_gate.wait(10):
                    self.reply(*self.deferred_ack)
                else:
                    self.reply(503, {})
        except (ValueError, KeyError, TypeError) as error:
            self.reply(400, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError):
            pass

    def handle_request(self, path, raw_query, query, body):
        if path == "/mock/ready":
            self.reply(200, {"ready": True})
        elif path == "/app":
            self.raw(200, b"<!doctype html><title>OIDC client</title><main>Signed in</main>", "text/html")
        elif path == "/mock/brand.svg":
            self.raw(200, b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 900"><path fill="#24584f" d="M0 0h800v900H0z"/><circle fill="#78cfb3" cx="400" cy="450" r="190"/><path fill="#16534c" d="m290 460 110-140 110 140-110 140z"/></svg>', "image/svg+xml")
        elif path == "/mock/feishu/oauth/v3/token":
            self.token("feishu", query, body)
        elif path in {"/mock/stats", "/mock/sms", "/mock/control", "/mock/consent-control", "/mock/consent-linked", "/mock/webhook-mode", "/mock/security-events-mode", "/mock/security-events-log"}:
            require(hmac.compare_digest(self.headers.get("X-E2E-Fixture", ""), FIXTURE), "fixture access")
            if path.endswith("/stats"):
                self.reply(200, dict(STATE.counts))
            elif path.endswith("/sms"):
                self.reply(200, STATE.sms.get(query["phone"]))
            elif path.endswith("/consent-control"):
                data = json.loads(body)
                STATE.consent_accept_status = int(data.get("acceptStatus", 200))
                self.reply(200, {})
            elif path.endswith("/consent-linked"):
                self.reply(200, STATE.consent_linked.get(query["ref"]))
            elif path.endswith("/webhook-mode"):
                data = json.loads(body)
                if data.get("status") is None:
                    STATE.webhook_status.pop(data["phone"], None)
                else:
                    STATE.webhook_status[data["phone"]] = int(data["status"])
                self.reply(200, {})
            elif path.endswith("/security-events-mode"):
                data = json.loads(body)
                target = data["target"]
                require(target in {"platform", "school-a"}, "unknown security event target")
                subject = data.get("subject")
                if subject:
                    key = (target, subject)
                    if data.get("status") is None:
                        STATE.security_event_subject_status.pop(key, None)
                    else:
                        STATE.security_event_subject_status[key] = int(data["status"])
                else:
                    if data.get("status") is None:
                        STATE.security_event_status.pop(target, None)
                    else:
                        STATE.security_event_status[target] = int(data["status"])
                self.reply(200, {})
            elif path.endswith("/security-events-log"):
                self.reply(200, list(STATE.security_events))
            else:
                data = json.loads(body)
                require(data["provider"] in PROVIDERS, "unknown fixture provider")
                STATE.variants[data["provider"]] = data["variant"]
                self.reply(200, {})
        elif path in {"/mock/security-events/platform", "/mock/security-events/school-a"}:
            self.security_event(path.rsplit("/", 1)[1], body)
        elif path in {"/mock/consent/policies", "/mock/consent/accept", "/mock/consent/linked"}:
            self.consent(path, body)
        elif path == "/mock/aliyun":
            self.aliyun(raw_query, query, body)
        elif path == "/mock/webhook":
            self.webhook(body)
        else:
            _, _, provider, action = path.split("/")
            require(provider in PROVIDERS, "unknown provider")
            if action == "authorize":
                self.authorize(provider, query)
            elif action == "token" and provider != "feishu":
                self.token(provider, query, body)
            elif action == "user":
                self.user(provider, query)
            else:
                self.reply(404, {})

    def aliyun(self, raw_query, query, body):
        require(self.command == "POST" and not body, "expected empty POST")
        require(query.keys() == {"PhoneNumbers", "SignName", "TemplateCode", "TemplateParam"}, "invalid SendSms parameters")
        require(query["SignName"] == "本地 E2E + 品牌" and query["TemplateCode"] == "SMS_E2E", "wrong template")
        canonical_query = "&".join(f"{quote(k, safe='~')}={quote(v, safe='~')}" for k, v in sorted(query.items()))
        require(raw_query == canonical_query, "query order or percent-encoding mismatch")
        require(self.headers["x-acs-action"] == "SendSms" and self.headers["x-acs-version"] == "2017-05-25", "wrong operation")
        date = datetime.strptime(self.headers["x-acs-date"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        require(abs((date - datetime.now(timezone.utc)).total_seconds()) < 90, "wrong signature date")
        payload_hash = hexhash(body)
        require(self.headers["x-acs-content-sha256"] == payload_hash, "wrong payload hash")
        signed = ";".join(SIGNED_HEADERS)
        header_block = "".join(f"{name}:{self.headers[name].strip()}\n" for name in SIGNED_HEADERS)
        canonical_request = "\n".join([self.command, "/mock/aliyun", canonical_query, header_block, signed, payload_hash])
        digest = signature(ALIYUN_SECRET, ("ACS3-HMAC-SHA256\n" + hexhash(canonical_request.encode())).encode())
        expected = f"ACS3-HMAC-SHA256 Credential=e2e-aliyun,SignedHeaders={signed},Signature={digest}"
        require(hmac.compare_digest(self.headers["Authorization"], expected), "ACS3 signature mismatch")
        nonce = self.headers["x-acs-signature-nonce"]
        require(re.fullmatch("[a-f0-9]{32}", nonce), "bad nonce")
        STATE.deliver("aliyun", query["PhoneNumbers"], json.loads(query["TemplateParam"])["code"], nonce, "login")
        if query["PhoneNumbers"] == "13900001013":
            self.deferred_ack = (200, {"Code": "OK"})
            STATE.count("waitingDelivery")
        else:
            self.reply(200, {"Code": "OK"})

    def webhook(self, body):
        require(self.command == "POST" and self.headers["Content-Type"] == "application/json", "invalid webhook method or media type")
        data = json.loads(body)
        require(data.keys() == {"requestId", "timestamp", "phone", "code", "scene", "ttlSeconds"}, "unexpected webhook fields")
        timestamp = self.headers["X-Keycloak-CN-Timestamp"]
        request_id = self.headers["X-Keycloak-CN-Request-Id"]
        require(abs(int(timestamp) - datetime.now(timezone.utc).timestamp()) < 90, "webhook timestamp outside window")
        require(re.fullmatch("[a-f0-9]{32}", request_id), "invalid request id")
        require((int(timestamp), request_id) == (data["timestamp"], data["requestId"]), "header/body mismatch")
        require(data["ttlSeconds"] == 300 and data["scene"] in {"login", "own-phone", "app-login", "phone-change-old", "phone-change-new"}, "invalid webhook metadata")
        signed = f"{timestamp}.{request_id}.".encode() + body
        expected = "sha256=" + signature(WEBHOOK_SECRET, signed)
        require(hmac.compare_digest(self.headers["X-Keycloak-CN-Signature"], expected), "webhook signature mismatch")
        forced_status = STATE.webhook_status.get(data["phone"])
        if forced_status is not None:
            self.reply(forced_status, {"error": "forced"})
            return
        STATE.deliver("webhook", data["phone"], data["code"], request_id, data["scene"])
        if data["scene"] == "own-phone" and data["phone"] == "13900001041":
            SLOW_SEND.clear()
            self.deferred_ack = (204, None)
        elif data["scene"] == "own-phone" and re.fullmatch(r"1390000120[0-5]", data["phone"]):
            # The first four send requests must all reach the carrier before any can complete.
            STATE.count("poolDeliveries")
            if STATE.counts["poolDeliveries"] == 4:
                POOL_SEND.set()
            self.receipt_gate = POOL_SEND
            self.deferred_ack = (204, None)
        else:
            self.reply(204, None)

    def security_event(self, target, body):
        require(self.command == "POST" and self.headers["Content-Type"] == "application/json", "invalid security event method or media type")
        require(json.loads(body) == {}, "security event body must be empty JSON object")
        auth = self.headers.get("Authorization", "")
        require(auth.startswith("Bearer "), "missing Bearer token")
        token = auth.removeprefix("Bearer ")
        parts = token.split(".")
        require(len(parts) == 3, "invalid compact JWS")
        def b64json(segment):
            padded = segment + "=" * (-len(segment) % 4)
            return json.loads(base64.urlsafe_b64decode(padded))
        header = b64json(parts[0])
        claims = b64json(parts[1])
        require(set(header.keys()) == {"alg", "kid", "typ"}, "unexpected JWS header keys")
        require(header["alg"] == "EdDSA" and header["kid"] == "e2e-secevent-1" and header["typ"] == "secevent+jwt", "invalid JWS header")
        expected_keys = {
            "iss", "aud", "iat", "exp", "jti",
            "schemaVersion", "eventId", "sourceRef", "subject", "targetSchoolId",
            "scope", "eventType", "occurredAt", "stateVersion", "accountStatus",
            "revocationVersion", "revokedThrough",
        }
        require(set(claims.keys()) == expected_keys, "unexpected security event claim keys")
        expected_target_id = "PLATFORM" if target == "platform" else "org_000000000000000000000001"
        expected_aud = ("https://platform.e2e.test" if target == "platform" else "https://school-a.e2e.test") + "/api/v1/auth/security-events"
        require(claims["iss"] == "https://idp.e2e.test/realms/cn-example", "wrong iss")
        require(claims["aud"] == expected_aud, "wrong aud")
        require(claims["targetSchoolId"] == expected_target_id, "wrong targetSchoolId")
        require(claims["schemaVersion"] == 1 and claims["scope"] == "SOURCE_SUBJECT" and claims["sourceRef"] == "kc-e2e-main", "wrong fixed claims")
        now_sec = int(datetime.now(timezone.utc).timestamp())
        require(claims["exp"] - claims["iat"] == 300 and abs(now_sec - claims["iat"]) <= 30, "invalid token window")
        forced = STATE.security_event_subject_status.get(
            (target, claims["subject"]), STATE.security_event_status.get(target, 200))
        audit_ref = "aud_mock_" + secrets.token_hex(8) if forced == 200 else None
        STATE.count("securityEvent_" + target)
        STATE.security_events.append({
            "target": target,
            "status": forced,
            "token": token,
            "header": header,
            "claims": claims,
            "auditRef": audit_ref,
        })
        if forced == 200:
            self.reply(200, {
                "code": "OK",
                "data": {
                    "eventId": claims["eventId"],
                    "processingStatus": "APPLIED",
                    "outcome": "UPDATED",
                    "appliedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "auditRef": audit_ref,
                    "idempotentReplay": False,
                },
            })
        elif forced == 409:
            self.reply(409, {"code": "COMMON.STATE_CONFLICT", "data": {"reasonCode": "AUTH.SECURITY_EVENT_VERSION_CONFLICT"}})
        else:
            self.reply(forced, {"code": f"FORCED_{forced}"})

    def consent(self, path, body):
        timestamp = self.headers["X-Keycloak-CN-Timestamp"]
        request_id = self.headers["X-Keycloak-CN-Request-Id"]
        require(abs(int(timestamp) - datetime.now(timezone.utc).timestamp()) < 90, "consent timestamp outside window")
        require(re.fullmatch("[a-f0-9]{32}", request_id), "invalid consent request id")
        signed = f"{timestamp}.{request_id}.".encode() + body
        expected = "sha256=" + signature(CONSENT_SECRET, signed)
        require(hmac.compare_digest(self.headers["X-Keycloak-CN-Signature"], expected), "consent signature mismatch")
        if path == "/mock/consent/policies":
            require(self.command == "GET", "policies must be GET")
            STATE.count("consentPolicies")
            self.reply(200, {
                "terms": {"version": "terms-v2026", "title": "平台用户服务协议", "text": "本协议规范校内统一身份账号的使用。"},
                "privacy": {"version": "privacy-v2026", "title": "平台隐私保护政策", "text": "仅收集完成身份认证所必需的手机号信息。"},
            })
        elif path == "/mock/consent/accept":
            require(self.command == "POST", "accept must be POST")
            STATE.count("consentAccept")
            data = json.loads(body)
            require(data.get("channel") == "WEB", "expected WEB consent channel")
            require(re.fullmatch(r"reg_[a-f0-9]{32}", data["registrationRef"]), "invalid web registrationRef")
            if STATE.consent_accept_status != 200:
                self.reply(STATE.consent_accept_status, {"error": "unavailable"})
                return
            self.reply(200, {"status": "ACCEPTED", "registrationRef": data["registrationRef"]})
        elif path == "/mock/consent/linked":
            require(self.command == "POST", "linked must be POST")
            STATE.count("consentLinked")
            data = json.loads(body)
            STATE.consent_linked[data["registrationRef"]] = data
            self.reply(200, {"status": "LINKED"})

    def authorize(self, provider, query):
        require(self.command == "GET", "authorization must be GET")
        redirect = ORIGIN + f"/realms/cn-example/broker/{provider}/endpoint"
        require(query["redirect_uri"] == redirect and len(query["state"]) > 16, "missing callback or state")
        if provider == "wechat":
            require(query["appid"] == "wechat-app" and query["scope"] == "snsapi_login"
                    and query["response_type"] == "code", "wrong WeChat request")
        elif provider == "wecom":
            require(query["appid"] == "wecom-app" and query["agentid"] == "1000002", "wrong WeCom request")
            require(query.get("login_type") == "CorpApp" or query.get("scope") == "snsapi_base", "wrong WeCom mode")
        else:
            require(query["client_id"] == provider + "-app" and query["response_type"] == "code", "wrong OAuth request")
        code = secrets.token_urlsafe(20)
        variant = STATE.variants.pop(provider, "")
        STATE.codes[code] = (provider, variant)
        param = "authCode" if provider == "dingtalk" else "code"
        self.send_response(302)
        self.send_header("Location", redirect + "?" + urlencode({param: code, "state": query["state"]}))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def token(self, provider, query, body):
        STATE.count(provider + "Token")
        if provider == "wecom":
            require(self.command == "GET" and query == {"corpid": "wecom-app", "corpsecret": CLIENT_SECRET}, "wrong WeCom gettoken")
            self.reply(200, {"errcode": 0, "access_token": "wecom-token-" + str(STATE.counts["wecomToken"]), "expires_in": 7200})
            return
        if provider == "wechat":
            require(self.command == "GET" and query["appid"] == "wechat-app" and query["secret"] == CLIENT_SECRET, "wrong WeChat exchange")
            require(query["grant_type"] == "authorization_code", "wrong WeChat grant")
            code = query["code"]
        elif provider == "dingtalk":
            require(self.command == "POST" and self.headers["Content-Type"] == "application/json", "DingTalk needs JSON POST")
            data = json.loads(body)
            code = data["code"]
            require(data == {"clientId": "dingtalk-app", "clientSecret": CLIENT_SECRET, "code": code,
                             "grantType": "authorization_code"}, "wrong DingTalk exchange")
        else:
            require(self.command == "POST" and self.headers["Content-Type"].startswith("application/x-www-form-urlencoded"),
                    "Feishu needs form POST")
            data = dict(parse_qsl(body.decode()))
            code = data["code"]
            require(data == {"client_id": "feishu-app", "client_secret": CLIENT_SECRET, "code": code,
                             "grant_type": "authorization_code", "redirect_uri": ORIGIN + "/realms/cn-example/broker/feishu/endpoint"},
                    "wrong Feishu exchange")
        actual_provider, variant = STATE.codes.pop(code)
        require(actual_provider == provider, "code provider mismatch")
        access = secrets.token_urlsafe(20)
        if provider == "feishu" and variant == "existing-email":
            access = "e2e-stored-broker-token." + access
        STATE.access_tokens[access] = (provider, variant)
        if provider == "wechat":
            open_id = "wechat-open-second" if variant == "same-union" else "wechat-open"
            self.reply(200, {"access_token": access, "openid": open_id})
        elif provider == "dingtalk":
            self.reply(200, {"accessToken": access, "expireIn": 7200})
        else:
            self.reply(200, {"code": 0, "access_token": access, "token_type": "Bearer", "expires_in": 7200})

    def user(self, provider, query):
        require(self.command == "GET", "profile must be GET")
        STATE.count(provider + "User")
        if provider == "wecom":
            code = query["code"]
            actual, variant = STATE.codes[code]
            require(actual == provider, "code provider mismatch")
            require(query["access_token"] == "wecom-token-" + str(STATE.counts["wecomToken"]), "unknown WeCom access_token")
            if variant == "refresh":
                STATE.codes[code] = (actual, "")
                self.reply(200, {"errcode": 42001})
                return
            STATE.codes.pop(code)
            self.reply(200, {"errcode": 0, "userid": "member-e2e"} if variant != "external" else {"errcode": 0, "openid": "external-e2e"})
            return
        if provider == "wechat":
            access = query["access_token"]
        elif provider == "dingtalk":
            access = self.headers["x-acs-dingtalk-access-token"]
            require(access and self.headers.get("Authorization") is None, "wrong DingTalk token header")
        else:
            auth = self.headers["Authorization"]
            require(auth.startswith("Bearer "), "wrong Feishu authorization header")
            access = auth.removeprefix("Bearer ")
        actual, variant = STATE.access_tokens.pop(access)
        require(actual == provider, "access_token provider mismatch")
        if provider == "wechat":
            open_id = "wechat-open-second" if variant == "same-union" else "wechat-open"
            require(query["openid"] == open_id, "wrong WeChat openid query")
            data = {"openid": open_id, "nickname": "测试微信"}
            if variant != "missing-union":
                data["unionid"] = "wechat-union-e2e"
            self.reply(200, data)
        elif provider == "dingtalk":
            self.reply(200, {"unionId": "ding-union-e2e", "openId": "ding-open-e2e", "nick": "测试钉钉"})
        else:
            profile = {"open_id": "feishu-open-e2e", "name": "测试飞书"}
            if variant == "existing-email":
                profile.update(open_id="new-broker-id", email="demo@example.test")
            self.reply(200, {"code": 0, "data": profile})

    def reply(self, status, data):
        self.raw(status, json.dumps(data).encode() if status != 204 else b"", "application/json")

    def raw(self, status, data, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


class ResetMailbox(StreamRequestHandler):
    """Count reset emails accepted for the expected fixture account, discarding all content."""
    def handle(self):
        self.wfile.write(b"220 mock ESMTP ready\r\n")
        recipient = None
        for line in self.rfile:
            command = line.split(b" ", 1)[0].strip().upper()
            if command == b"DATA":
                self.wfile.write(b"354 Send message\r\n")
                for part in self.rfile:
                    if part == b".\r\n":
                        break
                if recipient == b"demo@example.test":
                    with STATE.lock:
                        STATE.count("resetEmail")
                if recipient in {b"second@example.test", b"pool-0@example.test"}:
                    with STATE.lock:
                        STATE.count("verificationEmail")
            elif command == b"RCPT":
                recipient = line.partition(b"<")[2].partition(b">")[0]
            elif command == b"QUIT":
                self.wfile.write(b"221 Closing\r\n")
                return
            self.wfile.write(b"250 OK\r\n")

mailbox = ThreadingTCPServer(("0.0.0.0", 1025), ResetMailbox)
Thread(target=mailbox.serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 9000), Mock).serve_forever()
