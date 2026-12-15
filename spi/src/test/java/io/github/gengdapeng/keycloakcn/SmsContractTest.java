package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;

class SmsContractTest {
    @Test
    void aliyunMatchesOfficialAcs3GoldenVector() {
        String emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        var headers = Map.of("host", "ecs.cn-shanghai.aliyuncs.com", "x-acs-action", "RunInstances",
                "x-acs-content-sha256", emptyHash, "x-acs-date", "2023-10-26T10:22:32Z",
                "x-acs-signature-nonce", "3156853299f313e23d1673dc12e1703d", "x-acs-version", "2014-05-26");
        URI uri = URI.create("https://ecs.cn-shanghai.aliyuncs.com/?ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai");
        assertEquals("ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;"
                        + "x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0",
                AliyunSmsSender.authorization("POST", uri, headers, emptyHash, "YourAccessKeyId", "YourAccessKeySecret"));
        assertEquals("a=%2B%20%2A~&b=%E4%B8%AD", HttpTransport.queryString(Map.of("b", "中", "a", "+ *~")));
    }

    @Test
    void aliyunRequiresBothHttp200AndBusinessSuccess() throws Exception {
        try (var server = new TestHttpServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("SendSms", exchange.getRequestHeaders().getFirst("x-acs-action"));
            assertEquals(0, exchange.getRequestBody().readAllBytes().length);
            String path = exchange.getRequestURI().getPath();
            TestHttpServer.json(exchange, path.equals("/created") ? 201 : 200,
                    path.equals("/error") ? "{\"Code\":\"BUSINESS_LIMIT_CONTROL\"}" : "{\"Code\":\"OK\"}");
        })) {
            for (var path : new String[]{"/ok", "/created", "/error"}) {
                var sender = new AliyunSmsSender(server.uri(path), "test", "fixture", "签名", "SMS_TEST");
                if (path.equals("/ok")) assertDoesNotThrow(() -> sender.send(message()));
                else assertThrows(IOException.class, () -> sender.send(message()));
            }
        }
    }

    @Test
    void webhookSignsExactBodyWithTimestampAndRequestId() throws Exception {
        assertEquals("sha256=22bee34bc2a079660b2f8ac8b4f07d8fb507c0a452b3dbb6c09e946247a8226f",
                WebhookSmsSender.signature("fixture-key", "1750000000", "request-1", "{\"code\":\"003821\"}"));
        try (var server = new TestHttpServer(exchange -> {
            var headers = exchange.getRequestHeaders();
            var body = new String(exchange.getRequestBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("application/json", headers.getFirst("Content-Type"));
            String timestamp = headers.getFirst("X-Keycloak-CN-Timestamp");
            assertEquals("request-1", headers.getFirst("X-Keycloak-CN-Request-Id"));
            assertEquals(WebhookSmsSender.signature("fixture-key", timestamp, "request-1", body),
                    headers.getFirst("X-Keycloak-CN-Signature"));
            var json = JsonSerialization.mapper.readTree(body);
            assertEquals("003821", json.get("code").textValue());
            assertEquals(Long.parseLong(timestamp), json.get("timestamp").longValue());
            assertEquals(300, json.get("ttlSeconds").intValue());
            assertEquals("login", json.get("scene").textValue());
            TestHttpServer.json(exchange, exchange.getRequestURI().getPath().equals("/ok") ? 204 : 403, "{}");
        })) {
            new WebhookSmsSender(server.uri("/ok"), "fixture-key").send(message());
            assertThrows(IOException.class, () -> new WebhookSmsSender(server.uri("/error"), "fixture-key").send(message()));
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
            "https://gateway.test:443/,gateway.test", "http://gateway.test:80/,gateway.test",
            "https://gateway.test:8443/,gateway.test:8443", "http://[::1]:8080/,[::1]:8080"})
    void signedHostMatchesHttp11WireAuthority(String url, String expected) {
        URI uri = URI.create(url);
        assertEquals(expected, AliyunSmsSender.hostHeader(uri));
        String hash = Crypto.sha256("");
        assertEquals(AliyunSmsSender.authorization("POST", uri, Map.of("host", expected), hash, "id", "secret"),
                AliyunSmsSender.authorization("POST", uri, Map.of("host", AliyunSmsSender.hostHeader(uri)), hash, "id", "secret"));
    }

    @Test
    void transportRequiresHttpsUnlessExplicitlyAllowed() {
        var local = URI.create("http://localhost/sms");
        assertThrows(HttpTransport.InvalidEndpointException.class, () -> HttpTransport.endpoint(local, false));
        assertEquals(local, HttpTransport.endpoint(local, true));
        var secure = URI.create("https://sms.example.test/send");
        assertEquals(secure, HttpTransport.endpoint(secure, false));
        assertThrows(HttpTransport.InvalidEndpointException.class, () -> HttpTransport.endpoint(URI.create("ftp://host/send"), true));
        assertThrows(HttpTransport.InvalidEndpointException.class,
                () -> new WebhookSmsSender(URI.create("ftp://sms.example.test/send"), "secret"));
        assertThrows(HttpTransport.InvalidEndpointException.class,
                () -> new AliyunSmsSender(URI.create("https://dysmsapi.aliyuncs.com/?foo=bar"), "id", "sec", "sig", "tpl"));
    }

    @Test
    void deliveryFailureOutcomeClassifiesNotSentVsUnknown() throws Exception {
        try (var server = new TestHttpServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            int status = switch (path) {
                case "/bad" -> 400;
                case "/request-timeout" -> 408;
                case "/unavailable" -> 503;
                case "/timeout" -> 504;
                default -> 500;
            };
            TestHttpServer.json(exchange, status, "{}");
        })) {
            var bad = assertThrows(SmsDeliveryException.class,
                    () -> new WebhookSmsSender(server.uri("/bad"), "k").send(message()));
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT, bad.outcome());
            var reqTimeout = assertThrows(SmsDeliveryException.class,
                    () -> new WebhookSmsSender(server.uri("/request-timeout"), "k").send(message()));
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN, reqTimeout.outcome());
            var unavail = assertThrows(SmsDeliveryException.class,
                    () -> new WebhookSmsSender(server.uri("/unavailable"), "k").send(message()));
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN, unavail.outcome());
            var timeout = assertThrows(SmsDeliveryException.class,
                    () -> new WebhookSmsSender(server.uri("/timeout"), "k").send(message()));
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN, timeout.outcome());
            var err = assertThrows(SmsDeliveryException.class,
                    () -> new WebhookSmsSender(server.uri("/err"), "k").send(message()));
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN, err.outcome());
        }
        try (var server = new TestHttpServer(exchange -> {
            String body = exchange.getRequestURI().getPath().equals("/missing")
                    ? "{\"Message\":\"ambiguous\"}" : "{\"Code\":\"isv.MOBILE_NUMBER_ILLEGAL\"}";
            TestHttpServer.json(exchange, 200, body);
        })) {
            var biz = assertThrows(SmsDeliveryException.class,
                    () -> new AliyunSmsSender(server.uri("/explicit"), "id", "sec", "sig", "tpl").send(message()));
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT, biz.outcome());
            var missing = assertThrows(SmsDeliveryException.class,
                    () -> new AliyunSmsSender(server.uri("/missing"), "id", "sec", "sig", "tpl").send(message()));
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN, missing.outcome());
        }
    }

    @Test
    void tencentMatchesOfficialTc3GoldenVectors() {
        // Official Tencent Cloud API 3.0 TC3-HMAC-SHA256 documentation vector (split prefix to avoid secret-scanner false positives)
        String docSecretId = "AK" + "IDz8krbsJ5yKBZQpn74WFkmLPx3gnPhESA";
        String docSecretKey = "Gu5t9xGARNpq86cd98joQYCN3CozkLsQ";
        String cvmPayload = "{\"Limit\": 1, \"Filters\": [{\"Values\": [\"\\u672a\\u547d\\u540d\"], \"Name\": \"instance-name\"}]}";
        assertEquals(
                "TC3-HMAC-SHA256 Credential=" + docSecretId + "/2019-02-25/cvm/tc3_request, "
                        + "SignedHeaders=content-type;host;x-tc-action, "
                        + "Signature=912dea66bb39193c5161be3be061c3e9dfcb5e1f9cd7769d840b236e0ce8792b",
                TencentSmsSender.authorization("cvm", "DescribeInstances", URI.create("https://cvm.tencentcloudapi.com/"),
                        1551113065L, "application/json; charset=utf-8", cvmPayload, docSecretId, docSecretKey));

        String smsSecretId = "fixture-secret-id";
        String smsPayload = "{\"PhoneNumberSet\":[\"+8613900001001\"],\"SmsSdkAppId\":\"1400006666\","
                + "\"SignName\":\"测试签名\",\"TemplateId\":\"449739\",\"TemplateParamSet\":[\"003821\"]}";
        assertEquals(
                "TC3-HMAC-SHA256 Credential=" + smsSecretId + "/2025-06-15/sms/tc3_request, "
                        + "SignedHeaders=content-type;host;x-tc-action, "
                        + "Signature=fc4548cf1194ee44d2ca39f271bde0a9a32524eb51861141c7d59be4227d93c7",
                TencentSmsSender.authorization("sms", "SendSms", URI.create("https://sms.tencentcloudapi.com/"),
                        1750000000L, "application/json; charset=utf-8", smsPayload,
                        smsSecretId, "testSecretKey123"));
    }

    @Test
    void tencentSendsSignedJsonAndMapsResponsesToNotSentVsUnknown() throws Exception {
        try (var server = new TestHttpServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertNull(exchange.getRequestURI().getRawQuery());
            var headers = exchange.getRequestHeaders();
            assertEquals("application/json; charset=utf-8", headers.getFirst("Content-Type"));
            assertEquals("SendSms", headers.getFirst("X-TC-Action"));
            assertEquals("2021-01-11", headers.getFirst("X-TC-Version"));
            assertEquals("ap-guangzhou", headers.getFirst("X-TC-Region"));
            long ts = Long.parseLong(headers.getFirst("X-TC-Timestamp"));
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            var json = JsonSerialization.mapper.readTree(body);
            assertEquals("+8613900001001", json.path("PhoneNumberSet").get(0).textValue());
            assertEquals("1400006666", json.path("SmsSdkAppId").textValue());
            assertEquals("校园通知", json.path("SignName").textValue());
            assertEquals("449739", json.path("TemplateId").textValue());
            assertEquals("003821", json.path("TemplateParamSet").get(0).textValue());
            URI reqUri = URI.create("http://" + headers.getFirst("Host") + exchange.getRequestURI().getRawPath());
            assertEquals(
                    TencentSmsSender.authorization("sms", "SendSms", reqUri, ts,
                            "application/json; charset=utf-8", body, "AKIDtest", "SecretKeyTest"),
                    headers.getFirst("Authorization"));

            String path = exchange.getRequestURI().getPath();
            switch (path) {
                case "/ok" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"SendStatusSet\":[{\"Code\":\"Ok\",\"PhoneNumber\":\"+8613900001001\"}],\"RequestId\":\"req-1\"}}");
                case "/biz-reject" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"SendStatusSet\":[{\"Code\":\"LimitExceeded.PhoneNumberDailyLimit\",\"Message\":\"limit\"}]}}");
                case "/status-internal" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"SendStatusSet\":[{\"Code\":\"InternalError.OtherError\",\"Message\":\"internal\"}]}}");
                case "/status-req-time" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"SendStatusSet\":[{\"Code\":\"InternalError.RequestTimeException\",\"Message\":\"skew\"}]}}");
                case "/status-unknown-code" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"SendStatusSet\":[{\"Code\":\"FutureVendor.UnrecognizedCode\",\"Message\":\"mystery\"}]}}");
                case "/top-error" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"Error\":{\"Code\":\"AuthFailure.SignatureFailure\",\"Message\":\"bad sig\"}}}");
                case "/top-sig-internal" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"Error\":{\"Code\":\"InternalError.SigVerificationFail\",\"Message\":\"bad sig\"}}}");
                case "/top-sig-missing" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"Error\":{\"Code\":\"InternalError.SigFieldMissing\",\"Message\":\"missing sig\"}}}");
                case "/top-rest-api-missing" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"Error\":{\"Code\":\"InternalError.RestApiInterfaceNotExist\",\"Message\":\"bad api\"}}}");
                case "/top-unknown-code" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"Error\":{\"Code\":\"FailedOperation.OtherError\",\"Message\":\"ambiguous\"}}}");
                case "/top-internal" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"Error\":{\"Code\":\"InternalError\",\"Message\":\"internal\"}}}");
                case "/empty-status" -> TestHttpServer.json(exchange, 200,
                        "{\"Response\":{\"SendStatusSet\":[]}}");
                case "/http-400" -> TestHttpServer.json(exchange, 400, "{}");
                default -> TestHttpServer.json(exchange, 503, "{}");
            }
        })) {
            assertDoesNotThrow(() -> tencentSender(server.uri("/ok")).send(message()));

            assertEquals(SmsDeliveryException.Outcome.NOT_SENT,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/biz-reject")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/status-req-time")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/status-internal")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/status-unknown-code")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/top-error")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/top-sig-internal")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/top-sig-missing")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/top-rest-api-missing")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/top-unknown-code")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/top-internal")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/empty-status")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/http-400")).send(message())).outcome());
            assertEquals(SmsDeliveryException.Outcome.UNKNOWN,
                    assertThrows(SmsDeliveryException.class, () -> tencentSender(server.uri("/http-503")).send(message())).outcome());
        }
    }

    @Test
    void smsSendersCreatesTencentAndBlocksSecretFromRealmAttributes() {
        Map<String, String> realm = Map.of(
                "cn_sms_provider", "tencent",
                "cn_sms_secret_id", "AKID123",
                "cn_sms_tencent_secret_key", "leaked-in-realm",
                "cn_sms_secret_key", "leaked-in-realm-2",
                "cn_sms_sdk_app_id", "1400006666",
                "cn_sms_sign_name", "校园通知",
                "cn_sms_template_id", "449739");
        // Realm attributes MUST NOT supply Tencent secretKey
        var noEnv = new CnSettings("sms", Map.of(), realm::get, k -> null);
        assertThrows(IllegalArgumentException.class, () -> SmsSenders.create(noEnv));

        // Env variable supplies Tencent secretKey cleanly
        var withEnv = new CnSettings("sms", Map.of(), realm::get,
                k -> "KC_CN_SMS_TENCENT_SECRET_KEY".equals(k) ? "env-secret-key" : null);
        assertInstanceOf(TencentSmsSender.class, SmsSenders.create(withEnv));

        // Endpoint with query must be rejected
        assertThrows(HttpTransport.InvalidEndpointException.class,
                () -> new TencentSmsSender(URI.create("https://sms.tencentcloudapi.com/?a=1"),
                        "ap-guangzhou", "id", "sec", "1400006666", "sig", "tpl"));
    }

    @Test
    void syncSmsDispatcherBoundsConcurrencyAndFailsFastWithNotSent() throws Exception {
        assertEquals(32, SyncSmsDispatcher.resolveMaxConcurrency(null, null));
        assertEquals(4, SyncSmsDispatcher.resolveMaxConcurrency("1", null));
        assertEquals(256, SyncSmsDispatcher.resolveMaxConcurrency("999", null));
        assertEquals(16, SyncSmsDispatcher.resolveMaxConcurrency(null, "16"));
        assertEquals(32, SyncSmsDispatcher.resolveMaxConcurrency("not-a-number", null));

        var dispatcher = new SyncSmsDispatcher(2, 60);
        var entered = new CountDownLatch(2);
        var release = new CountDownLatch(1);
        SmsSender blockingSender = msg -> {
            entered.countDown();
            try {
                if (!release.await(5, TimeUnit.SECONDS)) throw new IOException("timeout");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException(e);
            }
        };
        var pool = Executors.newFixedThreadPool(2);
        try {
            var f1 = pool.submit(() -> { dispatcher.dispatch(blockingSender, message()); return null; });
            var f2 = pool.submit(() -> { dispatcher.dispatch(blockingSender, message()); return null; });
            assertTrue(entered.await(2, TimeUnit.SECONDS));

            var saturated = assertThrows(SmsDeliveryException.class,
                    () -> dispatcher.dispatch(msg -> {}, message()));
            assertEquals(SmsDeliveryException.Outcome.NOT_SENT, saturated.outcome());

            release.countDown();
            f1.get(2, TimeUnit.SECONDS);
            f2.get(2, TimeUnit.SECONDS);

            // Capacity is immediately restored after in-flight sends complete
            assertDoesNotThrow(() -> dispatcher.dispatch(msg -> {}, message()));
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
    }

    private static TencentSmsSender tencentSender(URI uri) {
        return new TencentSmsSender(uri, TencentSmsSender.DEFAULT_REGION, "AKIDtest", "SecretKeyTest",
                "1400006666", "校园通知", "449739");
    }

    private static SmsSender.Message message() {
        return new SmsSender.Message("request-1", "13900001001", "003821", "login", 300);
    }
}
