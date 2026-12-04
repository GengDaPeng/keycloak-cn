package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.URI;
import java.util.Map;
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

    private static SmsSender.Message message() {
        return new SmsSender.Message("request-1", "13900001001", "003821", "login", 300);
    }
}
