package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.time.Instant;
import java.util.Map;
import org.keycloak.util.JsonSerialization;

public final class WebhookSmsSender implements SmsSender {
    private final URI endpoint;
    private final String secret;

    public WebhookSmsSender(URI endpoint, String secret) {
        this.endpoint = HttpTransport.endpoint(endpoint, Boolean.parseBoolean(System.getenv("KC_CN_ALLOW_INSECURE_HTTP")));
        this.secret = secret;
    }

    @Override
    public void send(Message message) throws IOException {
        String timestamp = Long.toString(Instant.now().getEpochSecond());
        String body = JsonSerialization.writeValueAsString(Map.of(
                "requestId", message.requestId(), "timestamp", Long.parseLong(timestamp),
                "phone", message.phone(), "code", message.code(), "scene", message.scene(),
                "ttlSeconds", message.ttlSeconds()));
        var request = HttpTransport.request(endpoint)
                .header("Content-Type", "application/json")
                .header("X-Keycloak-CN-Timestamp", timestamp)
                .header("X-Keycloak-CN-Request-Id", message.requestId())
                .header("X-Keycloak-CN-Signature", signature(secret, timestamp, message.requestId(), body))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        HttpTransport.deliver(request);
    }

    static String signature(String secret, String timestamp, String requestId, String body) {
        return "sha256=" + Crypto.hmac(secret, timestamp + "." + requestId + "." + body);
    }
}
