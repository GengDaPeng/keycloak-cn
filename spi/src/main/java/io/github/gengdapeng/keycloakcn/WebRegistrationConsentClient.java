package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import org.jboss.logging.Logger;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.util.JsonSerialization;

/**
 * Signed private HTTP client for pre-creation platform registration consent (Web SMS self-registration).
 * Uses the same HMAC-SHA256 envelope as WebhookSmsSender (timestamp + "." + requestId + "." + rawBody).
 */
final class WebRegistrationConsentClient {
    private static final Logger LOG = Logger.getLogger(WebRegistrationConsentClient.class);
    private static final Semaphore LINK_CAPACITY = new Semaphore(32);
    private static final int MAX_TEXT_LENGTH = 32_768;

    record Policies(String termsVersion, String termsTitle, String termsText,
                    String privacyVersion, String privacyTitle, String privacyText) {}

    private final String baseEndpoint;
    private final String secret;

    WebRegistrationConsentClient(String baseEndpoint, String secret) {
        String trimmed = baseEndpoint == null ? "" : baseEndpoint.strip();
        while (trimmed.endsWith("/")) trimmed = trimmed.substring(0, trimmed.length() - 1);
        if (trimmed.isEmpty()) throw new IllegalArgumentException("Missing consent endpoint");
        HttpTransport.endpoint(URI.create(trimmed), Boolean.parseBoolean(System.getenv("KC_CN_ALLOW_INSECURE_HTTP")));
        if (secret == null || secret.isBlank()) throw new IllegalArgumentException("Missing consent secret");
        this.baseEndpoint = trimmed;
        this.secret = secret;
    }

    static boolean configured(CnSettings settings) {
        String endpoint = settings.get("consentEndpoint", null);
        return endpoint != null && !endpoint.isBlank();
    }

    static WebRegistrationConsentClient from(CnSettings settings) {
        return new WebRegistrationConsentClient(settings.required("consentEndpoint"), settings.required("consentSecret"));
    }

    Policies fetchPolicies() throws IOException {
        var json = HttpTransport.json(signedGet(URI.create(baseEndpoint + "/policies")));
        var terms = json.path("terms");
        var privacy = json.path("privacy");
        String termsVersion = requireText(terms, "version", 128);
        String termsTitle = requireText(terms, "title", 256);
        String termsText = requireText(terms, "text", MAX_TEXT_LENGTH);
        String privacyVersion = requireText(privacy, "version", 128);
        String privacyTitle = requireText(privacy, "title", 256);
        String privacyText = requireText(privacy, "text", MAX_TEXT_LENGTH);
        return new Policies(termsVersion, termsTitle, termsText, privacyVersion, privacyTitle, privacyText);
    }

    void accept(String registrationRef, String phone, String realmName,
                String termsVersion, String privacyVersion, long codeExpiresAtMs) throws IOException {
        var payload = new LinkedHashMap<String, Object>();
        payload.put("registrationRef", registrationRef);
        payload.put("phone", phone);
        payload.put("realm", realmName);
        payload.put("channel", "WEB");
        payload.put("termsVersion", termsVersion);
        payload.put("privacyVersion", privacyVersion);
        payload.put("codeExpiresAt", codeExpiresAtMs);
        String body = JsonSerialization.writeValueAsString(payload);
        var json = HttpTransport.json(signedPost(URI.create(baseEndpoint + "/accept"), body));
        if (!"ACCEPTED".equals(json.path("status").textValue())
                || !registrationRef.equals(json.path("registrationRef").textValue())) {
            throw new IOException("Platform consent acceptance rejected");
        }
    }

    void scheduleLinkedNotification(KeycloakSession session, String registrationRef, String phone,
                                    String realmName, String subject) {
        var executor = session.getProvider(ExecutorsProvider.class).getExecutor("cn-login-sms");
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override
            protected void commitImpl() {
                if (!LINK_CAPACITY.tryAcquire()) {
                    LOG.warn("Web registration linked-notification capacity exhausted");
                    return;
                }
                try {
                    executor.execute(() -> {
                        try {
                            notifyLinked(registrationRef, phone, realmName, subject);
                        } catch (IOException | RuntimeException e) {
                            LOG.warn("Web registration linked-notification did not complete; platform reconciliation will converge");
                        } finally {
                            LINK_CAPACITY.release();
                        }
                    });
                } catch (RejectedExecutionException e) {
                    LINK_CAPACITY.release();
                    LOG.warn("Web registration linked-notification executor unavailable");
                }
            }

            @Override
            protected void rollbackImpl() {}
        });
    }

    void notifyLinked(String registrationRef, String phone, String realmName, String subject) throws IOException {
        var payload = new LinkedHashMap<String, Object>();
        payload.put("registrationRef", registrationRef);
        payload.put("phone", phone);
        payload.put("realm", realmName);
        payload.put("channel", "WEB");
        payload.put("subject", subject);
        String body = JsonSerialization.writeValueAsString(payload);
        HttpTransport.deliver(signedPost(URI.create(baseEndpoint + "/linked"), body));
    }

    private HttpRequest signedGet(URI uri) {
        String timestamp = Long.toString(Instant.now().getEpochSecond());
        String requestId = Crypto.randomHex(16);
        return HttpTransport.request(uri)
                .header("Accept", "application/json")
                .header("X-Keycloak-CN-Timestamp", timestamp)
                .header("X-Keycloak-CN-Request-Id", requestId)
                .header("X-Keycloak-CN-Signature", signature(secret, timestamp, requestId, ""))
                .GET().build();
    }

    private HttpRequest signedPost(URI uri, String body) {
        String timestamp = Long.toString(Instant.now().getEpochSecond());
        String requestId = Crypto.randomHex(16);
        return HttpTransport.request(uri)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("X-Keycloak-CN-Timestamp", timestamp)
                .header("X-Keycloak-CN-Request-Id", requestId)
                .header("X-Keycloak-CN-Signature", signature(secret, timestamp, requestId, body))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
    }

    static String signature(String secret, String timestamp, String requestId, String body) {
        return "sha256=" + Crypto.hmac(secret, timestamp + "." + requestId + "." + body);
    }

    private static String requireText(JsonNode node, String field, int maxLength) throws IOException {
        String value = node.path(field).textValue();
        if (value == null || value.isBlank() || value.length() > maxLength) {
            throw new IOException("Invalid policy field: " + field);
        }
        return value.strip();
    }
}
