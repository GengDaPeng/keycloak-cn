package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.TreeMap;
import org.keycloak.util.JsonSerialization;

public final class AliyunSmsSender implements SmsSender {
    private static final String ALGORITHM = "ACS3-HMAC-SHA256";
    private final URI endpoint;
    private final String accessKeyId;
    private final String secret;
    private final String signName;
    private final String templateCode;

    public AliyunSmsSender(URI endpoint, String accessKeyId, String secret, String signName, String templateCode) {
        URI validated = HttpTransport.endpoint(endpoint, Boolean.parseBoolean(System.getenv("KC_CN_ALLOW_INSECURE_HTTP")));
        if (validated.getRawQuery() != null || validated.getRawFragment() != null) {
            throw new HttpTransport.InvalidEndpointException("Endpoint must omit query and fragment");
        }
        this.endpoint = validated.getRawPath().isEmpty() ? validated.resolve("/") : validated;
        this.accessKeyId = accessKeyId;
        this.secret = secret;
        this.signName = signName;
        this.templateCode = templateCode;
    }

    @Override
    public void send(Message message) throws IOException {
        URI uri = HttpTransport.query(endpoint, Map.of(
                "PhoneNumbers", message.phone(), "SignName", signName, "TemplateCode", templateCode,
                "TemplateParam", JsonSerialization.writeValueAsString(Map.of("code", message.code()))));
        String hash = Crypto.sha256("");
        var headers = new TreeMap<>(Map.of(
                "host", hostHeader(uri),
                "x-acs-action", "SendSms",
                "x-acs-version", "2017-05-25",
                "x-acs-date", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                "x-acs-signature-nonce", Crypto.randomHex(16),
                "x-acs-content-sha256", hash));
        var request = HttpTransport.request(uri).POST(java.net.http.HttpRequest.BodyPublishers.noBody());
        headers.forEach((name, value) -> {
            if (!name.equals("host")) request.header(name, value);
        });
        request.header("Authorization", authorization("POST", uri, headers, hash, accessKeyId, secret));
        String code = HttpTransport.json(request.build()).path("Code").textValue();
        if (!"OK".equals(code)) {
            var outcome = code != null && !code.isBlank()
                    ? SmsDeliveryException.Outcome.NOT_SENT
                    : SmsDeliveryException.Outcome.UNKNOWN;
            throw new SmsDeliveryException(outcome, "Aliyun rejected or returned an ambiguous SMS response");
        }
    }

    static String hostHeader(URI uri) {
        int port = uri.getPort();
        boolean omit = port == -1 || (port == 443 && "https".equalsIgnoreCase(uri.getScheme()))
                || (port == 80 && "http".equalsIgnoreCase(uri.getScheme()));
        return omit ? uri.getHost() : uri.getHost() + ":" + port;
    }

    static String authorization(String method, URI uri, Map<String, String> headers, String bodyHash,
                                String accessKeyId, String secret) {
        var sorted = new TreeMap<>(headers);
        String signed = String.join(";", sorted.keySet());
        StringBuilder canonical = new StringBuilder(method).append('\n')
                .append(uri.getRawPath()).append('\n')
                .append(uri.getRawQuery() == null ? "" : uri.getRawQuery()).append('\n');
        sorted.forEach((name, value) -> canonical.append(name).append(':').append(value.strip()).append('\n'));
        canonical.append('\n').append(signed).append('\n').append(bodyHash);
        String signature = Crypto.hmac(secret, ALGORITHM + "\n" + Crypto.sha256(canonical.toString()));
        return ALGORITHM + " Credential=" + accessKeyId + ",SignedHeaders=" + signed + ",Signature=" + signature;
    }
}
