package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import org.keycloak.util.JsonSerialization;

/** Signs short-lived 18-claim Compact-JWS tokens (typ=secevent+jwt) on demand at delivery time. */
final class SecurityEventSigner {
    static final long TOKEN_TTL_SECONDS = 300L;
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();
    private static final DateTimeFormatter ISO_UTC = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withZone(ZoneOffset.UTC);

    static String formatUtcSeconds(long epochSec) {
        return ISO_UTC.format(Instant.ofEpochSecond(epochSec));
    }

    static String sign(SecurityEventConfig.SigningKeyConfig key, String issuer, String audienceOrigin,
                       String targetId, SecurityEventOutboxEntity event, long nowEpochSec) {
        ObjectNode header = JsonSerialization.mapper.createObjectNode();
        header.put("alg", key.alg());
        header.put("kid", key.kid());
        header.put("typ", "secevent+jwt");

        ObjectNode claims = JsonSerialization.mapper.createObjectNode();
        claims.put("iss", issuer);
        claims.put("aud", audienceOrigin + "/api/v1/auth/security-events");
        claims.put("iat", nowEpochSec);
        claims.put("exp", nowEpochSec + TOKEN_TTL_SECONDS);
        claims.put("nbf", nowEpochSec);
        claims.put("jti", "jti_" + Crypto.randomHex(16));
        claims.put("schemaVersion", 1);
        claims.put("eventId", event.getEventId());
        claims.put("sourceRef", event.getSourceRef());
        claims.put("subject", event.getSubject());
        claims.put("targetSchoolId", targetId);
        claims.put("scope", "SOURCE_SUBJECT");
        claims.put("eventType", event.getEventType());
        claims.put("occurredAt", formatUtcSeconds(event.getOccurredAtSec()));
        claims.put("stateVersion", Long.toString(event.getStateVersion()));
        claims.put("accountStatus", event.getAccountStatus());
        claims.put("revocationVersion", Long.toString(event.getRevocationVersion()));
        if (event.getRevokedThroughSec() == null) {
            claims.putNull("revokedThrough");
        } else {
            claims.put("revokedThrough", formatUtcSeconds(event.getRevokedThroughSec()));
        }

        try {
            String signingInput = B64URL.encodeToString(JsonSerialization.mapper.writeValueAsBytes(header))
                    + "." + B64URL.encodeToString(JsonSerialization.mapper.writeValueAsBytes(claims));
            byte[] sig = signBytes(key, signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + B64URL.encodeToString(sig);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign security event JWS", e);
        }
    }

    private static byte[] signBytes(SecurityEventConfig.SigningKeyConfig key, byte[] input) throws GeneralSecurityException {
        Signature signature = switch (key.alg()) {
            case "EdDSA" -> Signature.getInstance("Ed25519");
            case "RS256" -> Signature.getInstance("SHA256withRSA");
            case "PS256" -> {
                Signature s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield s;
            }
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            default -> throw new IllegalStateException("Unsupported JWS alg: " + key.alg());
        };
        signature.initSign(key.privateKey());
        signature.update(input);
        return signature.sign();
    }

    private SecurityEventSigner() {}
}
