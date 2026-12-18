package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import org.jboss.logging.Logger;

/**
 * Loads the dedicated security-event signing key from {@code KC_CN_SECURITY_EVENT_SIGNING_KEY_FILE}
 * (protected owner-only regular file, never from Realm JSON or logs) and freshly signs short-lived
 * Compact-JWS tokens ({@code typ: "secevent+jwt"}, fixed {@code exp = iat + 300}) on every delivery attempt.
 */
final class SecurityEventSigner {
    static final String TOKEN_TYP = "secevent+jwt";
    static final String SCOPE = "SOURCE_SUBJECT";
    static final int SCHEMA_VERSION = 1;
    static final int TOKEN_TTL_SECONDS = 300;
    private static final Set<String> ALLOWED_ALGS = Set.of("EdDSA", "RS256", "ES256", "PS256");
    private static final Set<String> KEY_FILE_KEYS = Set.of("version", "kid", "alg", "privateKeyPem");
    private static final long MAX_KEY_BYTES = 64L * 1024L;
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();
    private static final ECParameterSpec P256_PARAMS = loadP256Params();
    private static final Logger LOG = Logger.getLogger(SecurityEventSigner.class);

    // Explicit ALWAYS serialization ensures "revokedThrough": null is always emitted in JWT claims.
    private static final ObjectMapper CLAIM_MAPPER = new ObjectMapper()
            .setSerializationInclusion(JsonInclude.Include.ALWAYS);

    record SigningKey(String kid, String alg, PrivateKey privateKey) {}

    record SigningInput(
            String issuer,
            String audienceOrigin,
            String eventId,
            String sourceRef,
            String subject,
            String targetSchoolId,
            SecurityEventModels.EventType eventType,
            long occurredAtSec,
            long stateVersion,
            SecurityEventModels.AccountStatus accountStatus,
            long revocationVersion,
            Long revokedThroughSec) {}

    record SignedToken(String compactJws, String jti, long iat, long exp, String kid, String alg) {}

    private record CachedKey(Path path, Object fileKey, String sha256, SigningKey key) {}

    private final Function<String, String> env;
    private volatile CachedKey cached;

    SecurityEventSigner() {
        this(System::getenv);
    }

    SecurityEventSigner(Function<String, String> env) {
        this.env = env;
    }

    SignedToken sign(SigningInput input, Instant now) {
        SigningKey key = loadKey();
        return signWithKey(key, input, now);
    }

    static SignedToken signWithKey(SigningKey key, SigningInput input, Instant now) {
        long iat = now.getEpochSecond();
        long exp = iat + TOKEN_TTL_SECONDS;
        String jti = "dlv_" + Crypto.randomHex(12);

        var header = new LinkedHashMap<String, Object>();
        header.put("alg", key.alg());
        header.put("kid", key.kid());
        header.put("typ", TOKEN_TYP);

        var claims = new LinkedHashMap<String, Object>();
        claims.put("iss", input.issuer());
        claims.put("aud", input.audienceOrigin() + "/api/v1/auth/security-events");
        claims.put("iat", iat);
        claims.put("exp", exp);
        claims.put("jti", jti);
        claims.put("schemaVersion", SCHEMA_VERSION);
        claims.put("eventId", input.eventId());
        claims.put("sourceRef", input.sourceRef());
        claims.put("subject", input.subject());
        claims.put("targetSchoolId", input.targetSchoolId());
        claims.put("scope", SCOPE);
        claims.put("eventType", input.eventType().name());
        claims.put("occurredAt", SecurityEventModels.formatUtcIso(input.occurredAtSec()));
        claims.put("stateVersion", Long.toString(input.stateVersion()));
        claims.put("accountStatus", input.accountStatus().name());
        claims.put("revocationVersion", Long.toString(input.revocationVersion()));
        claims.put("revokedThrough", input.revokedThroughSec() == null
                ? null : SecurityEventModels.formatUtcIso(input.revokedThroughSec()));

        String encodedHeader = encodeJson(header);
        String encodedClaims = encodeJson(claims);
        String signingInput = encodedHeader + "." + encodedClaims;
        byte[] sig = signBytes(key, signingInput.getBytes(StandardCharsets.US_ASCII));
        String compact = signingInput + "." + B64URL.encodeToString(sig);
        return new SignedToken(compact, jti, iat, exp, key.kid(), key.alg());
    }

    SigningKey loadKey() {
        String file = env.apply(SecurityEventConfig.ENV_SIGNING_KEY_FILE);
        if (file == null || file.isBlank()) {
            throw new IllegalStateException("Security event signing key file is not configured");
        }
        Path path = Path.of(file.strip());
        CachedKey current = cached;
        try {
            // Always validate and read bytes through SecureDirectoryStream; key parsed key cache by content
            // SHA-256 (plus path & fileKey) so same-size/same-mtime in-place rotations take effect immediately (RR-022).
            SecurityEventConfig.ProtectedFileContent loaded =
                    SecurityEventConfig.readProtectedFileAtomically(path, MAX_KEY_BYTES);
            if (current != null
                    && current.path().equals(path)
                    && Objects.equals(current.fileKey(), loaded.stamp().fileKey())
                    && current.sha256().equals(loaded.sha256())) {
                return current.key();
            }
            SigningKey parsed = parseKeyFile(loaded.content());
            cached = new CachedKey(path, loaded.stamp().fileKey(), loaded.sha256(), parsed);
            return parsed;
        } catch (IOException | RuntimeException e) {
            cached = null;
            LOG.error("cn_security_event_signing_key_load_failed");
            throw new IllegalStateException("Failed to load security event signing key");
        }
    }

    static SigningKey parseKeyFile(String jsonText) {
        JsonNode root;
        try {
            root = CLAIM_MAPPER.readTree(jsonText);
        } catch (IOException e) {
            throw new IllegalArgumentException("Malformed signing key JSON");
        }
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Signing key document must be a JSON object");
        }
        var names = root.fieldNames();
        while (names.hasNext()) {
            String key = names.next();
            if (!KEY_FILE_KEYS.contains(key)) {
                throw new IllegalArgumentException("Unexpected field in signing key file: " + key);
            }
        }
        if (!root.has("version") || !root.get("version").isIntegralNumber() || root.get("version").asInt() != 1) {
            throw new IllegalArgumentException("Signing key version must be 1");
        }
        String kid = requiredText(root, "kid", 128);
        String alg = requiredText(root, "alg", 16);
        if (!ALLOWED_ALGS.contains(alg)) {
            throw new IllegalArgumentException("Unsupported signing algorithm: " + alg);
        }
        String pem = requiredText(root, "privateKeyPem", 32_768);
        PrivateKey privateKey = parsePkcs8Pem(alg, pem);
        return new SigningKey(kid, alg, privateKey);
    }

    private static PrivateKey parsePkcs8Pem(String alg, String pem) {
        String trimmed = pem.strip();
        if (!trimmed.startsWith("-----BEGIN PRIVATE KEY-----") || !trimmed.endsWith("-----END PRIVATE KEY-----")) {
            throw new IllegalArgumentException("Expected PKCS#8 PEM private key");
        }
        String base64 = trimmed
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] der;
        try {
            der = Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 in private key PEM");
        }
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
        try {
            return switch (alg) {
                case "EdDSA" -> {
                    PrivateKey k = KeyFactory.getInstance("Ed25519").generatePrivate(spec);
                    if (!(k instanceof EdECPrivateKey)) {
                        throw new IllegalArgumentException("Expected Ed25519 private key");
                    }
                    yield k;
                }
                case "RS256", "PS256" -> {
                    PrivateKey k = KeyFactory.getInstance("RSA").generatePrivate(spec);
                    if (!(k instanceof RSAPrivateKey rsa) || rsa.getModulus().bitLength() < 2048) {
                        throw new IllegalArgumentException("RSA private key must be at least 2048 bits");
                    }
                    yield k;
                }
                case "ES256" -> {
                    PrivateKey k = KeyFactory.getInstance("EC").generatePrivate(spec);
                    if (!(k instanceof ECPrivateKey ec) || !isSecp256r1(ec.getParams())) {
                        throw new IllegalArgumentException("ES256 requires a secp256r1 (P-256) EC private key");
                    }
                    yield k;
                }
                default -> throw new IllegalArgumentException("Unsupported algorithm: " + alg);
            };
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Private key does not match algorithm " + alg);
        }
    }

    private static boolean isSecp256r1(ECParameterSpec params) {
        return params != null
                && P256_PARAMS.getCurve().equals(params.getCurve())
                && P256_PARAMS.getGenerator().equals(params.getGenerator())
                && P256_PARAMS.getOrder().equals(params.getOrder())
                && P256_PARAMS.getCofactor() == params.getCofactor();
    }

    private static ECParameterSpec loadP256Params() {
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("secp256r1 curve parameters unavailable", e);
        }
    }

    private static byte[] signBytes(SigningKey key, byte[] signingInput) {
        try {
            Signature signer = switch (key.alg()) {
                case "EdDSA" -> Signature.getInstance("Ed25519");
                case "RS256" -> Signature.getInstance("SHA256withRSA");
                case "PS256" -> {
                    Signature s = Signature.getInstance("RSASSA-PSS");
                    s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                    yield s;
                }
                case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
                default -> throw new IllegalArgumentException("Unsupported algorithm: " + key.alg());
            };
            signer.initSign(key.privateKey());
            signer.update(signingInput);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign security event JWS", e);
        }
    }

    private static String encodeJson(Object value) {
        try {
            return B64URL.encodeToString(CLAIM_MAPPER.writeValueAsBytes(value));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize JWS JSON", e);
        }
    }

    private static String requiredText(JsonNode node, String field, int maxLength) {
        JsonNode child = node.get(field);
        if (child == null || !child.isTextual()) {
            throw new IllegalArgumentException("Missing string field: " + field);
        }
        String value = child.asText().strip();
        if (value.isEmpty() || value.length() > maxLength || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Invalid string field: " + field);
        }
        return value;
    }
}
