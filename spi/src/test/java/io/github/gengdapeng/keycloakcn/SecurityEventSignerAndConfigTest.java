package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SecurityEventSignerAndConfigTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Decoder B64URL = Base64.getUrlDecoder();
    private static final Set<String> EXPECTED_HEADER_KEYS = Set.of("alg", "kid", "typ");
    private static final Set<String> EXPECTED_CLAIM_KEYS = Set.of(
            "iss", "aud", "iat", "exp", "jti",
            "schemaVersion", "eventId", "sourceRef", "subject", "targetSchoolId",
            "scope", "eventType", "occurredAt", "stateVersion", "accountStatus",
            "revocationVersion", "revokedThrough");

    @TempDir
    Path tempDir;

    @Test
    void configDisabledGracefullyWhenUnset() {
        var config = new SecurityEventConfig(Map.<String, String>of()::get);
        assertFalse(config.isTargetsConfigured());
        assertFalse(config.isSigningKeyConfigured());
        assertEquals(SecurityEventConfig.DEFAULT_POLL_INTERVAL_MS, config.pollIntervalMs());
        assertEquals(SecurityEventConfig.DEFAULT_TOKEN_TTL_SECONDS, config.tokenTtlSeconds());
        assertEquals(SecurityEventConfig.Snapshot.EMPTY, config.load());
    }

    @Test
    void configValidatesStrictSchemaAndHotReloads() throws Exception {
        Path file = tempDir.resolve("targets.json");
        String initial = """
                {
                  "version": 1,
                  "realms": [
                    {
                      "realm": "jwxt-local",
                      "sourceRef": "kc-central-main",
                      "issuer": "https://idp.eduphic.cn/realms/jwxt-local",
                      "targets": [
                        {
                          "targetId": "PLATFORM",
                          "endpointUrl": "https://platform.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://platform.eduphic.cn/"
                        },
                        {
                          "targetId": "org_0123456789abcdef01234567",
                          "endpointUrl": "https://school-a.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://school-a.eduphic.cn"
                        }
                      ]
                    }
                  ]
                }
                """;
        Files.writeString(file, initial, StandardCharsets.UTF_8);

        var env = new HashMap<String, String>();
        env.put(SecurityEventConfig.ENV_TARGETS_FILE, file.toString());
        var config = new SecurityEventConfig(env::get);
        var snap = config.load();
        var realmCfg = snap.forRealmOrSource("jwxt-local", "id-1", null);
        assertNotNull(realmCfg);
        assertEquals("kc-central-main", realmCfg.sourceRef());
        assertEquals("https://idp.eduphic.cn/realms/jwxt-local", realmCfg.issuer());
        assertEquals(2, realmCfg.targets().size());
        assertEquals("https://platform.eduphic.cn", realmCfg.targets().get(0).audienceOrigin());
        assertEquals("https://platform.eduphic.cn/api/v1/auth/security-events", realmCfg.targets().get(0).audience());

        // Hot-reload after adding a second school target
        String updated = """
                {
                  "version": 1,
                  "realms": [
                    {
                      "realm": "jwxt-local",
                      "sourceRef": "kc-central-main",
                      "issuer": "https://idp.eduphic.cn/realms/jwxt-local",
                      "targets": [
                        {
                          "targetId": "PLATFORM",
                          "endpointUrl": "https://platform.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://platform.eduphic.cn"
                        },
                        {
                          "targetId": "org_0123456789abcdef01234567",
                          "endpointUrl": "https://school-a.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://school-a.eduphic.cn"
                        },
                        {
                          "targetId": "org_fedcba9876543210fedcba98",
                          "endpointUrl": "https://school-b.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://school-b.eduphic.cn"
                        }
                      ]
                    }
                  ]
                }
                """;
        Files.writeString(file, updated, StandardCharsets.UTF_8);
        Files.setLastModifiedTime(file, FileTime.from(Instant.now().plusSeconds(5)));
        assertEquals(3, config.load().forRealmOrSource("jwxt-local", null, null).targets().size());
    }

    @Test
    void configRejectsMalformedTargetsAndInsecureProductionUrls() {
        // Non-https issuer must ALWAYS fail even if allowInsecureHttp=true
        assertThrows(IllegalArgumentException.class, () -> SecurityEventConfig.parse("""
                {"version":1,"realms":[{"realm":"r","sourceRef":"s","issuer":"http://idp.test/realms/r",
                "targets":[{"targetId":"PLATFORM","endpointUrl":"http://p.test/e","audienceOrigin":"http://p.test"}]}]}
                """, true));

        // Non-https endpoint fails when allowInsecureHttp=false
        assertThrows(IllegalArgumentException.class, () -> SecurityEventConfig.parse("""
                {"version":1,"realms":[{"realm":"r","sourceRef":"s","issuer":"https://idp.test/realms/r",
                "targets":[{"targetId":"PLATFORM","endpointUrl":"http://p.test/e","audienceOrigin":"https://p.test"}]}]}
                """, false));

        // Invalid targetId
        assertThrows(IllegalArgumentException.class, () -> SecurityEventConfig.parse("""
                {"version":1,"realms":[{"realm":"r","sourceRef":"s","issuer":"https://idp.test/realms/r",
                "targets":[{"targetId":"school-bad","endpointUrl":"https://p.test/e","audienceOrigin":"https://p.test"}]}]}
                """, false));

        // Path in audienceOrigin
        assertThrows(IllegalArgumentException.class, () -> SecurityEventConfig.parse("""
                {"version":1,"realms":[{"realm":"r","sourceRef":"s","issuer":"https://idp.test/realms/r",
                "targets":[{"targetId":"PLATFORM","endpointUrl":"https://p.test/e","audienceOrigin":"https://p.test/extra"}]}]}
                """, false));

        // Unknown field
        assertThrows(IllegalArgumentException.class, () -> SecurityEventConfig.parse("""
                {"version":1,"extra":true,"realms":[{"realm":"r","sourceRef":"s","issuer":"https://idp.test/realms/r",
                "targets":[{"targetId":"PLATFORM","endpointUrl":"https://p.test/e","audienceOrigin":"https://p.test"}]}]}
                """, false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"EdDSA", "RS256", "ES256", "PS256"})
    void signsAndVerifiesAllFourAlgorithmsWithExactContractClaims(String alg) throws Exception {
        KeyPair kp = generateKeyPair(alg);
        String keyJson = keyFileJson("kid-" + alg, alg, kp);
        Path keyFile = tempDir.resolve("key-" + alg + ".json");
        Files.writeString(keyFile, keyJson, StandardCharsets.UTF_8);

        var signer = new SecurityEventSigner(Map.of(SecurityEventConfig.ENV_SIGNING_KEY_FILE, keyFile.toString())::get);
        Instant now = Instant.parse("2026-12-18T10:00:00Z");
        var disabledInput = new SecurityEventSigner.SigningInput(
                "https://idp.eduphic.cn/realms/jwxt-local",
                "https://platform.eduphic.cn",
                "evt_0123456789abcdef01234567",
                "kc-central-main",
                "user-subject-1",
                "PLATFORM",
                SecurityEventModels.EventType.ACCOUNT_DISABLED,
                Instant.parse("2026-12-18T09:59:50Z").getEpochSecond(),
                2L,
                SecurityEventModels.AccountStatus.DISABLED,
                1L,
                Instant.parse("2026-12-18T09:59:50Z").getEpochSecond());

        var token1 = signer.sign(disabledInput, now, 300);
        var token2 = signer.sign(disabledInput, now.plusSeconds(360), 300);
        assertNotEquals(token1.jti(), token2.jti(), "Every signing attempt must generate a fresh jti");
        assertNotEquals(token1.compactJws(), token2.compactJws());
        assertEquals(now.getEpochSecond(), token1.iat());
        assertEquals(now.getEpochSecond() + 300, token1.exp());
        assertEquals(now.getEpochSecond() + 360, token2.iat());
        assertEquals(now.getEpochSecond() + 660, token2.exp());

        verifyJws(token1.compactJws(), alg, kp.getPublic());
        verifyJws(token2.compactJws(), alg, kp.getPublic());

        String[] parts = token1.compactJws().split("\\.");
        assertEquals(3, parts.length);
        JsonNode header = MAPPER.readTree(B64URL.decode(parts[0]));
        assertEquals(EXPECTED_HEADER_KEYS, fieldNames(header));
        assertEquals(alg, header.get("alg").asText());
        assertEquals("kid-" + alg, header.get("kid").asText());
        assertEquals("secevent+jwt", header.get("typ").asText());

        JsonNode claims = MAPPER.readTree(B64URL.decode(parts[1]));
        assertEquals(EXPECTED_CLAIM_KEYS, fieldNames(claims));
        assertEquals("https://idp.eduphic.cn/realms/jwxt-local", claims.get("iss").asText());
        assertEquals("https://platform.eduphic.cn/api/v1/auth/security-events", claims.get("aud").asText());
        assertEquals(1, claims.get("schemaVersion").asInt());
        assertEquals("SOURCE_SUBJECT", claims.get("scope").asText());
        assertEquals("ACCOUNT_DISABLED", claims.get("eventType").asText());
        assertEquals("DISABLED", claims.get("accountStatus").asText());
        assertEquals("2", claims.get("stateVersion").asText());
        assertEquals("1", claims.get("revocationVersion").asText());
        assertEquals("2026-12-18T09:59:50.000Z", claims.get("occurredAt").asText());
        assertEquals("2026-12-18T09:59:50.000Z", claims.get("revokedThrough").asText());

        // Verify ACCOUNT_ENABLED with revocationVersion=0 explicitly emits "revokedThrough": null
        var enabledInput = new SecurityEventSigner.SigningInput(
                "https://idp.eduphic.cn/realms/jwxt-local",
                "https://school-a.eduphic.cn",
                "evt_fedcba9876543210fedcba98",
                "kc-central-main",
                "user-subject-2",
                "org_0123456789abcdef01234567",
                SecurityEventModels.EventType.ACCOUNT_ENABLED,
                now.getEpochSecond(),
                1L,
                SecurityEventModels.AccountStatus.ENABLED,
                0L,
                null);
        var enabledToken = signer.sign(enabledInput, now, 300);
        verifyJws(enabledToken.compactJws(), alg, kp.getPublic());
        JsonNode enabledClaims = MAPPER.readTree(B64URL.decode(enabledToken.compactJws().split("\\.")[1]));
        assertEquals(EXPECTED_CLAIM_KEYS, fieldNames(enabledClaims));
        assertTrue(enabledClaims.has("revokedThrough"), "revokedThrough must be explicitly present as null");
        assertTrue(enabledClaims.get("revokedThrough").isNull());
        assertEquals("0", enabledClaims.get("revocationVersion").asText());
    }

    @Test
    void signerHotReloadsRotatedKeyAndRejectsMismatchedKey() throws Exception {
        KeyPair kp1 = generateKeyPair("EdDSA");
        KeyPair kp2 = generateKeyPair("EdDSA");
        Path keyFile = tempDir.resolve("signing.json");
        Files.writeString(keyFile, keyFileJson("kid-v1", "EdDSA", kp1), StandardCharsets.UTF_8);

        var signer = new SecurityEventSigner(Map.of(SecurityEventConfig.ENV_SIGNING_KEY_FILE, keyFile.toString())::get);
        var input = new SecurityEventSigner.SigningInput(
                "https://idp.eduphic.cn/realms/jwxt-local",
                "https://platform.eduphic.cn",
                "evt_rotate0000000000000001",
                "kc-central-main",
                "sub-1",
                "PLATFORM",
                SecurityEventModels.EventType.SESSIONS_REVOKED,
                1_797_000_000L,
                1L,
                SecurityEventModels.AccountStatus.ENABLED,
                1L,
                1_797_000_000L);

        var t1 = signer.sign(input, Instant.ofEpochSecond(1_797_000_000L), 300);
        assertEquals("kid-v1", t1.kid());
        verifyJws(t1.compactJws(), "EdDSA", kp1.getPublic());

        // Rotate key on disk
        Files.writeString(keyFile, keyFileJson("kid-v2", "EdDSA", kp2), StandardCharsets.UTF_8);
        Files.setLastModifiedTime(keyFile, FileTime.from(Instant.now().plusSeconds(5)));

        var t2 = signer.sign(input, Instant.ofEpochSecond(1_797_000_010L), 300);
        assertEquals("kid-v2", t2.kid());
        verifyJws(t2.compactJws(), "EdDSA", kp2.getPublic());

        // Algorithm mismatch must fail
        KeyPair rsa = generateKeyPair("RS256");
        assertThrows(IllegalArgumentException.class,
                () -> SecurityEventSigner.parseKeyFile(keyFileJson("kid-bad", "EdDSA", rsa)));
    }

    static KeyPair generateKeyPair(String alg) throws Exception {
        return switch (alg) {
            case "EdDSA" -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            case "RS256", "PS256" -> {
                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);
                yield gen.generateKeyPair();
            }
            case "ES256" -> {
                KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
                gen.initialize(new ECGenParameterSpec("secp256r1"));
                yield gen.generateKeyPair();
            }
            default -> throw new IllegalArgumentException(alg);
        };
    }

    static String keyFileJson(String kid, String alg, KeyPair kp) throws Exception {
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(kp.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        return MAPPER.writeValueAsString(Map.of(
                "version", 1,
                "kid", kid,
                "alg", alg,
                "privateKeyPem", pem));
    }

    static void verifyJws(String compact, String alg, PublicKey publicKey) throws Exception {
        String[] parts = compact.split("\\.");
        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        byte[] sig = B64URL.decode(parts[2]);
        Signature verifier = switch (alg) {
            case "EdDSA" -> Signature.getInstance("Ed25519");
            case "RS256" -> Signature.getInstance("SHA256withRSA");
            case "PS256" -> {
                Signature s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield s;
            }
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            default -> throw new IllegalArgumentException(alg);
        };
        verifier.initVerify(publicKey);
        verifier.update(signingInput);
        assertTrue(verifier.verify(sig), "Signature verification failed for " + alg);
    }

    private static Set<String> fieldNames(JsonNode node) {
        var set = new HashSet<String>();
        node.fieldNames().forEachRemaining(set::add);
        return set;
    }
}
