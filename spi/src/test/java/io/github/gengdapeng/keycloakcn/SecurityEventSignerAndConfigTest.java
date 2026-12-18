package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.EllipticCurve;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumSet;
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
    private static final Set<PosixFilePermission> MODE_0600 =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
    private static final Set<PosixFilePermission> MODE_0400 =
            EnumSet.of(PosixFilePermission.OWNER_READ);
    private static final Set<PosixFilePermission> MODE_0644 =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.GROUP_READ, PosixFilePermission.OTHERS_READ);
    static final Set<PosixFilePermission> MODE_0700 = EnumSet.of(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE);
    static final Set<PosixFilePermission> MODE_0500 = EnumSet.of(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE);
    private static final Set<PosixFilePermission> MODE_0755 = EnumSet.of(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE,
            PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_EXECUTE,
            PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_EXECUTE);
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
        assertEquals(SecurityEventConfig.Snapshot.EMPTY, config.load());
    }

    @Test
    void configValidatesStrictSchemaProtectedModeAndHotReloads() throws Exception {
        Path secDir = Files.createDirectory(tempDir.resolve("sec"));
        Files.setPosixFilePermissions(secDir, MODE_0755);
        Path file = secDir.resolve("targets.json");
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
        Files.setPosixFilePermissions(file, MODE_0644);

        var env = new HashMap<String, String>();
        env.put(SecurityEventConfig.ENV_TARGETS_FILE, file.toString());
        var config = new SecurityEventConfig(env::get);

        // RR-011: world/group-accessible parent directory (0755) MUST be rejected even for 0600 file!
        Files.setPosixFilePermissions(file, MODE_0600);
        assertThrows(IllegalStateException.class, config::load);

        // Enforce owner-only 0700 parent directory, then verify 0644 file is still rejected
        Files.setPosixFilePermissions(secDir, MODE_0700);
        Files.setPosixFilePermissions(file, MODE_0644);
        assertThrows(IllegalStateException.class, config::load);

        // Symlink to 0600 file must also be rejected
        Files.setPosixFilePermissions(file, MODE_0600);
        Path symlink = secDir.resolve("targets-link.json");
        Files.createSymbolicLink(symlink, file);
        var symlinkConfig = new SecurityEventConfig(Map.of(SecurityEventConfig.ENV_TARGETS_FILE, symlink.toString())::get);
        assertThrows(IllegalStateException.class, symlinkConfig::load);

        // Symlink parent directory must also be rejected
        Path symlinkDir = tempDir.resolve("sec-link");
        Files.createSymbolicLink(symlinkDir, secDir);
        var symlinkDirConfig = new SecurityEventConfig(
                Map.of(SecurityEventConfig.ENV_TARGETS_FILE, symlinkDir.resolve("targets.json").toString())::get);
        assertThrows(IllegalStateException.class, symlinkDirConfig::load);

        // Relative path segments (..) and non-sticky world-writable ancestor directories must also be rejected (RR-011)
        var dotDotConfig = new SecurityEventConfig(
                Map.of(SecurityEventConfig.ENV_TARGETS_FILE, secDir.toString() + "/../sec/targets.json")::get);
        assertThrows(IllegalStateException.class, dotDotConfig::load);

        // Non-sticky group-writable (0775) AND world-writable (0777) ancestor directories MUST BOTH be rejected (D-1313 / RR-011)
        Path openAncestor = Files.createDirectory(tempDir.resolve("open-ancestor"));
        Files.setPosixFilePermissions(openAncestor, EnumSet.of(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE,
                PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE,
                PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_EXECUTE)); // 0775 non-sticky
        Path nestedSec = Files.createDirectory(openAncestor.resolve("sec"));
        Files.setPosixFilePermissions(nestedSec, MODE_0700);
        Path nestedTargets = nestedSec.resolve("targets.json");
        Files.writeString(nestedTargets, initial, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(nestedTargets, MODE_0600);
        var openAncestorConfig = new SecurityEventConfig(
                Map.of(SecurityEventConfig.ENV_TARGETS_FILE, nestedTargets.toString())::get);
        assertThrows(IllegalStateException.class, openAncestorConfig::load);
        Files.setPosixFilePermissions(openAncestor, EnumSet.allOf(PosixFilePermission.class)); // 0777 non-sticky
        assertThrows(IllegalStateException.class, openAncestorConfig::load);
        Files.setPosixFilePermissions(openAncestor, MODE_0700);

        // RR-011 / D-1313: root-owned sticky directory OTHER than /tmp (e.g. /var/tmp) MUST be rejected!
        Path varTmp = Path.of("/var/tmp");
        if (Files.isDirectory(varTmp) && Files.isWritable(varTmp)) {
            Path varTmpSec = Files.createTempDirectory(varTmp, "cn-sec-reject-");
            try {
                Files.setPosixFilePermissions(varTmpSec, MODE_0700);
                Path varTmpTargets = varTmpSec.resolve("targets.json");
                Files.writeString(varTmpTargets, initial, StandardCharsets.UTF_8);
                Files.setPosixFilePermissions(varTmpTargets, MODE_0600);
                var varTmpConfig = new SecurityEventConfig(
                        Map.of(SecurityEventConfig.ENV_TARGETS_FILE, varTmpTargets.toString())::get);
                assertThrows(IllegalStateException.class, varTmpConfig::load);
            } finally {
                Files.deleteIfExists(varTmpSec.resolve("targets.json"));
                Files.deleteIfExists(varTmpSec);
            }
        }

        // 0600 regular file inside 0700 dir loads cleanly
        var snap = config.load();
        var realmCfg = snap.forRealmIdentity("jwxt-local", "id-1");
        assertNotNull(realmCfg);
        assertEquals("kc-central-main", realmCfg.sourceRef());
        assertEquals("https://idp.eduphic.cn/realms/jwxt-local", realmCfg.issuer());
        assertEquals(2, realmCfg.targets().size());
        assertEquals("https://platform.eduphic.cn", realmCfg.targets().get(0).audienceOrigin());
        assertEquals("https://platform.eduphic.cn/api/v1/auth/security-events", realmCfg.targets().get(0).audience());

        // 0500 read-only owner-only directory with 0400 file also loads cleanly
        Files.setPosixFilePermissions(file, MODE_0400);
        Files.setPosixFilePermissions(secDir, MODE_0500);
        assertEquals(2, config.load().forRealmIdentity("jwxt-local", null).targets().size());
        Files.setPosixFilePermissions(secDir, MODE_0700);
        Files.setPosixFilePermissions(file, MODE_0600);

        // Hot-reload after adding a second school target with 0400 read-only permissions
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
        Files.setPosixFilePermissions(file, MODE_0400);
        Files.setLastModifiedTime(file, FileTime.from(Instant.now().plusSeconds(5)));
        assertEquals(3, config.load().forRealmIdentity("jwxt-local", null).targets().size());
        Files.setPosixFilePermissions(file, MODE_0600);

        // RR-011: atomic rename rotation (new inode, even with identical mtime!) reloads cleanly via SecureDirectoryStream + open-FD pin
        FileTime preservedTime = Files.getLastModifiedTime(file);
        Path staged = secDir.resolve("targets.json.tmp");
        Files.writeString(staged, initial, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(staged, MODE_0400);
        Files.setLastModifiedTime(staged, preservedTime);
        Files.move(staged, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        assertEquals(2, config.load().forRealmIdentity("jwxt-local", null).targets().size());
        Files.setPosixFilePermissions(file, MODE_0600);

        // RR-022: same-inode, exact-same-byte-length, restored-mtime in-place overwrite MUST invalidate parsed cache immediately!
        FileTime beforeOverwriteMtime = Files.getLastModifiedTime(file);
        Object beforeInode = Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class).fileKey();
        String sameLenReplacement = initial.replace("school-a.eduphic.cn", "school-z.eduphic.cn");
        assertEquals(initial.getBytes(StandardCharsets.UTF_8).length,
                sameLenReplacement.getBytes(StandardCharsets.UTF_8).length);
        Files.writeString(file, sameLenReplacement, StandardCharsets.UTF_8);
        Files.setLastModifiedTime(file, beforeOverwriteMtime);
        assertEquals(beforeInode, Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class).fileKey());
        assertEquals("https://school-z.eduphic.cn/api/v1/auth/security-events",
                config.load().forRealmIdentity("jwxt-local", null)
                        .targetById("org_0123456789abcdef01234567").endpointUrl());

        // RR-022 / D-1313: exact 256 KiB (262144 bytes) targets.json MUST pass; 256 KiB + 1 byte MUST fail!
        int targetPad = (int) SecurityEventConfig.MAX_CONFIG_BYTES - initial.getBytes(StandardCharsets.UTF_8).length;
        assertTrue(targetPad > 0);
        Files.writeString(file, initial + " ".repeat(targetPad), StandardCharsets.UTF_8);
        assertEquals(SecurityEventConfig.MAX_CONFIG_BYTES, Files.size(file));
        assertEquals(2, config.load().forRealmIdentity("jwxt-local", null).targets().size());
        Files.writeString(file, initial + " ".repeat(targetPad + 1), StandardCharsets.UTF_8);
        assertEquals(SecurityEventConfig.MAX_CONFIG_BYTES + 1, Files.size(file));
        assertThrows(IllegalStateException.class, config::load);
        Files.writeString(file, initial, StandardCharsets.UTF_8);

        // RR-009: after warm-up, chmod 0644 or deleting manifest MUST fail closed (never return stale cached snapshot!)
        Files.setPosixFilePermissions(file, MODE_0644);
        assertThrows(IllegalStateException.class, config::load);
        Files.setPosixFilePermissions(file, MODE_0600);
        assertEquals(2, config.load().forRealmIdentity("jwxt-local", null).targets().size());
        Files.delete(file);
        assertThrows(IllegalStateException.class, config::load);
    }

    @Test
    void configRejectsMalformedTargetsMissingPlatformAndInsecureProductionUrls() {
        // RR-010: Missing PLATFORM target must be rejected
        assertThrows(IllegalArgumentException.class, () -> SecurityEventConfig.parse("""
                {"version":1,"realms":[{"realm":"r","sourceRef":"s","issuer":"https://idp.test/realms/r",
                "targets":[{"targetId":"org_0123456789abcdef01234567","endpointUrl":"https://s.test/e","audienceOrigin":"https://s.test"}]}]}
                """, false));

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
                "targets":[{"targetId":"PLATFORM","endpointUrl":"https://p.test/e","audienceOrigin":"https://p.test"},
                {"targetId":"school-bad","endpointUrl":"https://s.test/e","audienceOrigin":"https://s.test"}]}]}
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
    void signsAndVerifiesAllFourAlgorithmsWithFixed300sTtlAndExactContractClaims(String alg) throws Exception {
        KeyPair kp = generateKeyPair(alg);
        Path keyFile = writeProtectedFile(tempDir.resolve("key-" + alg + ".json"), keyFileJson("kid-" + alg, alg, kp));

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

        var token1 = signer.sign(disabledInput, now);
        var token2 = signer.sign(disabledInput, now.plusSeconds(360));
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
        var enabledToken = signer.sign(enabledInput, now);
        verifyJws(enabledToken.compactJws(), alg, kp.getPublic());
        JsonNode enabledClaims = MAPPER.readTree(B64URL.decode(enabledToken.compactJws().split("\\.")[1]));
        assertEquals(EXPECTED_CLAIM_KEYS, fieldNames(enabledClaims));
        assertTrue(enabledClaims.has("revokedThrough"), "revokedThrough must be explicitly present as null");
        assertTrue(enabledClaims.get("revokedThrough").isNull());
        assertEquals("0", enabledClaims.get("revocationVersion").asText());
    }

    @Test
    void signerEnforcesProtectedPermissionsHotRotatesAndRejectsNonP256EcCurve() throws Exception {
        KeyPair kp1 = generateKeyPair("EdDSA");
        KeyPair kp2 = generateKeyPair("EdDSA");
        Path secDir = Files.createDirectory(tempDir.resolve("key-sec"));
        Files.setPosixFilePermissions(secDir, MODE_0700);
        Path keyFile = secDir.resolve("signing.json");
        Files.writeString(keyFile, keyFileJson("kid-v1", "EdDSA", kp1), StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(keyFile, MODE_0644);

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

        // RR-011: world-readable signing key file must fail closed
        assertThrows(IllegalStateException.class, () -> signer.sign(input, Instant.ofEpochSecond(1_797_000_000L)));

        Files.setPosixFilePermissions(keyFile, MODE_0600);
        var t1 = signer.sign(input, Instant.ofEpochSecond(1_797_000_000L));
        assertEquals("kid-v1", t1.kid());
        verifyJws(t1.compactJws(), "EdDSA", kp1.getPublic());

        // Rotate key via atomic rename with 0400 permissions (RR-011)
        Path stagedKey = secDir.resolve("signing.json.tmp");
        Files.writeString(stagedKey, keyFileJson("kid-v2", "EdDSA", kp2), StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(stagedKey, MODE_0400);
        Files.move(stagedKey, keyFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);

        var t2 = signer.sign(input, Instant.ofEpochSecond(1_797_000_010L));
        assertEquals("kid-v2", t2.kid());
        verifyJws(t2.compactJws(), "EdDSA", kp2.getPublic());
        Files.setPosixFilePermissions(keyFile, MODE_0600);

        // RR-022: same-inode, exact-same-byte-length, restored-mtime in-place key overwrite MUST invalidate signer cache!
        KeyPair kp3 = generateKeyPair("EdDSA");
        String v2Json = Files.readString(keyFile, StandardCharsets.UTF_8);
        String v3Json = keyFileJson("kid-v3", "EdDSA", kp3);
        assertEquals(v2Json.getBytes(StandardCharsets.UTF_8).length, v3Json.getBytes(StandardCharsets.UTF_8).length);
        FileTime keyMtime = Files.getLastModifiedTime(keyFile);
        Object keyInode = Files.readAttributes(keyFile, java.nio.file.attribute.BasicFileAttributes.class).fileKey();
        Files.writeString(keyFile, v3Json, StandardCharsets.UTF_8);
        Files.setLastModifiedTime(keyFile, keyMtime);
        assertEquals(keyInode, Files.readAttributes(keyFile, java.nio.file.attribute.BasicFileAttributes.class).fileKey());
        var t3 = signer.sign(input, Instant.ofEpochSecond(1_797_000_020L));
        assertEquals("kid-v3", t3.kid());
        verifyJws(t3.compactJws(), "EdDSA", kp3.getPublic());

        // RR-022 / D-1313: exact 64 KiB (65536 bytes) signing-key.json MUST pass; 64 KiB + 1 byte MUST fail!
        int keyPad = (int) SecurityEventSigner.MAX_KEY_BYTES - v3Json.getBytes(StandardCharsets.UTF_8).length;
        assertTrue(keyPad > 0);
        Files.writeString(keyFile, v3Json + " ".repeat(keyPad), StandardCharsets.UTF_8);
        assertEquals(SecurityEventSigner.MAX_KEY_BYTES, Files.size(keyFile));
        assertEquals("kid-v3", signer.sign(input, Instant.ofEpochSecond(1_797_000_030L)).kid());
        Files.writeString(keyFile, v3Json + " ".repeat(keyPad + 1), StandardCharsets.UTF_8);
        assertEquals(SecurityEventSigner.MAX_KEY_BYTES + 1, Files.size(keyFile));
        assertThrows(IllegalStateException.class, () -> signer.sign(input, Instant.ofEpochSecond(1_797_000_040L)));
        Files.writeString(keyFile, v3Json, StandardCharsets.UTF_8);

        // Algorithm mismatch must fail
        KeyPair rsa = generateKeyPair("RS256");
        assertThrows(IllegalArgumentException.class,
                () -> SecurityEventSigner.parseKeyFile(keyFileJson("kid-bad", "EdDSA", rsa)));

        // RR-016: 256-bit non-P-256 curve (secp256k1) MUST be rejected at key-load time for ES256
        ECParameterSpec secp256k1 = new ECParameterSpec(
                new EllipticCurve(
                        new ECFieldFp(new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)),
                        BigInteger.ZERO,
                        BigInteger.valueOf(7)),
                new ECPoint(
                        new BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16),
                        new BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)),
                new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16),
                1);
        PrivateKey nonP256Key = KeyFactory.getInstance("EC")
                .generatePrivate(new ECPrivateKeySpec(BigInteger.valueOf(123456789L), secp256k1));
        assertThrows(IllegalArgumentException.class,
                () -> SecurityEventSigner.parseKeyFile(keyFileJson("kid-k1", "ES256", nonP256Key)));
    }

    static Path writeProtectedFile(Path path, String content) throws Exception {
        Path parent = path.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
            Files.setPosixFilePermissions(parent, MODE_0700);
        }
        Files.writeString(path, content, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(path, MODE_0600);
        return path;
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
        return keyFileJson(kid, alg, kp.getPrivate());
    }

    static String keyFileJson(String kid, String alg, PrivateKey privateKey) throws Exception {
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(privateKey.getEncoded())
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
