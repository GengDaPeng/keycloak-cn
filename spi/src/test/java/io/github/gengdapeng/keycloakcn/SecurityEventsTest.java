package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.TypedQuery;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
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
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.hibernate.Session;
import org.hibernate.Transaction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.util.JsonSerialization;

class SecurityEventsTest {

    @TempDir
    Path tempDir;

    private static KeyPair generateKeyPair(String alg) throws Exception {
        return switch (alg) {
            case "EdDSA" -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            case "RS256", "PS256" -> {
                var kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(2048);
                yield kpg.generateKeyPair();
            }
            case "ES256" -> {
                var kpg = KeyPairGenerator.getInstance("EC");
                kpg.initialize(new ECGenParameterSpec("secp256r1"));
                yield kpg.generateKeyPair();
            }
            default -> throw new IllegalArgumentException(alg);
        };
    }

    private static String toPkcs8Pem(KeyPair pair) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(pair.getPrivate().getEncoded());
        return "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n";
    }

    private Path writeSecretFile(String name, String content, String perms) throws IOException {
        Path file = tempDir.resolve(name);
        Files.writeString(file, content, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(perms));
        return file;
    }

    private Path writeKeyFile(String name, String kid, String alg, KeyPair pair) throws Exception {
        String json = JsonSerialization.writeValueAsString(Map.of(
                "version", 1, "kid", kid, "alg", alg, "privateKeyPem", toPkcs8Pem(pair)));
        return writeSecretFile(name, json, "rw-------");
    }

    private Path writeTargetsFile(String name, String endpointUrl) throws IOException {
        String json = """
                {
                  "version": 1,
                  "realms": {
                    "cn-example": {
                      "sourceRef": "kc-central-main",
                      "issuer": "https://idp.example.edu.cn/realms/cn-example",
                      "targets": [
                        {
                          "targetId": "PLATFORM",
                          "audienceOrigin": "https://platform.example.edu.cn",
                          "endpointUrl": "%s"
                        },
                        {
                          "targetId": "org_0123456789abcdef01234567",
                          "audienceOrigin": "https://school-a.example.edu.cn",
                          "endpointUrl": "%s"
                        }
                      ]
                    }
                  }
                }
                """.formatted(endpointUrl, endpointUrl);
        return writeSecretFile(name, json, "rw-------");
    }

    @Test
    void configValidatesPermissionsSymlinksPathsCacheAndAllAlgorithms() throws Exception {
        var disabled = new SecurityEventConfig(k -> null);
        assertTrue(disabled.isDisabled());
        assertNull(disabled.loadTargetsOrDisabled());

        // Partial config fails closed
        var partial = new SecurityEventConfig(k -> SecurityEventConfig.TARGETS_FILE_ENV.equals(k) ? "/tmp/a.json" : null);
        assertFalse(partial.isDisabled());
        assertThrows(IllegalStateException.class, partial::loadTargetsOrDisabled);

        // All 4 algorithms
        for (String alg : List.of("EdDSA", "RS256", "PS256", "ES256")) {
            KeyPair kp = generateKeyPair(alg);
            Path keyFile = writeKeyFile("key-" + alg + ".json", "kid-" + alg, alg, kp);
            Path targetsFile = writeTargetsFile("targets-" + alg + ".json", "https://platform.example.edu.cn/api/v1/auth/security-events");
            var env = Map.of(
                    SecurityEventConfig.TARGETS_FILE_ENV, targetsFile.toString(),
                    SecurityEventConfig.SIGNING_KEY_FILE_ENV, keyFile.toString());
            var cfg = new SecurityEventConfig(env::get);
            var loadedTargets = cfg.loadTargetsOrDisabled();
            assertNotNull(loadedTargets);
            assertEquals(2, loadedTargets.realms().get("cn-example").targets().size());
            var loadedKey = cfg.loadSigningKey();
            assertEquals(alg, loadedKey.alg());
            assertEquals("kid-" + alg, loadedKey.kid());
            // Cache hit on unchanged mtime + size
            assertSame(loadedKey, cfg.loadSigningKey());
            assertSame(loadedTargets, cfg.loadTargets());
        }

        // Broad permissions (0644) rejected & clears cache
        KeyPair kp = generateKeyPair("EdDSA");
        Path keyFile = writeKeyFile("key-perm.json", "kid-1", "EdDSA", kp);
        Path targetsFile = writeTargetsFile("targets-perm.json", "https://platform.example.edu.cn/api/v1/auth/security-events");
        var env = new HashMap<>(Map.of(
                SecurityEventConfig.TARGETS_FILE_ENV, targetsFile.toString(),
                SecurityEventConfig.SIGNING_KEY_FILE_ENV, keyFile.toString()));
        var cfg = new SecurityEventConfig(env::get);
        assertNotNull(cfg.loadTargetsOrDisabled());
        Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-r--r--"));
        assertThrows(IllegalStateException.class, cfg::loadSigningKey);
        assertThrows(IllegalStateException.class, cfg::loadTargetsOrDisabled);
        Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("r--------")); // 0400 allowed
        assertNotNull(cfg.loadSigningKey());

        // Symlink rejected
        Path link = Files.createSymbolicLink(tempDir.resolve("link-key.json"), keyFile);
        var linkCfg = new SecurityEventConfig(k -> SecurityEventConfig.SIGNING_KEY_FILE_ENV.equals(k) ? link.toString() : null);
        assertThrows(IllegalStateException.class, linkCfg::loadSigningKey);

        // Dot segments & relative paths rejected
        for (String bad : List.of("relative/key.json", tempDir + "/./key-perm.json", tempDir + "/../key-perm.json")) {
            var badCfg = new SecurityEventConfig(k -> SecurityEventConfig.SIGNING_KEY_FILE_ENV.equals(k) ? bad : null);
            assertThrows(IllegalStateException.class, badCfg::loadSigningKey);
        }

        // Size limit (>64 KiB signing key) rejected
        Path hugeKey = writeSecretFile("huge-key.json", "x".repeat(SecurityEventConfig.MAX_SIGNING_KEY_BYTES + 1), "rw-------");
        var hugeCfg = new SecurityEventConfig(k -> SecurityEventConfig.SIGNING_KEY_FILE_ENV.equals(k) ? hugeKey.toString() : null);
        assertThrows(IllegalStateException.class, hugeCfg::loadSigningKey);

        // Insecure http:// rejected unless KC_CN_ALLOW_INSECURE_HTTP=true
        Path httpTargets = writeTargetsFile("http-targets.json", "http://mock:9000/api/v1/auth/security-events");
        var strictHttp = new SecurityEventConfig(k -> SecurityEventConfig.TARGETS_FILE_ENV.equals(k) ? httpTargets.toString() : null);
        assertThrows(IllegalStateException.class, strictHttp::loadTargets);
        var allowHttp = new SecurityEventConfig(k -> switch (k) {
            case SecurityEventConfig.TARGETS_FILE_ENV -> httpTargets.toString();
            case "KC_CN_ALLOW_INSECURE_HTTP" -> "true";
            default -> null;
        });
        assertNotNull(allowHttp.loadTargets());

        // Cache invalidates on mtime change
        var first = allowHttp.loadTargets();
        Files.setLastModifiedTime(httpTargets, FileTime.from(Instant.now().plusSeconds(10)));
        assertNotSame(first, allowHttp.loadTargets());

        // RR-002: ES256 rejects non-P-256 256-bit EC curves (e.g., secp256k1) at config load time
        var secp256k1 = new ECParameterSpec(
                new EllipticCurve(new ECFieldFp(new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)),
                        BigInteger.ZERO, BigInteger.valueOf(7)),
                new ECPoint(new BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16),
                        new BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)),
                new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16), 1);
        PrivateKey k1Key = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(BigInteger.valueOf(7), secp256k1));
        String k1Pem = "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(k1Key.getEncoded()) + "\n-----END PRIVATE KEY-----\n";
        Path k1File = writeSecretFile("key-secp256k1.json",
                JsonSerialization.writeValueAsString(Map.of("version", 1, "kid", "bad-ec", "alg", "ES256", "privateKeyPem", k1Pem)),
                "rw-------");
        var k1Cfg = new SecurityEventConfig(k -> SecurityEventConfig.SIGNING_KEY_FILE_ENV.equals(k) ? k1File.toString() : null);
        assertThrows(IllegalStateException.class, k1Cfg::loadSigningKey);
    }

    @Test
    void signerEmitsExact18ClaimSeceventJwtAndVerifiesForAllAlgorithms() throws Exception {
        var event = new SecurityEventOutboxEntity();
        event.setEventId("evt_0123456789abcdef0123456789abcdef");
        event.setRealmId("realm-1");
        event.setSourceRef("kc-central-main");
        event.setSubject("user-sub-1");
        event.setEventType(SecurityEventOutboxService.TYPE_ENABLED);
        event.setOccurredAtSec(1797113400L);
        event.setAccountStatus(SecurityEventOutboxService.STATUS_ENABLED);
        event.setStateVersion(1L);
        event.setRevocationVersion(0L);
        event.setRevokedThroughSec(null);

        for (String alg : List.of("EdDSA", "RS256", "PS256", "ES256")) {
            KeyPair kp = generateKeyPair(alg);
            var key = new SecurityEventConfig.SigningKeyConfig("kid-" + alg, alg, kp.getPrivate());
            String jws = SecurityEventSigner.sign(key, "https://idp.example.edu.cn/realms/cn-example",
                    "https://platform.example.edu.cn", "PLATFORM", event, 1797113800L);
            String[] parts = jws.split("\\.");
            assertEquals(3, parts.length);

            JsonNode header = JsonSerialization.mapper.readTree(Base64.getUrlDecoder().decode(parts[0]));
            assertEquals(alg, header.get("alg").asText());
            assertEquals("kid-" + alg, header.get("kid").asText());
            assertEquals("secevent+jwt", header.get("typ").asText());
            assertEquals(3, header.size());

            JsonNode claims = JsonSerialization.mapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            assertEquals(18, claims.size());
            assertEquals("https://idp.example.edu.cn/realms/cn-example", claims.get("iss").asText());
            assertEquals("https://platform.example.edu.cn/api/v1/auth/security-events", claims.get("aud").asText());
            assertEquals(1797113800L, claims.get("iat").asLong());
            assertEquals(1797114100L, claims.get("exp").asLong());
            assertEquals(1797113800L, claims.get("nbf").asLong());
            assertTrue(claims.get("jti").asText().startsWith("jti_"));
            assertEquals(1, claims.get("schemaVersion").asInt());
            assertEquals("evt_0123456789abcdef0123456789abcdef", claims.get("eventId").asText());
            assertEquals("kc-central-main", claims.get("sourceRef").asText());
            assertEquals("user-sub-1", claims.get("subject").asText());
            assertEquals("PLATFORM", claims.get("targetSchoolId").asText());
            assertEquals("SOURCE_SUBJECT", claims.get("scope").asText());
            assertEquals("ACCOUNT_ENABLED", claims.get("eventType").asText());
            assertEquals("2026-12-12T22:10:00.000Z", claims.get("occurredAt").asText());
            assertEquals("1", claims.get("stateVersion").asText());
            assertEquals("ENABLED", claims.get("accountStatus").asText());
            assertEquals("0", claims.get("revocationVersion").asText());
            assertTrue(claims.has("revokedThrough"));
            assertTrue(claims.get("revokedThrough").isNull());

            byte[] sigBytes = Base64.getUrlDecoder().decode(parts[2]);
            if ("ES256".equals(alg)) assertEquals(64, sigBytes.length);
            assertTrue(verifySignature(alg, kp.getPublic(), (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), sigBytes));
        }
    }

    private static boolean verifySignature(String alg, PublicKey pub, byte[] input, byte[] sigBytes) throws Exception {
        Signature s = switch (alg) {
            case "EdDSA" -> Signature.getInstance("Ed25519");
            case "RS256" -> Signature.getInstance("SHA256withRSA");
            case "PS256" -> {
                Signature pss = Signature.getInstance("RSASSA-PSS");
                pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield pss;
            }
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            default -> throw new IllegalArgumentException(alg);
        };
        s.initVerify(pub);
        s.update(input);
        return s.verify(sigBytes);
    }

    @Test
    void outboxStateMachineIdempotencyTombstoneAndFailClosedRollback() throws Exception {
        KeyPair kp = generateKeyPair("EdDSA");
        Path keyFile = writeKeyFile("key-sm.json", "kid-sm", "EdDSA", kp);
        Path targetsFile = writeTargetsFile("targets-sm.json", "https://platform.example.edu.cn/api/v1/auth/security-events");
        var env = Map.of(
                SecurityEventConfig.TARGETS_FILE_ENV, targetsFile.toString(),
                SecurityEventConfig.SIGNING_KEY_FILE_ENV, keyFile.toString());
        var cfg = new SecurityEventConfig(env::get);
        var clock = new TestState.Time();
        var wakeCount = new AtomicInteger();
        var service = new SecurityEventOutboxService(cfg, wakeCount::incrementAndGet, clock);

        var states = new HashMap<SubjectSecurityStateId, SubjectSecurityStateEntity>();
        var outboxes = new HashMap<String, SecurityEventOutboxEntity>();
        var outboxByOpKey = new HashMap<String, SecurityEventOutboxEntity>();
        var deliveries = new HashMap<String, SecurityEventDeliveryEntity>();

        var em = mock(EntityManager.class);
        doAnswer(inv -> {
            Object entity = inv.getArgument(0);
            if (entity instanceof SubjectSecurityStateEntity s) states.put(s.getId(), s);
            else if (entity instanceof SecurityEventOutboxEntity o) {
                outboxes.put(o.getEventId(), o);
                if (o.getOperationKey() != null) outboxByOpKey.put(o.getOperationKey(), o);
            } else if (entity instanceof SecurityEventDeliveryEntity d) deliveries.put(d.getDeliveryId(), d);
            return null;
        }).when(em).persist(any());
        when(em.find(eq(SubjectSecurityStateEntity.class), any(), any(LockModeType.class)))
                .thenAnswer(inv -> states.get(inv.getArgument(1)));
        when(em.find(eq(SecurityEventDeliveryEntity.class), any()))
                .thenAnswer(inv -> deliveries.get(inv.getArgument(1)));
        when(em.find(eq(SecurityEventDeliveryEntity.class), any(), any(LockModeType.class)))
                .thenAnswer(inv -> deliveries.get(inv.getArgument(1)));
        when(em.find(eq(SecurityEventOutboxEntity.class), any()))
                .thenAnswer(inv -> outboxes.get(inv.getArgument(1)));

        @SuppressWarnings("unchecked")
        TypedQuery<SecurityEventOutboxEntity> opQuery = mock(TypedQuery.class);
        var lastOpKey = new AtomicReference<String>();
        when(em.createQuery(contains("operationKey"), eq(SecurityEventOutboxEntity.class))).thenReturn(opQuery);
        when(opQuery.setParameter(eq("opKey"), any())).thenAnswer(inv -> { lastOpKey.set(inv.getArgument(1)); return opQuery; });
        when(opQuery.setMaxResults(1)).thenReturn(opQuery);
        when(opQuery.getResultList()).thenAnswer(inv -> {
            var found = outboxByOpKey.get(lastOpKey.get());
            return found == null ? List.of() : List.of(found);
        });

        @SuppressWarnings("unchecked")
        TypedQuery<String> dlvIdQuery = mock(TypedQuery.class);
        var lastEventId = new AtomicReference<String>();
        when(em.createQuery(contains("select d.deliveryId"), eq(String.class))).thenReturn(dlvIdQuery);
        when(dlvIdQuery.setParameter(eq("eventId"), any())).thenAnswer(inv -> { lastEventId.set(inv.getArgument(1)); return dlvIdQuery; });
        when(dlvIdQuery.getResultList()).thenAnswer(inv -> deliveries.values().stream()
                .filter(d -> lastEventId.get().equals(d.getEventId()))
                .map(SecurityEventDeliveryEntity::getDeliveryId).sorted().toList());

        var hSession = mock(Session.class);
        var hTx = mock(Transaction.class);
        when(hTx.isActive()).thenReturn(true);
        when(em.unwrap(Session.class)).thenReturn(hSession);
        when(hSession.getTransaction()).thenReturn(hTx);

        var kcSession = mock(KeycloakSession.class);
        var jpa = mock(JpaConnectionProvider.class);
        when(jpa.getEntityManager()).thenReturn(em);
        when(kcSession.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);

        var tx = mock(KeycloakTransactionManager.class);
        var afterCompletions = new ArrayList<KeycloakTransaction>();
        when(tx.isActive()).thenReturn(true);
        doAnswer(inv -> { afterCompletions.add(inv.getArgument(0)); return null; }).when(tx).enlistAfterCompletion(any());
        when(kcSession.getTransactionManager()).thenReturn(tx);

        var realm = mock(RealmModel.class);
        when(realm.getId()).thenReturn("realm-1");
        when(realm.getName()).thenReturn("cn-example");

        var user = mock(UserModel.class);
        when(user.getId()).thenReturn("sub-1");
        when(user.isEnabled()).thenReturn(true);
        when(user.isServiceAccount()).thenReturn(false);
        var users = mock(UserProvider.class);
        when(users.getUserById(realm, "sub-1")).thenReturn(user);
        when(kcSession.users()).thenReturn(users);

        // 1. Disable: stateVersion=1, revocationVersion=1
        var e1 = service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_DISABLED, false);
        assertNotNull(e1);
        assertEquals(1L, e1.outbox().getStateVersion());
        assertEquals(1L, e1.outbox().getRevocationVersion());
        assertEquals(clock.instant().getEpochSecond(), e1.outbox().getRevokedThroughSec());
        assertEquals(2, e1.deliveryIds().size());
        // Wake-up only runs on commit, not rollback
        assertEquals(0, wakeCount.get());
        var cb1 = afterCompletions.removeLast();
        cb1.begin();
        cb1.commit();
        assertEquals(1, wakeCount.get());

        // RR-004: Overlapping duplicate disable under lock is deduped (0 new event, 0 version bump)
        assertNull(service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_DISABLED, false));
        assertEquals(1L, states.get(new SubjectSecurityStateId("realm-1", "sub-1")).getStateVersion());
        assertEquals(1L, states.get(new SubjectSecurityStateId("realm-1", "sub-1")).getRevocationVersion());

        // 2. Re-enable preserves revocationVersion and revokedThroughSec
        clock.advance(60);
        var e2 = service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_ENABLED, true);
        assertNotNull(e2);
        assertEquals(2L, e2.outbox().getStateVersion());
        assertEquals(1L, e2.outbox().getRevocationVersion());
        assertEquals(e1.outbox().getRevokedThroughSec(), e2.outbox().getRevokedThroughSec());
        var cb2 = afterCompletions.removeLast();
        cb2.begin();
        cb2.rollback();
        assertEquals(1, wakeCount.get()); // rollback did not wake

        // RR-004: Overlapping duplicate enable without permanent lockout is deduped
        assertNull(service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_ENABLED, true));

        // RR-003 + RR-004 + RR-005: Permanent lockout records single-use marker even if signing config is temporarily broken;
        // once config recovers, first Admin re-enable consumes it and duplicate re-enable is deduped
        int outboxBeforeLock = outboxes.size();
        Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-r--r--"));
        try {
            service.markPermanentLockout(kcSession, realm, "sub-1");
        } finally {
            Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-------"));
        }
        assertEquals(outboxBeforeLock, outboxes.size());
        assertTrue(states.get(new SubjectSecurityStateId("realm-1", "sub-1")).isPermanentLockout());
        clock.advance(30);
        var eLockoutRecover = service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_ENABLED, true);
        assertNotNull(eLockoutRecover);
        assertEquals(3L, eLockoutRecover.outbox().getStateVersion());
        assertEquals(1L, eLockoutRecover.outbox().getRevocationVersion());
        assertEquals(e1.outbox().getRevokedThroughSec(), eLockoutRecover.outbox().getRevokedThroughSec());
        assertFalse(states.get(new SubjectSecurityStateId("realm-1", "sub-1")).isPermanentLockout());
        assertNull(service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_ENABLED, true));

        // 3. SESSIONS_REVOKED keeps stateVersion=3, increments revocationVersion=2
        clock.advance(60);
        var e3 = service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_SESSIONS_REVOKED, true);
        assertNotNull(e3);
        assertEquals(3L, e3.outbox().getStateVersion());
        assertEquals(2L, e3.outbox().getRevocationVersion());
        assertEquals(clock.instant().getEpochSecond(), e3.outbox().getRevokedThroughSec());

        // 4. AUTHORIZATION_REVOKED idempotency & cross-subject 409
        var ar1 = service.recordAuthorizationRevoked(kcSession, realm, "app-bff", "sub-1", "op-authz-001");
        assertNull(ar1.error());
        assertFalse(ar1.recorded().idempotentReplay());
        assertEquals(3L, ar1.recorded().outbox().getRevocationVersion());
        var arReplay = service.recordAuthorizationRevoked(kcSession, realm, "app-bff", "sub-1", "op-authz-001");
        assertNull(arReplay.error());
        assertTrue(arReplay.recorded().idempotentReplay());
        assertEquals(ar1.recorded().outbox().getEventId(), arReplay.recorded().outbox().getEventId());
        var arConflict = service.recordAuthorizationRevoked(kcSession, realm, "app-bff", "sub-other", "op-authz-001");
        assertEquals(SecurityEventOutboxService.AuthzRevokeError.OPERATION_CONFLICT, arConflict.error());
        var arUnknown = service.recordAuthorizationRevoked(kcSession, realm, "app-bff", "sub-missing", "op-authz-002");
        assertEquals(SecurityEventOutboxService.AuthzRevokeError.ACCOUNT_UNAVAILABLE, arUnknown.error());

        // 5. ACCOUNT_DELETED tombstone blocks all subsequent events
        clock.advance(30);
        var eDel = service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_DELETED, false);
        assertNotNull(eDel);
        assertEquals("DELETED", eDel.outbox().getAccountStatus());
        assertEquals(4L, eDel.outbox().getStateVersion());
        assertEquals(4L, eDel.outbox().getRevocationVersion());
        assertNull(service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_ENABLED, true));
        assertNull(service.captureEvent(kcSession, realm, "sub-1", SecurityEventOutboxService.TYPE_SESSIONS_REVOKED, false));
        var arAfterDel = service.recordAuthorizationRevoked(kcSession, realm, "app-bff", "sub-1", "op-authz-003");
        assertEquals(SecurityEventOutboxService.AuthzRevokeError.ACCOUNT_DELETED, arAfterDel.error());

        // 6. Fail-closed marks both Keycloak tx and Hibernate tx rollbackOnly on DB failure
        doThrow(new RuntimeException("simulated DB failure")).when(em).flush();
        assertThrows(RuntimeException.class, () ->
                service.captureEvent(kcSession, realm, "sub-new", SecurityEventOutboxService.TYPE_DISABLED, false));
        verify(tx, atLeastOnce()).setRollbackOnly();
        verify(hTx, atLeastOnce()).markRollbackOnly();
    }

    @Test
    void listenerCapturesOnlyAuthoritativeMutationsWithZeroFalsePositives() {
        var outbox = mock(SecurityEventOutboxService.class);
        var session = mock(KeycloakSession.class);
        var realms = mock(RealmProvider.class);
        var users = mock(UserProvider.class);
        var realm = mock(RealmModel.class);
        var user = mock(UserModel.class);
        var svcUser = mock(UserModel.class);

        when(session.realms()).thenReturn(realms);
        when(session.users()).thenReturn(users);
        when(realms.getRealm("r1")).thenReturn(realm);
        when(users.getUserById(realm, "u1")).thenReturn(user);
        when(users.getUserById(realm, "svc1")).thenReturn(svcUser);
        when(user.getId()).thenReturn("u1");
        when(user.isEnabled()).thenReturn(false);
        when(user.isServiceAccount()).thenReturn(false);
        when(svcUser.isServiceAccount()).thenReturn(true);

        var listener = new SecurityEventListenerProviderFactory.Listener(session, outbox);

        // User events (normal logout, revoke grant, password update, profile update) => zero capture
        for (var type : List.of(EventType.LOGOUT, EventType.REVOKE_GRANT, EventType.UPDATE_PASSWORD, EventType.UPDATE_PROFILE)) {
            var ev = new Event();
            ev.setType(type);
            ev.setRealmId("r1");
            ev.setUserId("u1");
            listener.onEvent(ev);
        }

        // Normal profile edit (no previous_enabled/updated_enabled) => zero capture
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/u1", Map.of(), null), false);
        // Single session delete => zero capture
        listener.onEvent(adminEvent(ResourceType.USER_SESSION, OperationType.DELETE, "sessions/s1", Map.of(), null), false);
        // Consent delete => zero capture
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.DELETE, "users/u1/consents/c1", Map.of(), null), false);
        // Service account disable => zero capture
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/svc1",
                Map.of("previous_enabled", "true", "updated_enabled", "false"), null), false);
        // Failed admin event => zero capture
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/u1",
                Map.of("previous_enabled", "true", "updated_enabled", "false"), "error"), false);
        verifyNoInteractions(outbox);

        // Real enabled flip -> ACCOUNT_DISABLED
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/u1",
                Map.of("previous_enabled", "true", "updated_enabled", "false"), null), false);
        verify(outbox).captureEvent(session, realm, "u1", SecurityEventOutboxService.TYPE_DISABLED, false);

        // Admin logout & reset-password -> SESSIONS_REVOKED
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/u1/logout", Map.of(), null), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/u1/reset-password", Map.of(), null), false);
        verify(outbox, times(2)).captureEvent(session, realm, "u1", SecurityEventOutboxService.TYPE_SESSIONS_REVOKED, false);

        // Native permanent lockout event records marker only (zero captureEvent)
        var lockEv = new Event();
        lockEv.setType(EventType.USER_DISABLED_BY_PERMANENT_LOCKOUT);
        lockEv.setRealmId("r1");
        lockEv.setUserId("u1");
        listener.onEvent(lockEv);
        verify(outbox).markPermanentLockout(session, realm, "u1");
    }

    private static AdminEvent adminEvent(ResourceType rt, OperationType op, String path, Map<String, String> details, String error) {
        var ev = new AdminEvent();
        ev.setRealmId("r1");
        ev.setResourceType(rt);
        ev.setOperationType(op);
        ev.setResourcePath(path);
        ev.setDetails(details);
        ev.setError(error);
        return ev;
    }

    @Test
    void dispatcherStateMachineBackoffDegradedAndLiveHttpResignOver300s() throws Exception {
        // RR-001: Native claim SQL qualifies own table with Hibernate's {h-schema} placeholder for custom KC_DB_SCHEMA
        assertTrue(SecurityEventDispatcher.CLAIM_SQL.contains("{h-schema}cn_security_event_delivery"));

        // RR-002: Signing failure during deliver() yields RETRYING (signing_error) so attemptCount/backoff still advance
        var badCfg = mock(SecurityEventConfig.class);
        var badRealmCfg = new SecurityEventConfig.RealmConfig("kc-central-main", "https://idp.example.edu.cn/realms/cn-example",
                List.of(new SecurityEventConfig.Target("PLATFORM", "https://platform.example.edu.cn",
                        java.net.URI.create("https://platform.example.edu.cn/api/v1/auth/security-events"))));
        when(badCfg.loadTargets()).thenReturn(new SecurityEventConfig.TargetsConfig(Map.of("cn-example", badRealmCfg)));
        when(badCfg.loadSigningKey()).thenReturn(new SecurityEventConfig.SigningKeyConfig("kid-bad", "UNKNOWN_ALG", generateKeyPair("EdDSA").getPrivate()));
        var badOutbox = new SecurityEventOutboxEntity();
        badOutbox.setEventId("evt_bad");
        badOutbox.setSourceRef("kc-central-main");
        badOutbox.setSubject("sub-1");
        badOutbox.setEventType(SecurityEventOutboxService.TYPE_DISABLED);
        badOutbox.setOccurredAtSec(1797113400L);
        badOutbox.setAccountStatus(SecurityEventOutboxService.STATUS_DISABLED);
        badOutbox.setStateVersion(1L);
        badOutbox.setRevocationVersion(1L);
        badOutbox.setRevokedThroughSec(1797113400L);
        try (var badDisp = new SecurityEventDispatcher(null, badCfg, new TestState.Time(),
                (u, t, i) -> { throw new AssertionError("HTTP must not be called on signing failure"); })) {
            var signErr = badDisp.deliver(new SecurityEventDispatcher.ClaimedDelivery("dlv_bad", "cn-example", "PLATFORM", badOutbox));
            assertEquals(SecurityEventDispatcher.OutcomeKind.RETRYING, signErr.kind());
            assertEquals("signing_error", signErr.errorCode());
        }

        // Classification & backoff progression (attempts 1..10)
        var d = new SecurityEventDeliveryEntity();
        d.setDeliveryId("dlv_0123456789abcdef0123456789abcdef");
        d.setEventId("evt_0123456789abcdef0123456789abcdef");
        d.setTargetId("PLATFORM");
        d.setStatus(SecurityEventOutboxService.DLV_PENDING);
        long t0 = 1_700_000_000_000L;

        // Invalid 200 receipt -> RETRYING
        var bad200 = SecurityEventDispatcher.classify(200, "{\"data\":{\"processingStatus\":\"IGNORED\"}}".getBytes(), d.getEventId());
        assertEquals(SecurityEventDispatcher.OutcomeKind.RETRYING, bad200.kind());
        assertEquals("invalid_receipt", bad200.errorCode());

        // 401 -> AUTH_BLOCKED (5m)
        var c401 = SecurityEventDispatcher.classify(401, new byte[0], d.getEventId());
        assertEquals(SecurityEventDispatcher.OutcomeKind.AUTH_BLOCKED, c401.kind());

        // 409 -> QUARANTINED
        var c409 = SecurityEventDispatcher.classify(409, new byte[0], d.getEventId());
        assertEquals(SecurityEventDispatcher.OutcomeKind.QUARANTINED, c409.kind());

        // 10 consecutive 503 failures: 1..9 RETRYING with backoff ladder, 10+ DEGRADED_RETRYING (never DEAD)
        var c503 = SecurityEventDispatcher.classify(503, new byte[0], d.getEventId());
        long[] expectedBase = {1_000, 2_000, 5_000, 15_000, 30_000, 60_000, 300_000, 900_000, 900_000, 900_000};
        for (int i = 0; i < 10; i++) {
            SecurityEventDispatcher.applyOutcome(d, c503, t0, 0.5); // 0.8 + 0.4*0.5 = 1.0x exact base
            assertEquals(i + 1, d.getAttemptCount());
            assertEquals(t0 + expectedBase[i], d.getNextAttemptAt());
            assertEquals(i < 9 ? SecurityEventOutboxService.DLV_RETRYING : SecurityEventOutboxService.DLV_DEGRADED, d.getStatus());
        }

        // Live HTTP delivery with >300s offline jump re-signing fresh iat/exp/jti
        KeyPair kp = generateKeyPair("EdDSA");
        var seenJtis = new ArrayList<String>();
        var seenIats = new ArrayList<Long>();
        var statusCode = new AtomicInteger(503);

        try (var server = new TestHttpServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("{}", new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            assertNotNull(auth);
            assertTrue(auth.startsWith("Bearer "));
            String[] jwt = auth.substring(7).split("\\.");
            JsonNode claims = JsonSerialization.mapper.readTree(Base64.getUrlDecoder().decode(jwt[1]));
            seenJtis.add(claims.get("jti").asText());
            seenIats.add(claims.get("iat").asLong());
            assertEquals(300L, claims.get("exp").asLong() - claims.get("iat").asLong());
            int code = statusCode.get();
            if (code == 200) {
                TestHttpServer.json(exchange, 200,
                        "{\"data\":{\"eventId\":\"" + claims.get("eventId").asText()
                                + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_e2e_001\"}}");
            } else {
                TestHttpServer.json(exchange, code, "{\"error\":\"offline\"}");
            }
        })) {
            Path keyFile = writeKeyFile("key-http.json", "kid-http", "EdDSA", kp);
            Path targetsFile = writeTargetsFile("targets-http.json", server.uri("/api/v1/auth/security-events").toASCIIString());
            var env = Map.of(
                    SecurityEventConfig.TARGETS_FILE_ENV, targetsFile.toString(),
                    SecurityEventConfig.SIGNING_KEY_FILE_ENV, keyFile.toString(),
                    "KC_CN_ALLOW_INSECURE_HTTP", "true");
            var cfg = new SecurityEventConfig(env::get);
            var clock = new TestState.Time();

            var outbox = new SecurityEventOutboxEntity();
            outbox.setEventId("evt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            outbox.setRealmId("realm-1");
            outbox.setSourceRef("kc-central-main");
            outbox.setSubject("sub-1");
            outbox.setEventType(SecurityEventOutboxService.TYPE_DISABLED);
            outbox.setOccurredAtSec(clock.instant().getEpochSecond());
            outbox.setAccountStatus(SecurityEventOutboxService.STATUS_DISABLED);
            outbox.setStateVersion(1L);
            outbox.setRevocationVersion(1L);
            outbox.setRevokedThroughSec(clock.instant().getEpochSecond());

            try (var dispatcher = new SecurityEventDispatcher(null, cfg, clock,
                    (uri, token, insecure) -> HttpTransport.postJson(uri, token, "{}", 10, 64 * 1024, insecure))) {
                var claimed = new SecurityEventDispatcher.ClaimedDelivery("dlv_1", "cn-example", "PLATFORM", outbox);
                var failOutcome = dispatcher.deliver(claimed);
                assertEquals(SecurityEventDispatcher.OutcomeKind.RETRYING, failOutcome.kind());
                assertEquals(503, failOutcome.httpStatus());

                // Advance clock by 360s (>300s JWT TTL) and bring target online
                clock.advance(360);
                statusCode.set(200);
                var okOutcome = dispatcher.deliver(claimed);
                assertEquals(SecurityEventDispatcher.OutcomeKind.DELIVERED, okOutcome.kind());
                assertEquals("aud_e2e_001", okOutcome.auditRef());

                assertEquals(2, seenJtis.size());
                assertNotEquals(seenJtis.get(0), seenJtis.get(1));
                assertEquals(360L, seenIats.get(1) - seenIats.get(0));
            }
        }
    }

    @Test
    void replayDeliveryHandlesQuarantinedDeliveredAndRemovedTarget() throws Exception {
        KeyPair kp = generateKeyPair("EdDSA");
        Path keyFile = writeKeyFile("key-rp.json", "kid-rp", "EdDSA", kp);
        Path targetsFile = writeTargetsFile("targets-rp.json", "https://platform.example.edu.cn/api/v1/auth/security-events");
        var env = Map.of(
                SecurityEventConfig.TARGETS_FILE_ENV, targetsFile.toString(),
                SecurityEventConfig.SIGNING_KEY_FILE_ENV, keyFile.toString());
        var cfg = new SecurityEventConfig(env::get);
        var clock = new TestState.Time();
        var service = new SecurityEventOutboxService(cfg, () -> {}, clock);

        var outbox = new SecurityEventOutboxEntity();
        outbox.setEventId("evt_1");
        outbox.setRealmId("realm-1");

        var dlv = new SecurityEventDeliveryEntity();
        dlv.setDeliveryId("dlv_0123456789abcdef0123456789abcdef");
        dlv.setEventId("evt_1");
        dlv.setTargetId("PLATFORM");
        dlv.setStatus(SecurityEventOutboxService.DLV_QUARANTINED);

        var em = mock(EntityManager.class);
        when(em.find(SecurityEventDeliveryEntity.class, dlv.getDeliveryId(), LockModeType.PESSIMISTIC_WRITE)).thenReturn(dlv);
        when(em.find(SecurityEventOutboxEntity.class, "evt_1")).thenReturn(outbox);

        var kcSession = mock(KeycloakSession.class);
        var jpa = mock(JpaConnectionProvider.class);
        when(jpa.getEntityManager()).thenReturn(em);
        when(kcSession.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        var realm = mock(RealmModel.class);
        when(realm.getId()).thenReturn("realm-1");
        when(realm.getName()).thenReturn("cn-example");

        // Replay QUARANTINED succeeds
        var ok = service.replayDelivery(kcSession, realm, dlv.getDeliveryId());
        assertNull(ok.error());
        assertEquals(SecurityEventOutboxService.DLV_PENDING, dlv.getStatus());

        // Already DELIVERED -> ALREADY_DELIVERED
        dlv.setStatus(SecurityEventOutboxService.DLV_DELIVERED);
        assertEquals(SecurityEventOutboxService.ReplayError.ALREADY_DELIVERED,
                service.replayDelivery(kcSession, realm, dlv.getDeliveryId()).error());

        // Target removed from live config -> TARGET_NOT_CONFIGURED
        dlv.setStatus(SecurityEventOutboxService.DLV_AUTH_BLOCKED);
        dlv.setTargetId("org_ffffffffffffffffffffffff");
        assertEquals(SecurityEventOutboxService.ReplayError.TARGET_NOT_CONFIGURED,
                service.replayDelivery(kcSession, realm, dlv.getDeliveryId()).error());

        // Cross-realm lookup -> NOT_FOUND
        var otherRealm = mock(RealmModel.class);
        when(otherRealm.getId()).thenReturn("realm-other");
        assertEquals(SecurityEventOutboxService.ReplayError.NOT_FOUND,
                service.replayDelivery(kcSession, otherRealm, dlv.getDeliveryId()).error());
    }
}
