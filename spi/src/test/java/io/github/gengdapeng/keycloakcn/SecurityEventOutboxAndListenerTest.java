package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.TypedQuery;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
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

class SecurityEventOutboxAndListenerTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String REALM_ID = "realm-uuid-1";
    private static final String REALM_NAME = "jwxt-local";
    private static final String SCHOOL_A = "org_0123456789abcdef01234567";

    @TempDir
    Path tempDir;

    private final TestState.Time clock = new TestState.Time();
    private final Map<SubjectSecurityStateId, SubjectSecurityStateEntity> states = new LinkedHashMap<>();
    private final Map<String, SecurityEventOutboxEntity> outbox = new LinkedHashMap<>();
    private final Map<String, SecurityEventDeliveryEntity> deliveries = new LinkedHashMap<>();
    private final List<KeycloakTransaction> afterCompletions = new ArrayList<>();
    private final AtomicInteger wakeupCount = new AtomicInteger();

    private EntityManager em;
    private KeycloakSession session;
    private KeycloakTransactionManager txManager;
    private RealmModel realm;
    private UserModel humanUser;
    private UserModel serviceAccount;
    private SecurityEventConfig config;
    private SecurityEventSigner signer;
    private SecurityEventStore store;
    private SecurityEventListenerProvider listener;
    private KeyPair keyPair;
    private boolean failFlush;

    @BeforeEach
    void setup() throws Exception {
        keyPair = SecurityEventSignerAndConfigTest.generateKeyPair("EdDSA");
        Path targetsFile = tempDir.resolve("targets.json");
        Path keyFile = tempDir.resolve("key.json");
        Files.writeString(targetsFile, """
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
                        }
                      ]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);
        Files.writeString(keyFile, SecurityEventSignerAndConfigTest.keyFileJson("kid-e2e", "EdDSA", keyPair), StandardCharsets.UTF_8);

        Map<String, String> env = Map.of(
                SecurityEventConfig.ENV_TARGETS_FILE, targetsFile.toString(),
                SecurityEventConfig.ENV_SIGNING_KEY_FILE, keyFile.toString());
        config = new SecurityEventConfig(env::get);
        signer = new SecurityEventSigner(env::get);
        store = new SecurityEventStore(clock, wakeupCount::incrementAndGet);

        em = mock(EntityManager.class);
        when(em.getEntityManagerFactory()).thenReturn(null);
        doAnswer(inv -> {
            Object entity = inv.getArgument(0);
            if (entity instanceof SubjectSecurityStateEntity s) {
                states.put(new SubjectSecurityStateId(s.getRealmId(), s.getSubject()), s);
            } else if (entity instanceof SecurityEventOutboxEntity o) {
                outbox.put(o.getEventId(), o);
            } else if (entity instanceof SecurityEventDeliveryEntity d) {
                deliveries.put(d.getDeliveryId(), d);
            }
            return null;
        }).when(em).persist(any());
        doAnswer(inv -> findEntity(inv.getArgument(0), inv.getArgument(1)))
                .when(em).find(any(Class.class), any());
        doAnswer(inv -> findEntity(inv.getArgument(0), inv.getArgument(1)))
                .when(em).find(any(Class.class), any(), any(LockModeType.class));
        doAnswer(inv -> {
            if (failFlush) throw new RuntimeException("simulated DB failure");
            return null;
        }).when(em).flush();

        var jpa = mock(JpaConnectionProvider.class);
        when(jpa.getEntityManager()).thenReturn(em);

        txManager = mock(KeycloakTransactionManager.class);
        when(txManager.isActive()).thenReturn(true);
        doAnswer(inv -> {
            KeycloakTransaction hook = inv.getArgument(0);
            hook.begin();
            afterCompletions.add(hook);
            return null;
        }).when(txManager).enlistAfterCompletion(any());

        realm = mock(RealmModel.class);
        when(realm.getId()).thenReturn(REALM_ID);
        when(realm.getName()).thenReturn(REALM_NAME);

        humanUser = mock(UserModel.class);
        when(humanUser.getId()).thenReturn("user-1");
        when(humanUser.isEnabled()).thenReturn(true);
        when(humanUser.isServiceAccount()).thenReturn(false);

        serviceAccount = mock(UserModel.class);
        when(serviceAccount.getId()).thenReturn("svc-1");
        when(serviceAccount.isEnabled()).thenReturn(true);
        when(serviceAccount.isServiceAccount()).thenReturn(true);

        var realms = mock(RealmProvider.class);
        when(realms.getRealm(REALM_ID)).thenReturn(realm);

        var users = mock(UserProvider.class);
        when(users.getUserById(realm, "user-1")).thenReturn(humanUser);
        when(users.getUserById(realm, "svc-1")).thenReturn(serviceAccount);

        session = mock(KeycloakSession.class);
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(session.getTransactionManager()).thenReturn(txManager);
        when(session.realms()).thenReturn(realms);
        when(session.users()).thenReturn(users);

        listener = new SecurityEventListenerProvider(session, config, store);
    }

    private Object findEntity(Class<?> type, Object id) {
        if (type == SubjectSecurityStateEntity.class) return states.get(id);
        if (type == SecurityEventOutboxEntity.class) return outbox.get(id);
        if (type == SecurityEventDeliveryEntity.class) return deliveries.get(id);
        return null;
    }

    private void commitHooks() {
        var hooks = List.copyOf(afterCompletions);
        afterCompletions.clear();
        hooks.forEach(KeycloakTransaction::commit);
    }

    private void rollbackHooks() {
        var hooks = List.copyOf(afterCompletions);
        afterCompletions.clear();
        hooks.forEach(KeycloakTransaction::rollback);
    }

    @Test
    void monotonicStateMachineAcrossDisableEnableRevokeAndDelete() {
        long t1 = clock.instant().getEpochSecond();
        when(humanUser.isEnabled()).thenReturn(false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        commitHooks();

        assertEquals(1, outbox.size());
        assertEquals(2, deliveries.size()); // PLATFORM + SCHOOL_A
        assertEquals(1, wakeupCount.get());
        var ev1 = outbox.values().iterator().next();
        assertEquals("ACCOUNT_DISABLED", ev1.getEventType());
        assertEquals("DISABLED", ev1.getAccountStatus());
        assertEquals(1L, ev1.getStateVersion());
        assertEquals(1L, ev1.getRevocationVersion());
        assertEquals(t1, ev1.getRevokedThroughSec());

        // Duplicate disable emits zero new events
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        assertEquals(1, outbox.size());

        // Re-enable increments stateVersion and PRESERVES revocationVersion + revokedThrough
        clock.advance(60);
        when(humanUser.isEnabled()).thenReturn(true);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "false", "updated_enabled", "true")), false);
        commitHooks();
        assertEquals(2, outbox.size());
        var ev2 = latestOutbox();
        assertEquals("ACCOUNT_ENABLED", ev2.getEventType());
        assertEquals("ENABLED", ev2.getAccountStatus());
        assertEquals(2L, ev2.getStateVersion());
        assertEquals(1L, ev2.getRevocationVersion());
        assertEquals(t1, ev2.getRevokedThroughSec());

        // Admin logout -> SESSIONS_REVOKED (stateVersion unchanged, revocationVersion + 1)
        clock.advance(30);
        long t3 = clock.instant().getEpochSecond();
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();
        assertEquals(3, outbox.size());
        var ev3 = latestOutbox();
        assertEquals("SESSIONS_REVOKED", ev3.getEventType());
        assertEquals("ENABLED", ev3.getAccountStatus());
        assertEquals(2L, ev3.getStateVersion());
        assertEquals(2L, ev3.getRevocationVersion());
        assertEquals(t3, ev3.getRevokedThroughSec());

        // Admin reset-password -> SESSIONS_REVOKED (stateVersion unchanged, revocationVersion + 1)
        clock.advance(20);
        long t4 = clock.instant().getEpochSecond();
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/reset-password", null), false);
        commitHooks();
        assertEquals(4, outbox.size());
        var ev4 = latestOutbox();
        assertEquals("SESSIONS_REVOKED", ev4.getEventType());
        assertEquals(2L, ev4.getStateVersion());
        assertEquals(3L, ev4.getRevocationVersion());
        assertEquals(t4, ev4.getRevokedThroughSec());

        // Subject-level AUTHORIZATION_REVOKED (stateVersion unchanged, revocationVersion + 1)
        clock.advance(10);
        long t5 = clock.instant().getEpochSecond();
        var authRev = store.recordAuthorizationRevoked(session, realm, config.forRealm(realm), "user-1", true);
        commitHooks();
        assertNotNull(authRev);
        assertEquals(SecurityEventModels.EventType.AUTHORIZATION_REVOKED, authRev.eventType());
        assertEquals(2L, authRev.stateVersion());
        assertEquals(4L, authRev.revocationVersion());
        assertEquals(t5, authRev.revokedThroughSec());

        // UserRemovedEvent -> ACCOUNT_DELETED (stateVersion + 1, revocationVersion + 1)
        clock.advance(15);
        long t6 = clock.instant().getEpochSecond();
        UserModel.UserRemovedEvent removed = mock(UserModel.UserRemovedEvent.class);
        when(removed.getRealm()).thenReturn(realm);
        when(removed.getUser()).thenReturn(humanUser);
        when(removed.getKeycloakSession()).thenReturn(session);
        SecurityEventListenerProvider.handleUserRemoved(removed, config, store);
        commitHooks();
        assertEquals(6, outbox.size());
        var ev6 = latestOutbox();
        assertEquals("ACCOUNT_DELETED", ev6.getEventType());
        assertEquals("DELETED", ev6.getAccountStatus());
        assertEquals(3L, ev6.getStateVersion());
        assertEquals(5L, ev6.getRevocationVersion());
        assertEquals(t6, ev6.getRevokedThroughSec());

        // Follow-up AdminEvent(DELETE) or duplicate UserRemovedEvent emits ZERO duplicate events
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.DELETE, "users/user-1", null), false);
        SecurityEventListenerProvider.handleUserRemoved(removed, config, store);
        assertEquals(6, outbox.size());
    }

    @Test
    void firstTimeEnableAndFirstTimeSessionsRevokedSatisfyInitInvariants() {
        // User created disabled, then enabled for the first time: stateVersion=1, revocationVersion=0, revokedThrough=null
        when(humanUser.isEnabled()).thenReturn(true);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "false", "updated_enabled", "true")), false);
        var ev1 = latestOutbox();
        assertEquals("ACCOUNT_ENABLED", ev1.getEventType());
        assertEquals(1L, ev1.getStateVersion());
        assertEquals(0L, ev1.getRevocationVersion());
        assertNull(ev1.getRevokedThroughSec());

        // Another user whose first-ever event is SESSIONS_REVOKED: stateVersion=1, revocationVersion=1, revokedThrough=occurredAt
        UserModel user2 = mock(UserModel.class);
        when(user2.getId()).thenReturn("user-2");
        when(user2.isEnabled()).thenReturn(true);
        when(user2.isServiceAccount()).thenReturn(false);
        when(session.users().getUserById(realm, "user-2")).thenReturn(user2);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-2/logout", null), false);
        var ev2 = latestOutbox();
        assertEquals("SESSIONS_REVOKED", ev2.getEventType());
        assertEquals("ENABLED", ev2.getAccountStatus());
        assertEquals(1L, ev2.getStateVersion());
        assertEquals(1L, ev2.getRevocationVersion());
        assertNotNull(ev2.getRevokedThroughSec());
    }

    @Test
    void strictZeroEventGuardrailsAndRollbackSafety() {
        // 1. Ordinary profile update (no enabled flip)
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1", null), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "true")), false);

        // 2. Single-session delete & single-client consent revoke
        listener.onEvent(adminEvent(ResourceType.USER_SESSION, OperationType.DELETE, "sessions/sid-1", null), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/consents/jwxt-web", null), false);

        // 3. User-facing events: LOGOUT, UPDATE_PASSWORD, UPDATE_PROFILE, REVOKE_GRANT, LOGIN
        for (EventType type : List.of(
                EventType.LOGOUT, EventType.UPDATE_PASSWORD, EventType.UPDATE_PROFILE,
                EventType.REVOKE_GRANT, EventType.LOGIN, EventType.DELETE_ACCOUNT)) {
            Event ev = new Event();
            ev.setType(type);
            ev.setRealmId(REALM_ID);
            ev.setUserId("user-1");
            listener.onEvent(ev);
        }

        // 4. Service account on every admin path & UserRemovedEvent
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/svc-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/svc-1/logout", null), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/svc-1/reset-password", null), false);
        UserModel.UserRemovedEvent svcRemoved = mock(UserModel.UserRemovedEvent.class);
        when(svcRemoved.getRealm()).thenReturn(realm);
        when(svcRemoved.getUser()).thenReturn(serviceAccount);
        when(svcRemoved.getKeycloakSession()).thenReturn(session);
        SecurityEventListenerProvider.handleUserRemoved(svcRemoved, config, store);

        // 5. Errored admin event
        AdminEvent errored = adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null);
        errored.setError("some_error");
        listener.onEvent(errored, false);

        assertTrue(outbox.isEmpty(), "Zero-event guardrails must produce 0 outbox rows");
        assertTrue(deliveries.isEmpty(), "Zero-event guardrails must produce 0 delivery rows");
        assertEquals(0, wakeupCount.get());

        // 6. Transaction rollback does NOT fire wakeup
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        rollbackHooks();
        assertEquals(0, wakeupCount.get());

        // 7. Persistence error marks transaction rollback-only
        failFlush = true;
        assertThrows(RuntimeException.class, () ->
                listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/reset-password", null), false));
        verify(txManager, atLeastOnce()).setRollbackOnly();
    }

    @Test
    void dispatcherStateMachineCoversRetryDegradedResignAuthBlockedQuarantinedAndManualReplay() throws Exception {
        // Seed one event with 2 deliveries (PLATFORM and SCHOOL_A)
        when(humanUser.isEnabled()).thenReturn(false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        commitHooks();
        var ev = latestOutbox();
        var platformDlv = deliveries.values().stream().filter(d -> "PLATFORM".equals(d.getTargetId())).findFirst().orElseThrow();
        var schoolDlv = deliveries.values().stream().filter(d -> SCHOOL_A.equals(d.getTargetId())).findFirst().orElseThrow();

        // Stub JPQL claim query on mock EntityManager
        @SuppressWarnings("unchecked")
        TypedQuery<String> query = mock(TypedQuery.class);
        when(em.createQuery(anyString(), eq(String.class))).thenReturn(query);
        when(query.setParameter(anyString(), any())).thenReturn(query);
        when(query.setMaxResults(anyInt())).thenReturn(query);
        when(query.getResultList()).thenAnswer(inv -> {
            long now = clock.instant().getEpochSecond();
            return deliveries.values().stream()
                    .filter(d -> List.of("PENDING", "RETRYING", "DEGRADED_RETRYING", "AUTH_BLOCKED").contains(d.getStatus()))
                    .filter(d -> d.getNextAttemptAt() == null || d.getNextAttemptAt() <= now)
                    .filter(d -> d.getLockedUntil() == null || d.getLockedUntil() <= now)
                    .sorted(Comparator.comparingLong((SecurityEventDeliveryEntity d) -> d.getNextAttemptAt() == null ? 0L : d.getNextAttemptAt())
                            .thenComparing(SecurityEventDeliveryEntity::getDeliveryId))
                    .map(SecurityEventDeliveryEntity::getDeliveryId)
                    .toList();
        });

        var capturedTokens = new HashMap<String, List<String>>();
        var targetBehavior = new HashMap<String, SecurityEventDispatcher.HttpResult>();
        targetBehavior.put("PLATFORM", new SecurityEventDispatcher.HttpResult(
                200, "{\"code\":\"OK\",\"data\":{\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_platform_1\"}}"));
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(503, "{\"code\":\"SYSTEM.DEPENDENCY_UNAVAILABLE\"}"));

        SecurityEventDispatcher.Transport fakeTransport = (url, bearer) -> {
            String key = url.contains("platform") ? "PLATFORM" : SCHOOL_A;
            capturedTokens.computeIfAbsent(key, k -> new ArrayList<>()).add(bearer);
            var result = targetBehavior.get(key);
            if (result == null) throw new IOException("connection refused");
            return result;
        };

        var dispatcher = new SecurityEventDispatcher(config, signer, fakeTransport, clock, base -> base);

        // Drain 1: PLATFORM delivers immediately; SCHOOL_A fails with 503 -> RETRYING (backoff 1s)
        runOneTick(dispatcher);
        assertEquals("DELIVERED", platformDlv.getStatus());
        assertEquals("aud_platform_1", platformDlv.getReceiverAuditRef());
        assertNull(platformDlv.getNextAttemptAt());
        assertEquals("RETRYING", schoolDlv.getStatus());
        assertEquals(1, schoolDlv.getAttemptCount());
        assertEquals(503, schoolDlv.getLastHttpStatus());
        assertEquals(clock.instant().getEpochSecond() + 1L, schoolDlv.getNextAttemptAt());

        // Drive attempts 2..9 (RETRYING) and attempt 10 (transitions to DEGRADED_RETRYING, NEVER DEAD!)
        long[] expectedBackoffs = {2L, 5L, 15L, 30L, 60L, 300L, 900L, 900L};
        for (int i = 0; i < expectedBackoffs.length; i++) {
            clock.advance(schoolDlv.getNextAttemptAt() - clock.instant().getEpochSecond());
            runOneTick(dispatcher);
            assertEquals("RETRYING", schoolDlv.getStatus(), "Attempt " + (i + 2) + " must stay RETRYING");
            assertEquals(i + 2, schoolDlv.getAttemptCount());
            assertEquals(clock.instant().getEpochSecond() + expectedBackoffs[i], schoolDlv.getNextAttemptAt());
        }
        // Attempt 10 -> DEGRADED_RETRYING with 15m (900s) schedule + high-priority alert
        clock.advance(schoolDlv.getNextAttemptAt() - clock.instant().getEpochSecond());
        runOneTick(dispatcher);
        assertEquals("DEGRADED_RETRYING", schoolDlv.getStatus());
        assertEquals(10, schoolDlv.getAttemptCount());
        assertEquals(clock.instant().getEpochSecond() + 900L, schoolDlv.getNextAttemptAt());
        assertEquals(1L, dispatcher.degradedAlertCount());

        // Receiver comes back online (>300s later!) -> freshly re-signs same eventId with new iat/exp/jti and delivers!
        clock.advance(900);
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(
                200, "{\"code\":\"OK\",\"data\":{\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_school_a_1\"}}"));
        runOneTick(dispatcher);
        assertEquals("DELIVERED", schoolDlv.getStatus());
        assertEquals("aud_school_a_1", schoolDlv.getReceiverAuditRef());
        assertEquals(11, schoolDlv.getAttemptCount());

        List<String> schoolTokens = capturedTokens.get(SCHOOL_A);
        JsonNode firstClaims = decodeClaims(schoolTokens.getFirst());
        JsonNode finalClaims = decodeClaims(schoolTokens.getLast());
        assertEquals(ev.getEventId(), firstClaims.get("eventId").asText());
        assertEquals(ev.getEventId(), finalClaims.get("eventId").asText());
        assertEquals(firstClaims.get("occurredAt").asText(), finalClaims.get("occurredAt").asText());
        assertNotEquals(firstClaims.get("jti").asText(), finalClaims.get("jti").asText());
        assertTrue(finalClaims.get("iat").asLong() - firstClaims.get("iat").asLong() > 300);
        assertEquals(300L, finalClaims.get("exp").asLong() - finalClaims.get("iat").asLong());
        SecurityEventSignerAndConfigTest.verifyJws(schoolTokens.getLast(), "EdDSA", keyPair.getPublic());

        // Test 401 -> AUTH_BLOCKED (5m probe), then 409 -> QUARANTINED (stops auto-retry), then manual replay -> DELIVERED!
        clock.advance(10);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();
        var ev2 = latestOutbox();
        var schoolDlv2 = deliveries.values().stream()
                .filter(d -> ev2.getEventId().equals(d.getEventId()) && SCHOOL_A.equals(d.getTargetId()))
                .findFirst().orElseThrow();

        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(401, "{\"code\":\"AUTH.SECURITY_EVENT_INVALID\"}"));
        runOneTick(dispatcher);
        assertEquals("AUTH_BLOCKED", schoolDlv2.getStatus());
        assertEquals(clock.instant().getEpochSecond() + 300L, schoolDlv2.getNextAttemptAt());
        assertEquals(1L, dispatcher.authBlockedAlertCount());

        clock.advance(300);
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(
                409, "{\"code\":\"COMMON.STATE_CONFLICT\",\"data\":{\"reasonCode\":\"AUTH.SECURITY_EVENT_VERSION_CONFLICT\"}}"));
        runOneTick(dispatcher);
        assertEquals("QUARANTINED", schoolDlv2.getStatus());
        assertEquals("AUTH.SECURITY_EVENT_VERSION_CONFLICT", schoolDlv2.getLastErrorCode());
        assertNull(schoolDlv2.getNextAttemptAt());
        assertEquals(1L, dispatcher.quarantinedAlertCount());

        // Auto-drain does NOT pick up QUARANTINED delivery
        clock.advance(3600);
        assertEquals(0, dispatcher.claimBatchInSession(session, 20).size());

        // Inspection & manual replay
        var snap = store.findDelivery(session, REALM_ID, schoolDlv2.getDeliveryId());
        assertNotNull(snap);
        assertEquals(SecurityEventModels.DeliveryStatus.QUARANTINED, snap.status());
        assertNull(store.findDelivery(session, "other-realm", schoolDlv2.getDeliveryId()));
        assertEquals(SecurityEventStore.ReplayOutcome.ALREADY_DELIVERED,
                store.replayDelivery(session, REALM_ID, platformDlv.getDeliveryId()));
        assertEquals(SecurityEventStore.ReplayOutcome.REPLAYED,
                store.replayDelivery(session, REALM_ID, schoolDlv2.getDeliveryId()));
        commitHooks();
        assertEquals("RETRYING", schoolDlv2.getStatus());
        assertEquals(0, schoolDlv2.getAttemptCount());

        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(
                200, "{\"code\":\"OK\",\"data\":{\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_replayed_1\"}}"));
        runOneTick(dispatcher);
        assertEquals("DELIVERED", schoolDlv2.getStatus());
        assertEquals("aud_replayed_1", schoolDlv2.getReceiverAuditRef());
    }

    private void runOneTick(SecurityEventDispatcher dispatcher) {
        var claims = dispatcher.claimBatchInSession(session, 20);
        for (var claim : claims) {
            var outcome = dispatcher.deliverOne(claim);
            dispatcher.persistOutcomeInSession(session, claim, outcome);
        }
    }

    private AdminEvent adminEvent(ResourceType resourceType, OperationType op, String path, Map<String, String> details) {
        var ev = new AdminEvent();
        ev.setRealmId(REALM_ID);
        ev.setResourceType(resourceType);
        ev.setOperationType(op);
        ev.setResourcePath(path);
        ev.setDetails(details);
        return ev;
    }

    private SecurityEventOutboxEntity latestOutbox() {
        SecurityEventOutboxEntity last = null;
        for (var item : outbox.values()) last = item;
        return Objects.requireNonNull(last);
    }

    private static JsonNode decodeClaims(String compactJws) throws Exception {
        return MAPPER.readTree(Base64.getUrlDecoder().decode(compactJws.split("\\.")[1]));
    }
}
