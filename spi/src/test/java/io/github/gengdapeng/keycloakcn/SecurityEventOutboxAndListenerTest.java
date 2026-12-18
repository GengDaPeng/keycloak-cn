package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityTransaction;
import jakarta.persistence.LockModeType;
import jakarta.persistence.TypedQuery;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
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
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.ModelException;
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
    private final List<KeycloakTransaction> enlisted = new ArrayList<>();
    private final List<KeycloakTransaction> afterCompletions = new ArrayList<>();
    private final AtomicInteger wakeupCount = new AtomicInteger();
    private final AtomicReference<Boolean> committedUserEnabled = new AtomicReference<>(Boolean.TRUE);

    private EntityManager em;
    private EntityTransaction jpaTx;
    private KeycloakSession session;
    private KeycloakTransactionManager txManager;
    private RealmModel realm;
    private UserModel humanUser;
    private UserModel serviceAccount;
    private Path targetsFile;
    private Path keyFile;
    private SecurityEventConfig config;
    private SecurityEventSigner signer;
    private SecurityEventStore store;
    private SecurityEventListenerProvider listener;
    private KeyPair keyPair;
    private boolean failFlush;

    @BeforeEach
    void setup() throws Exception {
        keyPair = SecurityEventSignerAndConfigTest.generateKeyPair("EdDSA");
        Path secDir = Files.createDirectory(tempDir.resolve("sec"));
        Files.setPosixFilePermissions(secDir, SecurityEventSignerAndConfigTest.MODE_0700);
        targetsFile = SecurityEventSignerAndConfigTest.writeProtectedFile(secDir.resolve("targets.json"), """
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
                """);
        keyFile = SecurityEventSignerAndConfigTest.writeProtectedFile(
                secDir.resolve("key.json"),
                SecurityEventSignerAndConfigTest.keyFileJson("kid-e2e", "EdDSA", keyPair));

        Map<String, String> env = Map.of(
                SecurityEventConfig.ENV_TARGETS_FILE, targetsFile.toString(),
                SecurityEventConfig.ENV_SIGNING_KEY_FILE, keyFile.toString());
        config = new SecurityEventConfig(env::get);
        signer = new SecurityEventSigner(env::get);
        store = new SecurityEventStore(clock, wakeupCount::incrementAndGet,
                (e, rId, sub) -> new SecurityEventStore.CommittedEnabledState(true, committedUserEnabled.get()));

        em = mock(EntityManager.class);
        jpaTx = mock(EntityTransaction.class);
        when(jpaTx.isActive()).thenReturn(true);
        when(em.getTransaction()).thenReturn(jpaTx);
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

        // Support JPQL lookups used by SecurityEventStore (operationKey & delivery count) and SecurityEventDispatcher
        stubQueries();

        var jpa = mock(JpaConnectionProvider.class);
        when(jpa.getEntityManager()).thenReturn(em);

        txManager = mock(KeycloakTransactionManager.class);
        when(txManager.isActive()).thenReturn(true);
        doAnswer(inv -> {
            KeycloakTransaction tx = inv.getArgument(0);
            tx.begin();
            enlisted.add(tx);
            return null;
        }).when(txManager).enlist(any());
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

    @SuppressWarnings("unchecked")
    private void stubQueries() {
        when(em.createQuery(anyString(), eq(String.class))).thenAnswer(inv -> {
            TypedQuery<String> q = mock(TypedQuery.class);
            var params = new HashMap<String, Object>();
            var limit = new AtomicInteger(Integer.MAX_VALUE);
            when(q.setParameter(anyString(), any())).thenAnswer(p -> { params.put(p.getArgument(0), p.getArgument(1)); return q; });
            when(q.setMaxResults(anyInt())).thenAnswer(p -> { limit.set(p.getArgument(0)); return q; });
            when(q.getResultList()).thenAnswer(r -> {
                long now = (Long) params.get("nowSec");
                return deliveries.values().stream()
                        .filter(d -> List.of("PENDING", "RETRYING", "DEGRADED_RETRYING", "AUTH_BLOCKED").contains(d.getStatus()))
                        .filter(d -> d.getNextAttemptAt() == null || d.getNextAttemptAt() <= now)
                        .filter(d -> d.getLockedUntil() == null || d.getLockedUntil() <= now)
                        .sorted(Comparator.comparingLong((SecurityEventDeliveryEntity d) -> d.getNextAttemptAt() == null ? 0L : d.getNextAttemptAt())
                                .thenComparing(SecurityEventDeliveryEntity::getDeliveryId))
                        .limit(limit.get())
                        .map(SecurityEventDeliveryEntity::getDeliveryId)
                        .toList();
            });
            return q;
        });

        when(em.createQuery(anyString(), eq(SecurityEventOutboxEntity.class))).thenAnswer(inv -> {
            TypedQuery<SecurityEventOutboxEntity> q = mock(TypedQuery.class);
            var opKeyRef = new AtomicReference<String>();
            when(q.setParameter(eq("opKey"), any())).thenAnswer(p -> { opKeyRef.set(p.getArgument(1)); return q; });
            when(q.setMaxResults(anyInt())).thenReturn(q);
            when(q.getResultList()).thenAnswer(r -> outbox.values().stream()
                    .filter(o -> Objects.equals(opKeyRef.get(), o.getOperationKey()))
                    .limit(1)
                    .toList());
            return q;
        });

        when(em.createQuery(anyString(), eq(Long.class))).thenAnswer(inv -> {
            TypedQuery<Long> q = mock(TypedQuery.class);
            var eventIdRef = new AtomicReference<String>();
            when(q.setParameter(eq("eventId"), any())).thenAnswer(p -> { eventIdRef.set(p.getArgument(1)); return q; });
            when(q.getSingleResult()).thenAnswer(r -> deliveries.values().stream()
                    .filter(d -> Objects.equals(eventIdRef.get(), d.getEventId()))
                    .count());
            return q;
        });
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
        committedUserEnabled.set(false);
        commitHooks();

        assertEquals(1, outbox.size());
        assertEquals(2, deliveries.size());
        assertEquals(1, wakeupCount.get());
        var ev1 = outbox.values().iterator().next();
        assertEquals("ACCOUNT_DISABLED", ev1.getEventType());
        assertEquals("DISABLED", ev1.getAccountStatus());
        assertEquals("https://idp.eduphic.cn/realms/jwxt-local", ev1.getIssuer());
        assertEquals(1L, ev1.getStateVersion());
        assertEquals(1L, ev1.getRevocationVersion());
        assertEquals(t1, ev1.getRevokedThroughSec());

        // Re-enable increments stateVersion and PRESERVES revocationVersion + revokedThrough
        clock.advance(60);
        when(humanUser.isEnabled()).thenReturn(true);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "false", "updated_enabled", "true")), false);
        committedUserEnabled.set(true);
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
        var ev3 = latestOutbox();
        assertEquals("SESSIONS_REVOKED", ev3.getEventType());
        assertEquals(2L, ev3.getStateVersion());
        assertEquals(2L, ev3.getRevocationVersion());
        assertEquals(t3, ev3.getRevokedThroughSec());

        // Admin reset-password -> SESSIONS_REVOKED (stateVersion unchanged, revocationVersion + 1)
        clock.advance(20);
        long t4 = clock.instant().getEpochSecond();
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/reset-password", null), false);
        commitHooks();
        var ev4 = latestOutbox();
        assertEquals("SESSIONS_REVOKED", ev4.getEventType());
        assertEquals(2L, ev4.getStateVersion());
        assertEquals(3L, ev4.getRevocationVersion());
        assertEquals(t4, ev4.getRevokedThroughSec());

        // RR-012: Subject-level AUTHORIZATION_REVOKED with durable operationId idempotency & conflict detection
        clock.advance(10);
        long t5 = clock.instant().getEpochSecond();
        var authRev1 = store.recordAuthorizationRevoked(session, realm, config.forRealm(realm), "bff", "user-1", "op_authrev_01", true);
        commitHooks();
        assertEquals(SecurityEventStore.AuthorizationRevokedStatus.RECORDED, authRev1.status());
        assertFalse(authRev1.event().idempotentReplay());
        assertEquals(2L, authRev1.event().stateVersion());
        assertEquals(4L, authRev1.event().revocationVersion());
        assertEquals(t5, authRev1.event().revokedThroughSec());

        // Same operationId + same subject -> idempotent replay, zero state bump or extra outbox rows!
        clock.advance(5);
        var authRevReplay = store.recordAuthorizationRevoked(session, realm, config.forRealm(realm), "bff", "user-1", "op_authrev_01", true);
        assertEquals(SecurityEventStore.AuthorizationRevokedStatus.IDEMPOTENT_REPLAY, authRevReplay.status());
        assertTrue(authRevReplay.event().idempotentReplay());
        assertEquals(authRev1.event().eventId(), authRevReplay.event().eventId());
        assertEquals(4L, authRevReplay.event().revocationVersion());
        assertEquals(5, outbox.size());

        // Same operationId + DIFFERENT subject -> OPERATION_CONFLICT!
        var authRevConflict = store.recordAuthorizationRevoked(session, realm, config.forRealm(realm), "bff", "user-2", "op_authrev_01", true);
        assertEquals(SecurityEventStore.AuthorizationRevokedStatus.OPERATION_CONFLICT, authRevConflict.status());
        assertEquals(5, outbox.size());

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

        // RR-013: After user row is gone (currentUserEnabled == null), DELETED tombstone returns ACCOUNT_DELETED,
        // while an unknown subject returns ACCOUNT_UNAVAILABLE.
        var afterDelete = store.recordAuthorizationRevoked(session, realm, config.forRealm(realm), "bff", "user-1", "op_authrev_02", null);
        assertEquals(SecurityEventStore.AuthorizationRevokedStatus.ACCOUNT_DELETED, afterDelete.status());
        var unknownSub = store.recordAuthorizationRevoked(session, realm, config.forRealm(realm), "bff", "never-existed", "op_authrev_03", null);
        assertEquals(SecurityEventStore.AuthorizationRevokedStatus.ACCOUNT_UNAVAILABLE, unknownSub.status());

        // Follow-up AdminEvent(DELETE) or duplicate UserRemovedEvent emits ZERO duplicate events
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.DELETE, "users/user-1", null), false);
        SecurityEventListenerProvider.handleUserRemoved(removed, config, store);
        assertEquals(6, outbox.size());
    }

    @Test
    void rr002SerializedCommittedEnabledDeduplicatesConcurrentPutsAndAllowsStaleSnapshotFlip() {
        // 1. Two overlapping concurrent Admin PUTs both carrying previous_enabled=true -> updated_enabled=false:
        //    T1 sees committed user_entity.enabled=true -> emits ACCOUNT_DISABLED (v1, rev1) & commits enabled=false;
        //    T2 wakes up inside pg_advisory_xact_lock, sees committed user_entity.enabled=false -> SUPPRESSED!
        long t1 = clock.instant().getEpochSecond();
        when(humanUser.isEnabled()).thenReturn(false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        committedUserEnabled.set(false);
        commitHooks();
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        commitHooks();
        assertEquals(1, outbox.size(), "Overlapping disable PUTs must emit only one ACCOUNT_DISABLED");
        assertEquals(1L, latestOutbox().getStateVersion());
        assertEquals(1L, latestOutbox().getRevocationVersion());

        // 2. Two overlapping concurrent Admin PUTs both carrying previous_enabled=false -> updated_enabled=true:
        //    T1 sees committed enabled=false -> emits ACCOUNT_ENABLED (v2, rev1) & commits enabled=true;
        //    T2 wakes up, sees committed enabled=true -> SUPPRESSED!
        clock.advance(10);
        when(humanUser.isEnabled()).thenReturn(true);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "false", "updated_enabled", "true")), false);
        committedUserEnabled.set(true);
        commitHooks();
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "false", "updated_enabled", "true")), false);
        commitHooks();
        assertEquals(2, outbox.size(), "Overlapping enable PUTs must emit only one ACCOUNT_ENABLED");
        assertEquals(2L, latestOutbox().getStateVersion());
        assertEquals(1L, latestOutbox().getRevocationVersion());

        // 3. Stale cn_subject_security_state (already ENABLED v2) after user was disabled outside outbox capture
        //    (e.g. manifest temporarily omitted realm OR native permanent lockout — RR-019 confirms lockout emits zero events):
        //    DB user_entity.enabled is now false while persisted snapshot stays ENABLED!
        committedUserEnabled.set(false);
        when(humanUser.isEnabled()).thenReturn(false);
        Event permLock = new Event();
        permLock.setType(EventType.USER_DISABLED_BY_PERMANENT_LOCKOUT);
        permLock.setRealmId(REALM_ID);
        permLock.setUserId("user-1");
        listener.onEvent(permLock);
        assertEquals(2, outbox.size(), "RR-019: permanent brute-force lockout must remain out of outbound trigger scope");

        // Ordinary profile edit while drifted emits ZERO events
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1", null), false);
        assertEquals(2, outbox.size());

        // Real Admin re-enable (false -> true) checks committed user_entity.enabled (false != true) inside lock
        // and MUST emit ACCOUNT_ENABLED (v3, rev1, revokedThrough=t1) even though snapshot was already ENABLED!
        clock.advance(20);
        when(humanUser.isEnabled()).thenReturn(true);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "false", "updated_enabled", "true")), false);
        committedUserEnabled.set(true);
        commitHooks();
        assertEquals(3, outbox.size(), "Real Admin false->true flip with stale ENABLED snapshot must NOT be suppressed");
        var reEnabled = latestOutbox();
        assertEquals("ACCOUNT_ENABLED", reEnabled.getEventType());
        assertEquals("ENABLED", reEnabled.getAccountStatus());
        assertEquals(3L, reEnabled.getStateVersion());
        assertEquals(1L, reEnabled.getRevocationVersion());
        assertEquals(t1, reEnabled.getRevokedThroughSec());

        // A concurrent duplicate Admin PUT (false -> true) waking up right after still deduplicates cleanly!
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "false", "updated_enabled", "true")), false);
        commitHooks();
        assertEquals(3, outbox.size());
    }

    @Test
    void rr001ColdStartBrokenConfigAbortsBothJpaAndKeycloakTransactionOnCommit() {
        var brokenConfig = new SecurityEventConfig(Map.of(
                SecurityEventConfig.ENV_TARGETS_FILE, tempDir.resolve("missing-targets.json").toString())::get);
        var brokenListener = new SecurityEventListenerProvider(session, brokenConfig, store);

        assertThrows(IllegalStateException.class, () -> brokenListener.onEvent(
                adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                        Map.of("previous_enabled", "true", "updated_enabled", "false")), false));
        verify(jpaTx, atLeastOnce()).setRollbackOnly();
        verify(txManager, atLeastOnce()).setRollbackOnly();
        assertFalse(enlisted.isEmpty(), "Must enlist an abort transaction to block explicit txManager.commit()");
        assertThrows(ModelException.class, () -> enlisted.getLast().commit());
    }

    @Test
    void strictZeroEventGuardrailsAndRollbackSafety() {
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1", null), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "true")), false);
        listener.onEvent(adminEvent(ResourceType.USER_SESSION, OperationType.DELETE, "sessions/sid-1", null), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/consents/jwxt-web", null), false);
        for (EventType type : List.of(
                EventType.LOGOUT, EventType.UPDATE_PASSWORD, EventType.UPDATE_PROFILE,
                EventType.REVOKE_GRANT, EventType.LOGIN, EventType.DELETE_ACCOUNT,
                EventType.USER_DISABLED_BY_TEMPORARY_LOCKOUT, EventType.USER_DISABLED_BY_PERMANENT_LOCKOUT)) {
            Event ev = new Event();
            ev.setType(type);
            ev.setRealmId(REALM_ID);
            ev.setUserId("user-1");
            listener.onEvent(ev);
        }
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/svc-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/svc-1/logout", null), false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/svc-1/reset-password", null), false);
        UserModel.UserRemovedEvent svcRemoved = mock(UserModel.UserRemovedEvent.class);
        when(svcRemoved.getRealm()).thenReturn(realm);
        when(svcRemoved.getUser()).thenReturn(serviceAccount);
        when(svcRemoved.getKeycloakSession()).thenReturn(session);
        SecurityEventListenerProvider.handleUserRemoved(svcRemoved, config, store);

        AdminEvent errored = adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null);
        errored.setError("some_error");
        listener.onEvent(errored, false);

        assertTrue(outbox.isEmpty());
        assertTrue(deliveries.isEmpty());
        assertEquals(0, wakeupCount.get());

        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        rollbackHooks();
        assertEquals(0, wakeupCount.get());

        failFlush = true;
        assertThrows(RuntimeException.class, () ->
                listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/reset-password", null), false));
        verify(jpaTx, atLeastOnce()).setRollbackOnly();
        verify(txManager, atLeastOnce()).setRollbackOnly();
    }

    @Test
    void dispatcherStateMachineCoversPostCompletionBackoffFixed15mDegradedStrictReceiptsLeaseTokenAndHotRoute() throws Exception {
        when(humanUser.isEnabled()).thenReturn(false);
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.UPDATE, "users/user-1",
                Map.of("previous_enabled", "true", "updated_enabled", "false")), false);
        commitHooks();
        var ev = latestOutbox();
        var platformDlv = deliveries.values().stream().filter(d -> "PLATFORM".equals(d.getTargetId())).findFirst().orElseThrow();
        var schoolDlv = deliveries.values().stream().filter(d -> SCHOOL_A.equals(d.getTargetId())).findFirst().orElseThrow();

        var capturedTokens = new HashMap<String, List<String>>();
        var capturedUrls = new HashMap<String, List<String>>();
        var targetBehavior = new HashMap<String, SecurityEventDispatcher.HttpResult>();
        var httpLatencySec = new AtomicInteger(0);
        targetBehavior.put("PLATFORM", new SecurityEventDispatcher.HttpResult(
                200, "{\"code\":\"OK\",\"data\":{\"eventId\":\"" + ev.getEventId() + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_platform_1\"}}"));
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(503, "{\"code\":\"SYSTEM.DEPENDENCY_UNAVAILABLE\"}"));

        SecurityEventDispatcher.Transport fakeTransport = (url, bearer) -> {
            String key = url.contains("platform") ? "PLATFORM" : SCHOOL_A;
            if (SCHOOL_A.equals(key) && httpLatencySec.get() > 0) clock.advance(httpLatencySec.get());
            capturedTokens.computeIfAbsent(key, k -> new ArrayList<>()).add(bearer);
            capturedUrls.computeIfAbsent(key, k -> new ArrayList<>()).add(url);
            var result = targetBehavior.get(key);
            if (result == null) throw new IOException("connection refused");
            return result;
        };

        // Pass jitter that intentionally would distort if mistakenly applied to DEGRADED_RETRYING
        var dispatcher = new SecurityEventDispatcher(config, signer, fakeTransport, clock, base -> base);

        // RR-008: Slow 10s HTTP call must compute nextAttemptAt from POST-COMPLETION clock, not request start!
        httpLatencySec.set(10);
        runAllReadySingleClaims(dispatcher);
        assertEquals("DELIVERED", platformDlv.getStatus());
        assertEquals("aud_platform_1", platformDlv.getReceiverAuditRef());
        assertEquals("RETRYING", schoolDlv.getStatus());
        assertEquals(1, schoolDlv.getAttemptCount());
        assertEquals(clock.instant().getEpochSecond() + 1L, schoolDlv.getNextAttemptAt(),
                "1s backoff must start AFTER the 10s HTTP attempt completed");
        httpLatencySec.set(0);

        // RR-007: Incomplete 200 OK (missing auditRef or mismatched eventId) MUST NOT mark DELIVERED!
        clock.advance(1);
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(
                200, "{\"data\":{\"processingStatus\":\"APPLIED\"}}"));
        runAllReadySingleClaims(dispatcher);
        assertEquals("RETRYING", schoolDlv.getStatus());
        assertEquals("INVALID_RECEIVER_RESPONSE", schoolDlv.getLastErrorCode());
        assertEquals(2, schoolDlv.getAttemptCount());

        clock.advance(schoolDlv.getNextAttemptAt() - clock.instant().getEpochSecond());
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(
                200, "{\"data\":{\"eventId\":\"evt_wrong_event\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_wrong\"}}"));
        runAllReadySingleClaims(dispatcher);
        assertEquals("RETRYING", schoolDlv.getStatus());
        assertEquals("INVALID_RECEIVER_RESPONSE", schoolDlv.getLastErrorCode());
        assertEquals(3, schoolDlv.getAttemptCount());

        // RR-007: Trailing garbage, second JSON object, or duplicate keys on 200 OK MUST be rejected strictly!
        var validReceipt = "{\"data\":{\"eventId\":\"" + ev.getEventId() + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_ok\"}}";
        assertNull(SecurityEventDispatcher.parseStrictObject(validReceipt + " trailing-junk"));
        assertNull(SecurityEventDispatcher.parseStrictObject(validReceipt + "{\"extra\":1}"));
        assertNull(SecurityEventDispatcher.parseStrictObject(
                "{\"data\":{\"eventId\":\"" + ev.getEventId()
                        + "\",\"processingStatus\":\"REJECTED\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_dup\"}}"));
        var trailingOutcome = dispatcher.classifyResponse(
                new SecurityEventDispatcher.ClaimedDelivery(
                        schoolDlv.getDeliveryId(), ev.getEventId(), REALM_ID, "kc-central-main",
                        ev.getIssuer(), "user-1", SCHOOL_A, schoolDlv.getEndpointUrl(), schoolDlv.getAudienceOrigin(),
                        SecurityEventModels.EventType.ACCOUNT_DISABLED, ev.getOccurredAtSec(),
                        SecurityEventModels.AccountStatus.DISABLED, 1L, 1L, ev.getRevokedThroughSec(), 3, 9999999999L, "tok"),
                4, clock.instant().getEpochSecond(),
                new SecurityEventDispatcher.HttpResult(200, validReceipt + " trailing"));
        assertEquals(SecurityEventModels.DeliveryStatus.RETRYING, trailingOutcome.nextStatus());
        assertEquals("INVALID_RECEIVER_RESPONSE", trailingOutcome.lastErrorCode());

        // Drive attempts 4..9 (RETRYING) and attempt 10 (DEGRADED_RETRYING with EXACT 900s fixed interval!)
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(503, "{\"code\":\"SYSTEM.DEPENDENCY_UNAVAILABLE\"}"));
        var distortedJitterDispatcher = new SecurityEventDispatcher(config, signer, fakeTransport, clock, base -> base + 123);
        for (int attempt = 4; attempt <= 9; attempt++) {
            clock.advance(schoolDlv.getNextAttemptAt() - clock.instant().getEpochSecond());
            runAllReadySingleClaims(dispatcher);
            assertEquals("RETRYING", schoolDlv.getStatus());
            assertEquals(attempt, schoolDlv.getAttemptCount());
        }
        clock.advance(schoolDlv.getNextAttemptAt() - clock.instant().getEpochSecond());
        runAllReadySingleClaims(distortedJitterDispatcher);
        assertEquals("DEGRADED_RETRYING", schoolDlv.getStatus());
        assertEquals(10, schoolDlv.getAttemptCount());
        assertEquals(clock.instant().getEpochSecond() + 900L, schoolDlv.getNextAttemptAt(),
                "DEGRADED_RETRYING must keep exact 15m (900s) schedule");
        assertEquals(1L, distortedJitterDispatcher.degradedAlertCount());

        // RR-009: Hot-reload changes realm sourceRef+issuer AND fixes school-a endpointUrl.
        // Historical outbox event MUST retain its committed (sourceRef, issuer) while picking up fixed endpointUrl!
        SecurityEventSignerAndConfigTest.writeProtectedFile(targetsFile, """
                {
                  "version": 1,
                  "realms": [
                    {
                      "realm": "jwxt-local",
                      "sourceRef": "kc-central-v2",
                      "issuer": "https://idp-v2.eduphic.cn/realms/jwxt-local",
                      "targets": [
                        {
                          "targetId": "PLATFORM",
                          "endpointUrl": "https://platform.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://platform.eduphic.cn"
                        },
                        {
                          "targetId": "org_0123456789abcdef01234567",
                          "endpointUrl": "https://school-a-fixed.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://school-a.eduphic.cn"
                        }
                      ]
                    }
                  ]
                }
                """);
        Files.setLastModifiedTime(targetsFile, FileTime.from(Instant.now().plusSeconds(10)));

        clock.advance(900);
        targetBehavior.put(SCHOOL_A, new SecurityEventDispatcher.HttpResult(
                200, "{\"code\":\"OK\",\"data\":{\"eventId\":\"" + ev.getEventId() + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_school_a_1\"}}"));
        runAllReadySingleClaims(dispatcher);
        assertEquals("DELIVERED", schoolDlv.getStatus());
        assertEquals("aud_school_a_1", schoolDlv.getReceiverAuditRef());
        assertEquals("https://school-a-fixed.eduphic.cn/api/v1/auth/security-events", capturedUrls.get(SCHOOL_A).getLast());

        JsonNode finalClaims = decodeClaims(capturedTokens.get(SCHOOL_A).getLast());
        assertEquals("kc-central-main", finalClaims.get("sourceRef").asText());
        assertEquals("https://idp.eduphic.cn/realms/jwxt-local", finalClaims.get("iss").asText(),
                "Historical event must preserve its committed issuer matching its sourceRef");
        SecurityEventSignerAndConfigTest.verifyJws(capturedTokens.get(SCHOOL_A).getLast(), "EdDSA", keyPair.getPublic());
    }

    @Test
    void rr004SameSecondManualReplayInvalidatesStaleClaimViaUniqueLeaseToken() {
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();
        var ev = latestOutbox();
        var schoolDlv = deliveries.values().stream().filter(d -> SCHOOL_A.equals(d.getTargetId())).findFirst().orElseThrow();
        // Mark platform already delivered so only schoolDlv is claimed
        deliveries.values().stream().filter(d -> "PLATFORM".equals(d.getTargetId())).findFirst().orElseThrow().setStatus("DELIVERED");

        var dispatcher = new SecurityEventDispatcher(config, signer,
                (url, bearer) -> new SecurityEventDispatcher.HttpResult(409, "{\"code\":\"CONFLICT\"}"),
                clock, base -> base);

        // Claim 1 at second T
        var claim1 = dispatcher.claimBatchInSession(session, 1).getFirst();
        assertNotNull(claim1.leaseToken());

        // Same-second manual replay (clock NOT advanced!) clears leaseToken & lockedUntil
        assertEquals(SecurityEventStore.ReplayOutcome.REPLAYED, store.replayDelivery(session, realm, config, schoolDlv.getDeliveryId()));

        // Claim 2 in the EXACT SAME SECOND gets identical lockedUntil but a NEW unique leaseToken!
        var claim2 = dispatcher.claimBatchInSession(session, 1).getFirst();
        assertEquals(claim1.leaseUntil(), claim2.leaseUntil());
        assertNotEquals(claim1.leaseToken(), claim2.leaseToken());

        // Stale Claim 1 finishes with 409 QUARANTINED -> MUST NOT overwrite Claim 2's active lease or quarantine it!
        var stale409 = dispatcher.classifyResponse(claim1, 1, clock.instant().getEpochSecond(),
                new SecurityEventDispatcher.HttpResult(409, "{\"code\":\"COMMON.STATE_CONFLICT\"}"));
        dispatcher.persistOutcomeInSession(session, claim1, stale409);
        assertEquals("RETRYING", schoolDlv.getStatus());
        assertEquals(claim2.leaseToken(), schoolDlv.getLeaseToken());

        // Claim 2 succeeds with verified 200 APPLIED -> DELIVERED!
        var ok200 = dispatcher.classifyResponse(claim2, 1, clock.instant().getEpochSecond(),
                new SecurityEventDispatcher.HttpResult(200,
                        "{\"code\":\"OK\",\"data\":{\"eventId\":\"" + ev.getEventId() + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_gen2\"}}"));
        dispatcher.persistOutcomeInSession(session, claim2, ok200);
        assertEquals("DELIVERED", schoolDlv.getStatus());
        assertEquals("aud_gen2", schoolDlv.getReceiverAuditRef());
        assertNull(schoolDlv.getLeaseToken());
    }

    @Test
    void rr004StaleDeliveredFromOldRouteAfterRouteChangeAndReplayIsRejected() throws Exception {
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();
        var ev = latestOutbox();
        var schoolDlv = deliveries.values().stream().filter(d -> SCHOOL_A.equals(d.getTargetId())).findFirst().orElseThrow();
        deliveries.values().stream().filter(d -> "PLATFORM".equals(d.getTargetId())).findFirst().orElseThrow().setStatus("DELIVERED");

        var dispatcher = new SecurityEventDispatcher(config, signer,
                (url, bearer) -> new SecurityEventDispatcher.HttpResult(503, "{}"), clock, base -> base);

        // Claim 1 goes to the OLD (misconfigured) route
        var claim1 = dispatcher.claimBatchInSession(session, 1).getFirst();
        assertEquals("https://school-a.eduphic.cn/api/v1/auth/security-events", claim1.endpointUrl());

        // Ops updates SCHOOL_A endpointUrl to the CORRECT route and replays the delivery
        SecurityEventSignerAndConfigTest.writeProtectedFile(targetsFile, """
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
                          "endpointUrl": "https://school-a-correct.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://school-a-correct.eduphic.cn"
                        }
                      ]
                    }
                  ]
                }
                """);
        Files.setLastModifiedTime(targetsFile, FileTime.from(Instant.now().plusSeconds(15)));
        assertEquals(SecurityEventStore.ReplayOutcome.REPLAYED, store.replayDelivery(session, realm, config, schoolDlv.getDeliveryId()));

        // Claim 2 acquires the delivery on the NEW route
        var claim2 = dispatcher.claimBatchInSession(session, 1).getFirst();
        assertEquals("https://school-a-correct.eduphic.cn/api/v1/auth/security-events", claim2.endpointUrl());

        // Stale Claim 1 finishes with 200 APPLIED from the OLD route -> MUST be ignored (NOT mark DELIVERED)!
        var staleOkFromOldRoute = dispatcher.classifyResponse(claim1, 1, clock.instant().getEpochSecond(),
                new SecurityEventDispatcher.HttpResult(200,
                        "{\"code\":\"OK\",\"data\":{\"eventId\":\"" + ev.getEventId() + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_wrong_old_route\"}}"));
        dispatcher.persistOutcomeInSession(session, claim1, staleOkFromOldRoute);
        assertEquals("RETRYING", schoolDlv.getStatus(), "Stale 200 from old route after route-change replay must NOT mark DELIVERED");
        assertNull(schoolDlv.getReceiverAuditRef());
        assertEquals(claim2.leaseToken(), schoolDlv.getLeaseToken());

        // Claim 2 finishes with 200 APPLIED from the NEW route -> marks DELIVERED!
        var okFromNewRoute = dispatcher.classifyResponse(claim2, 1, clock.instant().getEpochSecond(),
                new SecurityEventDispatcher.HttpResult(200,
                        "{\"code\":\"OK\",\"data\":{\"eventId\":\"" + ev.getEventId() + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_correct_new_route\"}}"));
        dispatcher.persistOutcomeInSession(session, claim2, okFromNewRoute);
        assertEquals("DELIVERED", schoolDlv.getStatus());
        assertEquals("aud_correct_new_route", schoolDlv.getReceiverAuditRef());
    }

    @Test
    void rr009CrossRealmSourceRefReuseNeverRedirectsAndRemovedTargetQuarantinesCleanly() throws Exception {
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();
        var ev = latestOutbox();
        var platformDlv = deliveries.values().stream().filter(d -> "PLATFORM".equals(d.getTargetId())).findFirst().orElseThrow();
        var schoolDlv = deliveries.values().stream().filter(d -> SCHOOL_A.equals(d.getTargetId())).findFirst().orElseThrow();

        // Update live config:
        // 1) Realm A ("jwxt-local") rotates sourceRef to "kc-central-v2" AND removes SCHOOL_A target.
        // 2) Realm B ("other-realm") reuses Realm A's old sourceRef "kc-central-main" with a different SCHOOL_A endpoint!
        SecurityEventSignerAndConfigTest.writeProtectedFile(targetsFile, """
                {
                  "version": 1,
                  "realms": [
                    {
                      "realm": "jwxt-local",
                      "sourceRef": "kc-central-v2",
                      "issuer": "https://idp-v2.eduphic.cn/realms/jwxt-local",
                      "targets": [
                        {
                          "targetId": "PLATFORM",
                          "endpointUrl": "https://platform.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://platform.eduphic.cn"
                        }
                      ]
                    },
                    {
                      "realm": "other-realm",
                      "sourceRef": "kc-central-main",
                      "issuer": "https://idp-other.eduphic.cn/realms/other-realm",
                      "targets": [
                        {
                          "targetId": "PLATFORM",
                          "endpointUrl": "https://other-platform.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://other-platform.eduphic.cn"
                        },
                        {
                          "targetId": "org_0123456789abcdef01234567",
                          "endpointUrl": "https://evil-other-realm.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://evil-other-realm.eduphic.cn"
                        }
                      ]
                    }
                  ]
                }
                """);
        Files.setLastModifiedTime(targetsFile, FileTime.from(Instant.now().plusSeconds(20)));

        var sentUrls = new ArrayList<String>();
        var dispatcher = new SecurityEventDispatcher(config, signer, (url, bearer) -> {
            sentUrls.add(url);
            String eventId = decodeClaims(bearer).get("eventId").asText();
            return new SecurityEventDispatcher.HttpResult(200,
                    "{\"code\":\"OK\",\"data\":{\"eventId\":\"" + eventId + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_plat_ok\"}}");
        }, clock, base -> base);

        runAllReadySingleClaims(dispatcher);

        // Realm A's PLATFORM delivery goes ONLY to Realm A's platform endpoint (never other-realm)!
        assertEquals(List.of("https://platform.eduphic.cn/api/v1/auth/security-events"), sentUrls);
        assertEquals("DELIVERED", platformDlv.getStatus());

        // Realm A's removed SCHOOL_A delivery MUST NOT be routed to other-realm nor sent to stale URL:
        // it must fail closed into QUARANTINED / TARGET_REMOVED!
        assertEquals("QUARANTINED", schoolDlv.getStatus());
        assertEquals("TARGET_REMOVED", schoolDlv.getLastErrorCode());
        assertNull(schoolDlv.getNextAttemptAt());
        assertEquals(0, schoolDlv.getAttemptCount());

        // Manual replay while target is still removed MUST return TARGET_NOT_CONFIGURED
        assertEquals(SecurityEventStore.ReplayOutcome.TARGET_NOT_CONFIGURED,
                store.replayDelivery(session, realm, config, schoolDlv.getDeliveryId()));

        // RR-009: Warm manifest withdrawal/corruption MUST fail closed for BOTH dispatch and replay (never use stale cache)!
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/reset-password", null), false);
        commitHooks();
        var secondEv = latestOutbox();
        var secondPlatDlv = deliveries.values().stream()
                .filter(d -> secondEv.getEventId().equals(d.getEventId()) && "PLATFORM".equals(d.getTargetId()))
                .findFirst().orElseThrow();
        Files.writeString(targetsFile, "{broken json", StandardCharsets.UTF_8);
        Files.setLastModifiedTime(targetsFile, FileTime.from(Instant.now().plusSeconds(22)));
        assertTrue(dispatcher.claimBatchInSession(session, 1).isEmpty(), "Corrupt manifest after warm-up must skip claim (fail closed)");
        assertEquals(SecurityEventStore.ReplayOutcome.TARGET_NOT_CONFIGURED,
                store.replayDelivery(session, realm, config, secondPlatDlv.getDeliveryId()));

        // Re-adding SCHOOL_A to Realm A lets replay succeed and deliver to the restored endpoint
        SecurityEventSignerAndConfigTest.writeProtectedFile(targetsFile, """
                {
                  "version": 1,
                  "realms": [
                    {
                      "realm": "jwxt-local",
                      "sourceRef": "kc-central-v2",
                      "issuer": "https://idp-v2.eduphic.cn/realms/jwxt-local",
                      "targets": [
                        {
                          "targetId": "PLATFORM",
                          "endpointUrl": "https://platform.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://platform.eduphic.cn"
                        },
                        {
                          "targetId": "org_0123456789abcdef01234567",
                          "endpointUrl": "https://school-a-restored.eduphic.cn/api/v1/auth/security-events",
                          "audienceOrigin": "https://school-a-restored.eduphic.cn"
                        }
                      ]
                    }
                  ]
                }
                """);
        Files.setLastModifiedTime(targetsFile, FileTime.from(Instant.now().plusSeconds(25)));
        assertEquals(SecurityEventStore.ReplayOutcome.REPLAYED,
                store.replayDelivery(session, realm, config, schoolDlv.getDeliveryId()));
        runAllReadySingleClaims(dispatcher);
        assertEquals("DELIVERED", schoolDlv.getStatus());
        assertTrue(sentUrls.contains("https://school-a-restored.eduphic.cn/api/v1/auth/security-events"));
    }

    @Test
    void rr009ClaimLoadsConfigAfterAcquiringRowLockSoReplayRouteCannotBeOverwritten() throws Exception {
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();
        var schoolDlv = deliveries.values().stream().filter(d -> SCHOOL_A.equals(d.getTargetId())).findFirst().orElseThrow();
        deliveries.values().stream().filter(d -> "PLATFORM".equals(d.getTargetId())).findFirst().orElseThrow().setStatus("DELIVERED");

        // Spy config to verify config.load() is invoked strictly AFTER selectClaimableDeliveryIds (row lock acquisition):
        // simulate ops rotating targetsFile + calling replayDelivery() right as the row lock becomes available.
        var spyConfig = spy(config);
        var dispatcher = new SecurityEventDispatcher(spyConfig, signer,
                (url, bearer) -> new SecurityEventDispatcher.HttpResult(503, "{}"), clock, base -> base);

        // Warm cache with OLD route first
        assertNotNull(spyConfig.load());
        // Simulate ops updating manifest to NEW route right as selectClaimableDeliveryIds acquires the row lock
        when(em.createQuery(anyString(), eq(String.class))).thenAnswer(inv -> {
            @SuppressWarnings("unchecked")
            TypedQuery<String> q = mock(TypedQuery.class);
            when(q.setParameter(anyString(), any())).thenReturn(q);
            when(q.setMaxResults(anyInt())).thenReturn(q);
            when(q.getResultList()).thenAnswer(r -> {
                SecurityEventSignerAndConfigTest.writeProtectedFile(targetsFile, """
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
                                  "endpointUrl": "https://school-a-post-lock.eduphic.cn/api/v1/auth/security-events",
                                  "audienceOrigin": "https://school-a-post-lock.eduphic.cn"
                                }
                              ]
                            }
                          ]
                        }
                        """);
                Files.setLastModifiedTime(targetsFile, FileTime.from(Instant.now().plusSeconds(30)));
                return List.of(schoolDlv.getDeliveryId());
            });
            return q;
        });

        var claimed = dispatcher.claimBatchInSession(session, 1);
        assertEquals(1, claimed.size());
        assertEquals("https://school-a-post-lock.eduphic.cn/api/v1/auth/security-events", claimed.getFirst().endpointUrl());
        assertEquals("https://school-a-post-lock.eduphic.cn/api/v1/auth/security-events", schoolDlv.getEndpointUrl());
    }

    @Test
    void rr020StatusFlipAndSessionsRevokedLockUserEntityBeforeAdvisoryLockAndSkipDeletedRow() {
        var lockOrder = new ArrayList<String>();
        var orderedStore = new SecurityEventStore(clock, wakeupCount::incrementAndGet, (e, rId, sub) -> {
            lockOrder.add("user_entity_for_update");
            return new SecurityEventStore.CommittedEnabledState(true, Boolean.TRUE);
        });
        doAnswer(inv -> {
            lockOrder.add("cn_sec_state_persist");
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

        var recorded = orderedStore.recordAccountStatusFlip(session, realm, config.forRealm(realm), "user-1", false);
        assertNotNull(recorded);
        assertEquals("user_entity_for_update", lockOrder.getFirst());

        lockOrder.clear();
        var logoutRevoked = orderedStore.recordSessionsRevoked(session, realm, config.forRealm(realm), "user-1", false, true);
        assertNotNull(logoutRevoked);
        assertEquals("user_entity_for_update", lockOrder.getFirst(),
                "Admin logout must lock user_entity BEFORE cn:sec-state advisory lock (RR-020)");

        // RR-023 / RR-025: Admin reset-password (lockUserRow=false) must flush deferred credential SQL
        // BEFORE acquiring cn:sec-state (and must NOT reverse-lock user_entity)!
        doAnswer(inv -> {
            lockOrder.add("em_flush");
            if (failFlush) throw new jakarta.persistence.OptimisticLockException("concurrent delete");
            return null;
        }).when(em).flush();
        doAnswer(inv -> {
            if (inv.getArgument(0) == SubjectSecurityStateEntity.class) {
                lockOrder.add("cn_sec_state_lock");
            }
            return findEntity(inv.getArgument(0), inv.getArgument(1));
        }).when(em).find(any(Class.class), any(), any(LockModeType.class));

        lockOrder.clear();
        var resetRevoked = orderedStore.recordSessionsRevoked(session, realm, config.forRealm(realm), "user-1", false, false);
        assertNotNull(resetRevoked);
        assertFalse(lockOrder.contains("user_entity_for_update"),
                "Admin reset-password must NOT reverse-lock user_entity after credential locks (RR-023)");
        assertTrue(lockOrder.indexOf("em_flush") >= 0 && lockOrder.indexOf("em_flush") < lockOrder.indexOf("cn_sec_state_lock"),
                "Admin reset-password must flush deferred credential SQL BEFORE acquiring cn:sec-state (RR-025)");

        // Verify listener passes lockUserRow=true for logout and lockUserRow=false for reset-password
        var orderedListener = new SecurityEventListenerProvider(session, config, orderedStore);
        lockOrder.clear();
        orderedListener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        assertEquals("user_entity_for_update", lockOrder.getFirst());
        lockOrder.clear();
        orderedListener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/reset-password", null), false);
        assertFalse(lockOrder.contains("user_entity_for_update"));
        assertTrue(lockOrder.indexOf("em_flush") < lockOrder.indexOf("cn_sec_state_lock"));

        // If em.flush() on reset-password fails due to concurrent DELETE, abort transaction with ZERO ghost outbox rows!
        int outboxBefore = outbox.size();
        failFlush = true;
        assertThrows(jakarta.persistence.OptimisticLockException.class, () ->
                orderedListener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/reset-password", null), false));
        assertEquals(outboxBefore, outbox.size(), "Failed pre-lock flush must write zero ghost SESSIONS_REVOKED rows");
        verify(jpaTx, atLeastOnce()).setRollbackOnly();
        failFlush = false;

        // If concurrent DELETE removed user_entity while waiting on FOR UPDATE, flip and logout return null cleanly
        var deletedStore = new SecurityEventStore(clock, wakeupCount::incrementAndGet,
                (e, rId, sub) -> new SecurityEventStore.CommittedEnabledState(false, null));
        assertNull(deletedStore.recordAccountStatusFlip(session, realm, config.forRealm(realm), "user-gone", false));
        assertNull(deletedStore.recordSessionsRevoked(session, realm, config.forRealm(realm), "user-gone", true, true));
    }

    @Test
    void rr021SlowConfigLoadStillGrantsFreshFullLeaseAtAdmissionTime() {
        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();
        var schoolDlv = deliveries.values().stream().filter(d -> SCHOOL_A.equals(d.getTargetId())).findFirst().orElseThrow();
        deliveries.values().stream().filter(d -> "PLATFORM".equals(d.getTargetId())).findFirst().orElseThrow().setStatus("DELIVERED");

        var slowConfig = spy(config);
        doAnswer(inv -> {
            // Simulate a 45s filesystem/mount stall (> 30s LEASE_SECONDS) during config.load()
            clock.advance(45);
            return inv.callRealMethod();
        }).when(slowConfig).load();

        var dispatcher = new SecurityEventDispatcher(slowConfig, signer,
                (url, bearer) -> new SecurityEventDispatcher.HttpResult(503, "{}"), clock, base -> base);

        var claimed = dispatcher.claimBatchInSession(session, 1);
        assertEquals(1, claimed.size());
        long nowAfterLoad = clock.instant().getEpochSecond();
        assertEquals(nowAfterLoad + SecurityEventDispatcher.LEASE_SECONDS, claimed.getFirst().leaseUntil(),
                "Lease expiry must be computed AFTER slow config load so full 30s lease remains for HTTP");
        assertEquals(nowAfterLoad + SecurityEventDispatcher.LEASE_SECONDS, schoolDlv.getLockedUntil());
    }

    @Test
    void rr003SingleItemClaimPreventsLeaseExpiryAcrossSlowBatch() {
        // Seed 3 events (6 deliveries total)
        for (int i = 0; i < 3; i++) {
            listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
            commitHooks();
        }
        assertEquals(6, deliveries.size());
        var dispatcher = new SecurityEventDispatcher(config, signer, (url, bearer) -> {
            clock.advance(9); // Each HTTP takes 9s; 6 * 9s = 54s > 30s lease!
            JsonNode c = decodeClaims(bearer);
            return new SecurityEventDispatcher.HttpResult(200,
                    "{\"code\":\"OK\",\"data\":{\"eventId\":\"" + c.get("eventId").asText() + "\",\"processingStatus\":\"APPLIED\",\"auditRef\":\"aud_ok\"}}");
        }, clock, base -> base);

        // Each single-item claim gets a fresh 30s lease right before its 9s HTTP call; zero leases ever expire!
        int processed = 0;
        while (true) {
            var claimed = dispatcher.claimBatchInSession(session, SecurityEventDispatcher.CLAIM_BATCH_SIZE);
            if (claimed.isEmpty()) break;
            assertEquals(1, claimed.size());
            var item = claimed.getFirst();
            long leaseRemainingBeforeHttp = item.leaseUntil() - clock.instant().getEpochSecond();
            assertEquals(SecurityEventDispatcher.LEASE_SECONDS, leaseRemainingBeforeHttp);
            var outcome = dispatcher.deliverOne(item);
            assertTrue(item.leaseUntil() > clock.instant().getEpochSecond(), "Lease must remain valid through completion");
            dispatcher.persistOutcomeInSession(session, item, outcome);
            processed++;
        }
        assertEquals(6, processed);
        assertTrue(deliveries.values().stream().allMatch(d -> "DELIVERED".equals(d.getStatus())));
    }

    @Test
    void rr005WakeupIsNonBlockingAndCloseInterruptsInflightWorker() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        var dispatcher = new SecurityEventDispatcher(config, signer, (url, bearer) -> {
            started.countDown();
            release.await(10, TimeUnit.SECONDS);
            throw new IOException("interrupted");
        }, clock, base -> base);

        listener.onEvent(adminEvent(ResourceType.USER, OperationType.ACTION, "users/user-1/logout", null), false);
        commitHooks();

        KeycloakSessionFactory factory = mock(KeycloakSessionFactory.class);
        when(factory.create()).thenReturn(session);
        dispatcher.bind(factory);

        long startNanos = System.nanoTime();
        dispatcher.wakeUp();
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
        assertTrue(elapsedMs < 200, "wakeUp() must be non-blocking for Keycloak's shared Timer thread");
        assertTrue(started.await(3, TimeUnit.SECONDS), "Dedicated dispatcher worker should start HTTP");

        // close() interrupts the blocked HTTP worker and returns promptly without waiting 10s
        long closeStart = System.nanoTime();
        dispatcher.close();
        long closeMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closeStart);
        assertTrue(closeMs < 2000, "close() must interrupt and shut down worker promptly, took " + closeMs + "ms");
    }

    @Test
    void rr006DefaultTransportEnforcesTotalDeadlineAcrossSlowBodyAndStreamingSizeCap() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ExecutorService serverPool = Executors.newCachedThreadPool();
        server.setExecutor(serverPool);
        server.createContext("/slow-body", ex -> {
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, 0); // chunked
            try (OutputStream out = ex.getResponseBody()) {
                out.write("{\"data\":".getBytes(StandardCharsets.UTF_8));
                out.flush();
                Thread.sleep(2_000);
                out.write("{\"processingStatus\":\"APPLIED\"}}".getBytes(StandardCharsets.UTF_8));
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {}
        });
        server.createContext("/huge-body", ex -> {
            byte[] payload = ("{\"pad\":\"" + "x".repeat(8192) + "\"}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, payload.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(payload);
            } catch (IOException ignored) {}
        });
        server.createContext("/huge-401", ex -> {
            byte[] payload = ("<html>" + "x".repeat(8192) + "</html>").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html");
            ex.sendResponseHeaders(401, payload.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(payload);
            } catch (IOException ignored) {}
        });
        server.createContext("/huge-409", ex -> {
            byte[] payload = ("{\"error\":\"" + "x".repeat(8192) + "\"}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(409, payload.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(payload);
            } catch (IOException ignored) {}
        });
        server.createContext("/slow-409", ex -> {
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(409, 0);
            try (OutputStream out = ex.getResponseBody()) {
                out.write("{\"code\":\"CONFLICT\"".getBytes(StandardCharsets.UTF_8));
                out.flush();
                Thread.sleep(2_000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {}
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            var insecureCfg = new SecurityEventConfig(Map.of(SecurityEventConfig.ENV_ALLOW_INSECURE_HTTP, "true")::get);
            var transport = new SecurityEventDispatcher.DefaultTransport(insecureCfg, 350L, 1024);

            long t0 = System.nanoTime();
            assertThrows(SecurityEventDispatcher.TotalTimeoutException.class,
                    () -> transport.post("http://127.0.0.1:" + port + "/slow-body", "h.p.s"));
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
            assertTrue(elapsedMs < 1_500, "Slow body must abort at total deadline, took " + elapsedMs + "ms");

            assertThrows(SecurityEventDispatcher.ResponseTooLargeException.class,
                    () -> transport.post("http://127.0.0.1:" + port + "/huge-body", "h.p.s"));

            // RR-017: Oversized or stalled 401/409 error pages must preserve HTTP status for AUTH_BLOCKED / QUARANTINED!
            var huge401 = transport.post("http://127.0.0.1:" + port + "/huge-401", "h.p.s");
            assertEquals(401, huge401.statusCode());
            var huge409 = transport.post("http://127.0.0.1:" + port + "/huge-409", "h.p.s");
            assertEquals(409, huge409.statusCode());
            var slow409 = transport.post("http://127.0.0.1:" + port + "/slow-409", "h.p.s");
            assertEquals(409, slow409.statusCode());

            var dispatcher = new SecurityEventDispatcher(config, signer, transport, clock, base -> base);
            var dummyClaim = new SecurityEventDispatcher.ClaimedDelivery(
                    "dlv_0123456789abcdef01234567", "evt_0123456789abcdef01234567", REALM_ID,
                    "kc-central-main", "https://idp.eduphic.cn/realms/jwxt-local", "user-1", SCHOOL_A,
                    "http://127.0.0.1:" + port + "/huge-401", "https://school-a.eduphic.cn",
                    SecurityEventModels.EventType.SESSIONS_REVOKED, clock.instant().getEpochSecond(),
                    SecurityEventModels.AccountStatus.ENABLED, 1L, 1L, clock.instant().getEpochSecond(), 0, 9999999999L, "tok");
            assertEquals(SecurityEventModels.DeliveryStatus.AUTH_BLOCKED,
                    dispatcher.classifyResponse(dummyClaim, 1, clock.instant().getEpochSecond(), huge401).nextStatus());
            assertEquals(SecurityEventModels.DeliveryStatus.QUARANTINED,
                    dispatcher.classifyResponse(dummyClaim, 1, clock.instant().getEpochSecond(), huge409).nextStatus());
            assertEquals(SecurityEventModels.DeliveryStatus.QUARANTINED,
                    dispatcher.classifyResponse(dummyClaim, 1, clock.instant().getEpochSecond(), slow409).nextStatus());
        } finally {
            server.stop(0);
            serverPool.shutdownNow();
        }
    }

    private void runAllReadySingleClaims(SecurityEventDispatcher dispatcher) {
        while (true) {
            var claims = dispatcher.claimBatchInSession(session, 1);
            if (claims.isEmpty()) break;
            var claim = claims.getFirst();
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

    private static JsonNode decodeClaims(String compactJws) {
        try {
            return MAPPER.readTree(Base64.getUrlDecoder().decode(compactJws.split("\\.")[1]));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
