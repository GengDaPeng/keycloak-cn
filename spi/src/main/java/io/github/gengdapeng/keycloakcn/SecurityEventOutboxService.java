package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.hibernate.Session;
import org.hibernate.dialect.PostgreSQLDialect;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/** Manages subject security state progression, transactional outbox writes, and delivery queries/replays. */
final class SecurityEventOutboxService {
    private static final Logger LOG = Logger.getLogger(SecurityEventOutboxService.class);
    static final String STATUS_ENABLED = "ENABLED";
    static final String STATUS_DISABLED = "DISABLED";
    static final String STATUS_DELETED = "DELETED";

    static final String TYPE_DISABLED = "ACCOUNT_DISABLED";
    static final String TYPE_ENABLED = "ACCOUNT_ENABLED";
    static final String TYPE_DELETED = "ACCOUNT_DELETED";
    static final String TYPE_SESSIONS_REVOKED = "SESSIONS_REVOKED";
    static final String TYPE_AUTHZ_REVOKED = "AUTHORIZATION_REVOKED";

    static final String DLV_PENDING = "PENDING";
    static final String DLV_RETRYING = "RETRYING";
    static final String DLV_DEGRADED = "DEGRADED_RETRYING";
    static final String DLV_AUTH_BLOCKED = "AUTH_BLOCKED";
    static final String DLV_QUARANTINED = "QUARANTINED";
    static final String DLV_DELIVERED = "DELIVERED";

    enum AuthzRevokeError { UNAVAILABLE, OPERATION_CONFLICT, ACCOUNT_DELETED, ACCOUNT_UNAVAILABLE }
    enum ReplayError { NOT_FOUND, ALREADY_DELIVERED, TARGET_NOT_CONFIGURED, DELIVERY_IN_PROGRESS, UNAVAILABLE }

    record RecordedEvent(SecurityEventOutboxEntity outbox, List<String> deliveryIds, boolean idempotentReplay) {}
    record AuthzRevokeResult(RecordedEvent recorded, AuthzRevokeError error) {}
    record DeliveryView(SecurityEventDeliveryEntity delivery, SecurityEventOutboxEntity outbox) {}
    record ReplayResult(SecurityEventDeliveryEntity delivery, ReplayError error) {}

    private final SecurityEventConfig config;
    private final Runnable wakeUp;
    private final Clock clock;

    SecurityEventOutboxService(SecurityEventConfig config, Runnable wakeUp, Clock clock) {
        this.config = config;
        this.wakeUp = wakeUp;
        this.clock = clock;
    }

    RecordedEvent captureEvent(KeycloakSession session, RealmModel realm, String subject,
                               String eventType, boolean currentEnabled) {
        SecurityEventConfig.TargetsConfig targets;
        try {
            targets = config.loadTargetsOrDisabled();
        } catch (RuntimeException e) {
            markRollbackOnly(session);
            LOG.errorf(e, "Fail-closed rollback: security-event config load failed for realm=%s event=%s",
                    realm.getName(), eventType);
            throw e;
        }
        if (targets == null) return null;
        var realmConfig = targets.realms().get(realm.getName());
        if (realmConfig == null) return null;

        try {
            var em = entityManager(session);
            var recorded = persistEvent(em, realm.getId(), realmConfig, subject, eventType, currentEnabled, null);
            if (recorded != null) {
                em.flush();
                enlistWakeUp(session);
            }
            return recorded;
        } catch (RuntimeException e) {
            markRollbackOnly(session);
            LOG.errorf(e, "Fail-closed rollback: security-event outbox persistence failed for realm=%s subject=%s event=%s",
                    realm.getName(), subject, eventType);
            throw e;
        }
    }

    void markPermanentLockout(KeycloakSession session, RealmModel realm, String subject) {
        if (config.isDisabled()) return;
        SecurityEventConfig.TargetsConfig targets;
        try {
            targets = config.loadTargetsOrDisabled();
        } catch (RuntimeException e) {
            LOG.warnf(e, "Skipping permanent-lockout marker due to invalid security-event config in realm=%s", realm.getName());
            return;
        }
        if (targets == null || !targets.realms().containsKey(realm.getName())) return;
        var em = entityManager(session);
        advisoryLock(em, "cn:sec-state:" + realm.getId() + ":" + subject);
        var state = em.find(SubjectSecurityStateEntity.class, new SubjectSecurityStateId(realm.getId(), subject),
                LockModeType.PESSIMISTIC_WRITE);
        if (state != null && STATUS_ENABLED.equals(state.getAccountStatus()) && !state.isPermanentLockout()) {
            state.setPermanentLockout(true);
            state.setUpdatedAt(clock.millis());
            em.flush();
        }
    }

    AuthzRevokeResult recordAuthorizationRevoked(KeycloakSession session, RealmModel realm, String callerClientId,
                                                 String subject, String operationId) {
        SecurityEventConfig.TargetsConfig targets;
        try {
            targets = config.loadTargetsOrDisabled();
        } catch (RuntimeException e) {
            LOG.warnf(e, "Security-event config unavailable for authorization-revoked in realm=%s", realm.getName());
            return new AuthzRevokeResult(null, AuthzRevokeError.UNAVAILABLE);
        }
        if (targets == null) return new AuthzRevokeResult(null, AuthzRevokeError.UNAVAILABLE);
        var realmConfig = targets.realms().get(realm.getName());
        if (realmConfig == null) return new AuthzRevokeResult(null, AuthzRevokeError.UNAVAILABLE);

        var em = entityManager(session);
        String opKey = Crypto.sha256(realm.getId() + "\n" + callerClientId + "\n" + operationId);
        advisoryLock(em, "cn:sec-op:" + opKey);

        var existingList = em.createQuery(
                "select o from SecurityEventOutboxEntity o where o.operationKey = :opKey",
                SecurityEventOutboxEntity.class)
                .setParameter("opKey", opKey)
                .setMaxResults(1)
                .getResultList();
        if (!existingList.isEmpty()) {
            var existing = existingList.getFirst();
            if (!Objects.equals(existing.getSubject(), subject)) {
                return new AuthzRevokeResult(null, AuthzRevokeError.OPERATION_CONFLICT);
            }
            var ids = em.createQuery(
                    "select d.deliveryId from SecurityEventDeliveryEntity d where d.eventId = :eventId order by d.targetId",
                    String.class)
                    .setParameter("eventId", existing.getEventId())
                    .getResultList();
            return new AuthzRevokeResult(new RecordedEvent(existing, ids, true), null);
        }

        advisoryLock(em, "cn:sec-state:" + realm.getId() + ":" + subject);
        var state = em.find(SubjectSecurityStateEntity.class, new SubjectSecurityStateId(realm.getId(), subject),
                LockModeType.PESSIMISTIC_WRITE);
        if (state != null && STATUS_DELETED.equals(state.getAccountStatus())) {
            return new AuthzRevokeResult(null, AuthzRevokeError.ACCOUNT_DELETED);
        }
        UserModel user = session.users().getUserById(realm, subject);
        if (user == null || user.isServiceAccount()) {
            return new AuthzRevokeResult(null, AuthzRevokeError.ACCOUNT_UNAVAILABLE);
        }

        var recorded = persistEventLocked(em, state, realm.getId(), realmConfig, subject, TYPE_AUTHZ_REVOKED,
                user.isEnabled(), opKey);
        em.flush();
        enlistWakeUp(session);
        return new AuthzRevokeResult(recorded, null);
    }

    DeliveryView getDelivery(KeycloakSession session, RealmModel realm, String deliveryId) {
        var em = entityManager(session);
        var delivery = em.find(SecurityEventDeliveryEntity.class, deliveryId);
        if (delivery == null) return null;
        var outbox = em.find(SecurityEventOutboxEntity.class, delivery.getEventId());
        if (outbox == null || !Objects.equals(outbox.getRealmId(), realm.getId())) return null;
        return new DeliveryView(delivery, outbox);
    }

    ReplayResult replayDelivery(KeycloakSession session, RealmModel realm, String deliveryId) {
        var em = entityManager(session);
        var delivery = em.find(SecurityEventDeliveryEntity.class, deliveryId, LockModeType.PESSIMISTIC_WRITE);
        if (delivery == null) return new ReplayResult(null, ReplayError.NOT_FOUND);
        var outbox = em.find(SecurityEventOutboxEntity.class, delivery.getEventId());
        if (outbox == null || !Objects.equals(outbox.getRealmId(), realm.getId())) {
            return new ReplayResult(null, ReplayError.NOT_FOUND);
        }
        if (DLV_DELIVERED.equals(delivery.getStatus())) {
            return new ReplayResult(null, ReplayError.ALREADY_DELIVERED);
        }
        long nowMs = clock.millis();
        if (delivery.getLockedUntil() != null && delivery.getLockedUntil() > nowMs) {
            return new ReplayResult(null, ReplayError.DELIVERY_IN_PROGRESS);
        }
        SecurityEventConfig.TargetsConfig targets;
        try {
            targets = config.loadTargetsOrDisabled();
        } catch (RuntimeException e) {
            return new ReplayResult(null, ReplayError.UNAVAILABLE);
        }
        if (targets == null) return new ReplayResult(null, ReplayError.UNAVAILABLE);
        var realmConfig = targets.realms().get(realm.getName());
        var liveTarget = realmConfig == null ? null : realmConfig.findTarget(delivery.getTargetId());
        if (liveTarget == null) {
            return new ReplayResult(null, ReplayError.TARGET_NOT_CONFIGURED);
        }

        delivery.setEndpointUrl(liveTarget.endpointUrl().toASCIIString());
        delivery.setAudienceOrigin(liveTarget.audienceOrigin());
        delivery.setStatus(DLV_PENDING);
        delivery.setNextAttemptAt(nowMs);
        delivery.setLockedUntil(null);
        delivery.setLastErrorCode(null);
        delivery.setUpdatedAt(nowMs);
        em.flush();
        enlistWakeUp(session);
        return new ReplayResult(delivery, null);
    }

    private RecordedEvent persistEvent(EntityManager em, String realmId, SecurityEventConfig.RealmConfig realmConfig,
                                       String subject, String eventType, boolean currentEnabled, String opKey) {
        advisoryLock(em, "cn:sec-state:" + realmId + ":" + subject);
        var state = em.find(SubjectSecurityStateEntity.class, new SubjectSecurityStateId(realmId, subject),
                LockModeType.PESSIMISTIC_WRITE);
        return persistEventLocked(em, state, realmId, realmConfig, subject, eventType, currentEnabled, opKey);
    }

    private RecordedEvent persistEventLocked(EntityManager em, SubjectSecurityStateEntity state, String realmId,
                                             SecurityEventConfig.RealmConfig realmConfig, String subject,
                                             String eventType, boolean currentEnabled, String opKey) {
        if (state != null && STATUS_DELETED.equals(state.getAccountStatus())) return null;
        if (TYPE_DISABLED.equals(eventType) && state != null && STATUS_DISABLED.equals(state.getAccountStatus())) return null;
        if (TYPE_ENABLED.equals(eventType) && state != null && STATUS_ENABLED.equals(state.getAccountStatus())
                && !state.isPermanentLockout()) return null;

        long nowMs = clock.millis();
        long nowSec = nowMs / 1000L;
        long prevStateVer = state == null ? 0L : state.getStateVersion();
        long prevRevVer = state == null ? 0L : state.getRevocationVersion();
        Long prevRevThrough = state == null ? null : state.getRevokedThroughSec();
        String prevStatus = state == null ? (currentEnabled ? STATUS_ENABLED : STATUS_DISABLED) : state.getAccountStatus();

        String nextStatus;
        long nextStateVer;
        long nextRevVer;
        Long nextRevThrough;
        boolean nextLockout;
        switch (eventType) {
            case TYPE_DISABLED -> {
                nextStatus = STATUS_DISABLED;
                nextStateVer = prevStateVer + 1L;
                nextRevVer = prevRevVer + 1L;
                nextRevThrough = prevRevThrough == null ? nowSec : Math.max(nowSec, prevRevThrough);
                nextLockout = false;
            }
            case TYPE_ENABLED -> {
                nextStatus = STATUS_ENABLED;
                nextStateVer = prevStateVer + 1L;
                nextRevVer = prevRevVer;
                nextRevThrough = prevRevThrough;
                nextLockout = false;
            }
            case TYPE_DELETED -> {
                nextStatus = STATUS_DELETED;
                nextStateVer = prevStateVer + 1L;
                nextRevVer = prevRevVer + 1L;
                nextRevThrough = prevRevThrough == null ? nowSec : Math.max(nowSec, prevRevThrough);
                nextLockout = false;
            }
            case TYPE_SESSIONS_REVOKED, TYPE_AUTHZ_REVOKED -> {
                nextStatus = prevStatus;
                nextStateVer = Math.max(1L, prevStateVer);
                nextRevVer = prevRevVer + 1L;
                nextRevThrough = prevRevThrough == null ? nowSec : Math.max(nowSec, prevRevThrough);
                nextLockout = state != null && state.isPermanentLockout();
            }
            default -> throw new IllegalArgumentException("Unsupported security event type: " + eventType);
        }

        if (state == null) {
            state = new SubjectSecurityStateEntity(new SubjectSecurityStateId(realmId, subject));
            applyState(state, nextStatus, nextStateVer, nextRevVer, nextRevThrough, nextLockout, nowMs);
            em.persist(state);
        } else {
            applyState(state, nextStatus, nextStateVer, nextRevVer, nextRevThrough, nextLockout, nowMs);
        }

        var outbox = new SecurityEventOutboxEntity();
        outbox.setEventId("evt_" + Crypto.randomHex(16));
        outbox.setRealmId(realmId);
        outbox.setSourceRef(realmConfig.sourceRef());
        outbox.setSubject(subject);
        outbox.setEventType(eventType);
        outbox.setOccurredAtSec(nowSec);
        outbox.setAccountStatus(nextStatus);
        outbox.setStateVersion(nextStateVer);
        outbox.setRevocationVersion(nextRevVer);
        outbox.setRevokedThroughSec(nextRevThrough);
        outbox.setOperationKey(opKey);
        outbox.setCreatedAt(nowMs);
        em.persist(outbox);

        var deliveryIds = new ArrayList<String>(realmConfig.targets().size());
        for (var target : realmConfig.targets()) {
            var delivery = new SecurityEventDeliveryEntity();
            delivery.setDeliveryId("dlv_" + Crypto.randomHex(16));
            delivery.setEventId(outbox.getEventId());
            delivery.setTargetId(target.targetId());
            delivery.setEndpointUrl(target.endpointUrl().toASCIIString());
            delivery.setAudienceOrigin(target.audienceOrigin());
            delivery.setStatus(DLV_PENDING);
            delivery.setAttemptCount(0);
            delivery.setNextAttemptAt(nowMs);
            delivery.setCreatedAt(nowMs);
            delivery.setUpdatedAt(nowMs);
            em.persist(delivery);
            deliveryIds.add(delivery.getDeliveryId());
        }
        return new RecordedEvent(outbox, List.copyOf(deliveryIds), false);
    }

    private static void applyState(SubjectSecurityStateEntity state, String status, long stateVer,
                                   long revVer, Long revThroughSec, boolean permanentLockout, long nowMs) {
        state.setAccountStatus(status);
        state.setStateVersion(stateVer);
        state.setRevocationVersion(revVer);
        state.setRevokedThroughSec(revThroughSec);
        state.setPermanentLockout(permanentLockout);
        state.setUpdatedAt(nowMs);
    }

    private void enlistWakeUp(KeycloakSession session) {
        if (wakeUp == null) return;
        var tx = session.getTransactionManager();
        if (tx != null && tx.isActive()) {
            tx.enlistAfterCompletion(new AbstractKeycloakTransaction() {
                @Override protected void commitImpl() { wakeUp.run(); }
                @Override protected void rollbackImpl() {}
            });
        }
    }

    static void markRollbackOnly(KeycloakSession session) {
        if (session == null) return;
        var tx = session.getTransactionManager();
        if (tx != null && tx.isActive()) {
            tx.setRollbackOnly();
        }
        var jpa = session.getProvider(JpaConnectionProvider.class);
        if (jpa != null && jpa.getEntityManager() != null) {
            try {
                var htx = jpa.getEntityManager().unwrap(Session.class).getTransaction();
                if (htx != null && htx.isActive()) {
                    htx.markRollbackOnly();
                }
            } catch (RuntimeException ignored) {}
        }
    }

    private static EntityManager entityManager(KeycloakSession session) {
        var jpa = session.getProvider(JpaConnectionProvider.class);
        if (jpa == null || jpa.getEntityManager() == null) {
            throw new IllegalStateException("JpaConnectionProvider EntityManager unavailable");
        }
        return jpa.getEntityManager();
    }

    private static void advisoryLock(EntityManager em, String key) {
        var emf = em.getEntityManagerFactory();
        if (emf == null) return;
        try {
            var dialect = emf.unwrap(SessionFactoryImplementor.class).getJdbcServices().getDialect();
            if (dialect instanceof PostgreSQLDialect) {
                em.createNativeQuery("select 1 from pg_advisory_xact_lock(hashtextextended(:lockKey, 0))", Integer.class)
                        .setParameter("lockKey", key)
                        .getSingleResult();
            }
        } catch (RuntimeException ignored) {
            // Non-Hibernate / mocked EntityManager in unit tests skips PG advisory lock.
        }
    }
}
