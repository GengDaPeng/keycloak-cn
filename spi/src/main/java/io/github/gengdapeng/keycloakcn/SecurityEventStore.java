package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.EntityManager;
import jakarta.persistence.FlushModeType;
import jakarta.persistence.LockModeType;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import org.hibernate.dialect.PostgreSQLDialect;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Transactional PostgreSQL state machine for subject security state, outbox events, and per-target deliveries.
 * All writes execute in the caller's active JPA transaction behind PostgreSQL transaction-scoped advisory locks
 * ({@code pg_advisory_xact_lock(hashtextextended('cn:sec-state:' || realmId || ':' || subject, 0))}).
 */
final class SecurityEventStore {
    enum ReplayOutcome {
        REPLAYED,
        NOT_FOUND,
        ALREADY_DELIVERED,
        TARGET_NOT_CONFIGURED
    }

    enum AuthorizationRevokedStatus {
        RECORDED,
        IDEMPOTENT_REPLAY,
        OPERATION_CONFLICT,
        ACCOUNT_DELETED,
        ACCOUNT_UNAVAILABLE
    }

    record AuthorizationRevokedResult(AuthorizationRevokedStatus status, SecurityEventModels.RecordedEvent event) {}

    record CommittedEnabledState(boolean userExists, Boolean committedEnabled) {}

    @FunctionalInterface
    interface CommittedEnabledReader {
        /**
         * Locks {@code user_entity} ({@code FOR UPDATE}) and reads the authoritative pre-transaction
         * {@code enabled} state BEFORE acquiring the {@code cn:sec-state} advisory lock, enforcing one
         * canonical lock order ({@code user_entity -> cn:sec-state}) across updates and deletions while
         * preserving exact pre-flip state even when an earlier JPA flush wrote {@code user_entity}.
         */
        CommittedEnabledState lockAndRead(EntityManager em, String realmId, String subject);
    }

    private final Clock clock;
    private final Runnable onCommitWakeup;
    private final CommittedEnabledReader committedEnabledReader;

    SecurityEventStore(Clock clock, Runnable onCommitWakeup) {
        this(clock, onCommitWakeup, SecurityEventStore::lockAndReadPostgresCommittedEnabled);
    }

    SecurityEventStore(Clock clock, Runnable onCommitWakeup, CommittedEnabledReader committedEnabledReader) {
        this.clock = Objects.requireNonNull(clock);
        this.onCommitWakeup = onCommitWakeup == null ? () -> {} : onCommitWakeup;
        this.committedEnabledReader = Objects.requireNonNull(committedEnabledReader);
    }

    SecurityEventModels.RecordedEvent recordAccountStatusFlip(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject,
            boolean targetEnabled) {
        EntityManager em = entityManager(session);
        String realmId = realm.getId();
        // Acquire user_entity row lock FIRST (before cn:sec-state advisory lock) to match Keycloak's
        // UserManager.removeUser lock order (user_entity -> cn:sec-state) and prevent AB-BA deadlocks (RR-020).
        CommittedEnabledState preTx = committedEnabledReader.lockAndRead(em, realmId, subject);
        if (!preTx.userExists()) {
            return null;
        }
        if (preTx.committedEnabled() != null && preTx.committedEnabled().booleanValue() == targetEnabled) {
            return null;
        }
        var eventType = targetEnabled
                ? SecurityEventModels.EventType.ACCOUNT_ENABLED
                : SecurityEventModels.EventType.ACCOUNT_DISABLED;
        return recordTransition(session, realm, config, subject, eventType, targetEnabled, null, preTx.committedEnabled() != null);
    }

    SecurityEventModels.RecordedEvent recordAccountDeleted(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject) {
        return recordTransition(session, realm, config, subject, SecurityEventModels.EventType.ACCOUNT_DELETED, false, null, false);
    }

    SecurityEventModels.RecordedEvent recordSessionsRevoked(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject,
            boolean currentUserEnabled,
            boolean lockUserRow) {
        EntityManager em = entityManager(session);
        if (lockUserRow) {
            String realmId = realm.getId();
            // Admin logout dirties user_entity.not_before before firing AdminEvent, so lock user_entity
            // BEFORE cn:sec-state.
            CommittedEnabledState preTx = committedEnabledReader.lockAndRead(em, realmId, subject);
            if (!preTx.userExists()) {
                return null;
            }
        } else {
            // Admin reset-password: flush any deferred credential / required-action SQL BEFORE acquiring
            // cn:sec-state so credential row locks always precede cn:sec-state (user_entity -> credential -> cn:sec-state),
            // and any concurrent-delete persistence failure aborts cleanly without ghost outbox rows (RR-025 / D-1313 Rev. 2).
            em.flush();
        }
        return recordTransition(session, realm, config, subject, SecurityEventModels.EventType.SESSIONS_REVOKED, currentUserEnabled, null, false);
    }

    /**
     * Durable, idempotent subject-level AUTHORIZATION_REVOKED recording.
     * Lock order is strictly {@code cn:sec-op:*} -> {@code cn:sec-state:*} (acyclic DAG with normal events).
     */
    AuthorizationRevokedResult recordAuthorizationRevoked(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String callerClientId,
            String subject,
            String operationId,
            Boolean currentUserEnabled) {
        EntityManager em = entityManager(session);
        String realmId = realm.getId();
        String opKey = operationKey(realmId, callerClientId, operationId);
        lockAdvisoryKey(em, "cn:sec-op:" + realmId + ":" + callerClientId + ":" + operationId);

        SecurityEventOutboxEntity existingOp = findByOperationKey(em, opKey);
        if (existingOp != null) {
            if (!Objects.equals(existingOp.getSubject(), subject)) {
                return new AuthorizationRevokedResult(AuthorizationRevokedStatus.OPERATION_CONFLICT, null);
            }
            int deliveryCount = countDeliveries(em, existingOp.getEventId());
            return new AuthorizationRevokedResult(
                    AuthorizationRevokedStatus.IDEMPOTENT_REPLAY,
                    new SecurityEventModels.RecordedEvent(
                            existingOp.getEventId(),
                            existingOp.getRealmId(),
                            existingOp.getSourceRef(),
                            existingOp.getSubject(),
                            SecurityEventModels.EventType.valueOf(existingOp.getEventType()),
                            SecurityEventModels.AccountStatus.valueOf(existingOp.getAccountStatus()),
                            existingOp.getStateVersion(),
                            existingOp.getRevocationVersion(),
                            existingOp.getRevokedThroughSec(),
                            existingOp.getOccurredAtSec(),
                            deliveryCount,
                            true));
        }

        lockSubjectState(em, realmId, subject);
        var stateId = new SubjectSecurityStateId(realmId, subject);
        SubjectSecurityStateEntity state = em.find(SubjectSecurityStateEntity.class, stateId, LockModeType.PESSIMISTIC_WRITE);
        if (state != null) {
            em.refresh(state);
            if (SecurityEventModels.AccountStatus.DELETED.name().equals(state.getAccountStatus())) {
                return new AuthorizationRevokedResult(AuthorizationRevokedStatus.ACCOUNT_DELETED, null);
            }
        }
        if (currentUserEnabled == null) {
            return new AuthorizationRevokedResult(AuthorizationRevokedStatus.ACCOUNT_UNAVAILABLE, null);
        }

        var recorded = recordTransitionLocked(
                session, em, realmId, config, subject, state,
                SecurityEventModels.EventType.AUTHORIZATION_REVOKED, currentUserEnabled, opKey, false);
        if (recorded == null) {
            return new AuthorizationRevokedResult(AuthorizationRevokedStatus.ACCOUNT_DELETED, null);
        }
        return new AuthorizationRevokedResult(AuthorizationRevokedStatus.RECORDED, recorded);
    }

    private SecurityEventModels.RecordedEvent recordTransition(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject,
            SecurityEventModels.EventType eventType,
            boolean currentUserEnabled,
            String operationKey,
            boolean verifiedAuthoritativeFlip) {
        EntityManager em = entityManager(session);
        String realmId = realm.getId();
        lockSubjectState(em, realmId, subject);

        var id = new SubjectSecurityStateId(realmId, subject);
        SubjectSecurityStateEntity state = em.find(SubjectSecurityStateEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
        if (state != null) {
            em.refresh(state);
        }
        return recordTransitionLocked(session, em, realmId, config, subject, state, eventType, currentUserEnabled, operationKey, verifiedAuthoritativeFlip);
    }

    private SecurityEventModels.RecordedEvent recordTransitionLocked(
            KeycloakSession session,
            EntityManager em,
            String realmId,
            SecurityEventConfig.RealmConfig config,
            String subject,
            SubjectSecurityStateEntity state,
            SecurityEventModels.EventType eventType,
            boolean currentUserEnabled,
            String operationKey,
            boolean verifiedAuthoritativeFlip) {
        SecurityEventModels.AccountStatus currentStatus =
                state == null ? null : SecurityEventModels.AccountStatus.valueOf(state.getAccountStatus());
        long currentStateVersion = state == null ? 0L : state.getStateVersion();
        long currentRevocationVersion = state == null ? 0L : state.getRevocationVersion();
        Long currentRevokedThrough = state == null ? null : state.getRevokedThroughSec();

        // DELETED is terminal: ignore any subsequent transition or duplicate delete notification.
        if (currentStatus == SecurityEventModels.AccountStatus.DELETED) {
            return null;
        }

        long occurredAtSec = clock.instant().getEpochSecond();
        SecurityEventModels.AccountStatus nextStatus;
        long nextStateVersion;
        long nextRevocationVersion;
        Long nextRevokedThrough;

        switch (eventType) {
            case ACCOUNT_DISABLED -> {
                if (!verifiedAuthoritativeFlip && currentStatus == SecurityEventModels.AccountStatus.DISABLED) {
                    return null;
                }
                nextStatus = SecurityEventModels.AccountStatus.DISABLED;
                nextStateVersion = currentStateVersion + 1L;
                nextRevocationVersion = currentRevocationVersion + 1L;
                nextRevokedThrough = monotonicTimestamp(currentRevokedThrough, occurredAtSec);
            }
            case ACCOUNT_ENABLED -> {
                if (!verifiedAuthoritativeFlip && currentStatus == SecurityEventModels.AccountStatus.ENABLED) {
                    return null;
                }
                nextStatus = SecurityEventModels.AccountStatus.ENABLED;
                nextStateVersion = currentStateVersion + 1L;
                // Preserve cumulative revocation boundary on re-enable (never resurrect old sessions).
                nextRevocationVersion = currentRevocationVersion;
                nextRevokedThrough = currentRevokedThrough;
            }
            case ACCOUNT_DELETED -> {
                nextStatus = SecurityEventModels.AccountStatus.DELETED;
                nextStateVersion = currentStateVersion + 1L;
                nextRevocationVersion = currentRevocationVersion + 1L;
                nextRevokedThrough = monotonicTimestamp(currentRevokedThrough, occurredAtSec);
            }
            case SESSIONS_REVOKED, AUTHORIZATION_REVOKED -> {
                nextStatus = currentStatus != null
                        ? currentStatus
                        : (currentUserEnabled ? SecurityEventModels.AccountStatus.ENABLED : SecurityEventModels.AccountStatus.DISABLED);
                // First row initialization must satisfy stateVersion >= 1 while subsequent revocations keep stateVersion unchanged.
                nextStateVersion = state == null ? 1L : currentStateVersion;
                nextRevocationVersion = currentRevocationVersion + 1L;
                nextRevokedThrough = monotonicTimestamp(currentRevokedThrough, occurredAtSec);
            }
            default -> throw new IllegalStateException("Unexpected event type: " + eventType);
        }

        if (state == null) {
            state = new SubjectSecurityStateEntity();
            state.setRealmId(realmId);
            state.setSubject(subject);
            state.setAccountStatus(nextStatus.name());
            state.setStateVersion(nextStateVersion);
            state.setRevocationVersion(nextRevocationVersion);
            state.setRevokedThroughSec(nextRevokedThrough);
            state.setUpdatedAt(occurredAtSec);
            em.persist(state);
        } else {
            state.setAccountStatus(nextStatus.name());
            state.setStateVersion(nextStateVersion);
            state.setRevocationVersion(nextRevocationVersion);
            state.setRevokedThroughSec(nextRevokedThrough);
            state.setUpdatedAt(occurredAtSec);
        }

        String eventId = "evt_" + Crypto.randomHex(12);
        var outbox = new SecurityEventOutboxEntity();
        outbox.setEventId(eventId);
        outbox.setRealmId(realmId);
        outbox.setSourceRef(config.sourceRef());
        outbox.setIssuer(config.issuer());
        outbox.setSubject(subject);
        outbox.setEventType(eventType.name());
        outbox.setOccurredAtSec(occurredAtSec);
        outbox.setAccountStatus(nextStatus.name());
        outbox.setStateVersion(nextStateVersion);
        outbox.setRevocationVersion(nextRevocationVersion);
        outbox.setRevokedThroughSec(nextRevokedThrough);
        outbox.setOperationKey(operationKey);
        outbox.setCreatedAt(occurredAtSec);
        em.persist(outbox);

        for (SecurityEventConfig.Target target : config.targets()) {
            var delivery = new SecurityEventDeliveryEntity();
            delivery.setDeliveryId("dlv_" + Crypto.randomHex(12));
            delivery.setEventId(eventId);
            delivery.setTargetId(target.targetId());
            delivery.setEndpointUrl(target.endpointUrl());
            delivery.setAudienceOrigin(target.audienceOrigin());
            delivery.setStatus(SecurityEventModels.DeliveryStatus.PENDING.name());
            delivery.setAttemptCount(0);
            delivery.setNextAttemptAt(occurredAtSec);
            delivery.setLockedUntil(null);
            delivery.setLeaseToken(null);
            em.persist(delivery);
        }
        em.flush();

        enlistPostCommitWakeup(session);

        return new SecurityEventModels.RecordedEvent(
                eventId, realmId, config.sourceRef(), subject, eventType, nextStatus,
                nextStateVersion, nextRevocationVersion, nextRevokedThrough, occurredAtSec,
                config.targets().size(), false);
    }

    SecurityEventModels.DeliverySnapshot findDelivery(KeycloakSession session, String realmId, String deliveryId) {
        EntityManager em = entityManager(session);
        SecurityEventDeliveryEntity delivery = em.find(SecurityEventDeliveryEntity.class, deliveryId);
        if (delivery == null) return null;
        SecurityEventOutboxEntity outbox = em.find(SecurityEventOutboxEntity.class, delivery.getEventId());
        if (outbox == null || !Objects.equals(realmId, outbox.getRealmId())) return null;
        return toSnapshot(delivery, outbox);
    }

    ReplayOutcome replayDelivery(KeycloakSession session, RealmModel realm, SecurityEventConfig config, String deliveryId) {
        EntityManager em = entityManager(session);
        String realmId = realm.getId();
        SecurityEventDeliveryEntity delivery = em.find(SecurityEventDeliveryEntity.class, deliveryId, LockModeType.PESSIMISTIC_WRITE);
        if (delivery == null) return ReplayOutcome.NOT_FOUND;
        em.refresh(delivery);
        SecurityEventOutboxEntity outbox = em.find(SecurityEventOutboxEntity.class, delivery.getEventId());
        if (outbox == null || !Objects.equals(realmId, outbox.getRealmId())) return ReplayOutcome.NOT_FOUND;
        if (SecurityEventModels.DeliveryStatus.DELIVERED.name().equals(delivery.getStatus())) {
            return ReplayOutcome.ALREADY_DELIVERED;
        }
        // Strictly scope live target routing to THIS delivery's realm; refuse replay if config or target is absent.
        if (config == null || !config.isTargetsConfigured()) {
            return ReplayOutcome.TARGET_NOT_CONFIGURED;
        }
        SecurityEventConfig.RealmConfig liveRealmCfg;
        try {
            liveRealmCfg = config.load().forRealmIdentity(realm.getName(), realmId);
        } catch (RuntimeException e) {
            return ReplayOutcome.TARGET_NOT_CONFIGURED;
        }
        var liveTarget = liveRealmCfg == null ? null : liveRealmCfg.targetById(delivery.getTargetId());
        if (liveTarget == null) {
            return ReplayOutcome.TARGET_NOT_CONFIGURED;
        }
        delivery.setEndpointUrl(liveTarget.endpointUrl());
        delivery.setAudienceOrigin(liveTarget.audienceOrigin());
        long nowSec = clock.instant().getEpochSecond();
        delivery.setStatus(SecurityEventModels.DeliveryStatus.RETRYING.name());
        delivery.setAttemptCount(0);
        delivery.setNextAttemptAt(nowSec);
        delivery.setLockedUntil(null);
        // Clearing leaseToken invalidates any in-flight claim even within the same second.
        delivery.setLeaseToken(null);
        em.flush();
        enlistPostCommitWakeup(session);
        return ReplayOutcome.REPLAYED;
    }

    private void enlistPostCommitWakeup(KeycloakSession session) {
        var tx = session.getTransactionManager();
        if (tx == null) return;
        tx.enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override
            protected void commitImpl() {
                onCommitWakeup.run();
            }

            @Override
            protected void rollbackImpl() {
                // Transaction rolled back: outbox rows were never committed, so emit nothing.
            }
        });
    }

    private static SecurityEventOutboxEntity findByOperationKey(EntityManager em, String opKey) {
        List<SecurityEventOutboxEntity> rows = em.createQuery(
                "select o from SecurityEventOutboxEntity o where o.operationKey = :opKey",
                SecurityEventOutboxEntity.class)
                .setParameter("opKey", opKey)
                .setMaxResults(1)
                .getResultList();
        return rows.isEmpty() ? null : rows.getFirst();
    }

    private static int countDeliveries(EntityManager em, String eventId) {
        Long count = em.createQuery(
                "select count(d.deliveryId) from SecurityEventDeliveryEntity d where d.eventId = :eventId",
                Long.class)
                .setParameter("eventId", eventId)
                .getSingleResult();
        return count == null ? 0 : count.intValue();
    }

    static String operationKey(String realmId, String callerClientId, String operationId) {
        return Crypto.sha256(realmId + "\n" + callerClientId + "\n" + operationId);
    }

    static CommittedEnabledState lockAndReadPostgresCommittedEnabled(EntityManager em, String realmId, String subject) {
        if (!isPostgres(em)) return new CommittedEnabledState(true, null);
        // Lock user_entity FOR UPDATE with FlushModeType.COMMIT (before cn:sec-state lock) and consult the
        // single transaction-local JSONB trigger GUC (cn_sec.prev_enabled_map) if an earlier flush (e.g.
        // password-history pruning) already updated user_entity.enabled in this transaction (RR-002 / D-1313).
        List<?> rows = em.createNativeQuery(
                        "select enabled, "
                                + "coalesce(nullif(current_setting('cn_sec.prev_enabled_map', true), ''), '{}')::jsonb "
                                + "->> (?2 || ':' || ?1) "
                                + "from user_entity where id = ?1 and realm_id = ?2 for update")
                .setFlushMode(FlushModeType.COMMIT)
                .setParameter(1, subject)
                .setParameter(2, realmId)
                .getResultList();
        if (rows.isEmpty()) {
            return new CommittedEnabledState(false, null);
        }
        Object first = rows.getFirst();
        if (!(first instanceof Object[] cols) || cols.length < 2) {
            return new CommittedEnabledState(true, null);
        }
        if (cols[1] instanceof String prevSetting && !prevSetting.isEmpty()) {
            return new CommittedEnabledState(true, Boolean.parseBoolean(prevSetting));
        }
        return new CommittedEnabledState(true, cols[0] instanceof Boolean b ? b : null);
    }

    static void lockSubjectState(EntityManager em, String realmId, String subject) {
        lockAdvisoryKey(em, "cn:sec-state:" + realmId + ":" + subject);
    }

    private static void lockAdvisoryKey(EntityManager em, String lockKey) {
        if (isPostgres(em)) {
            em.createNativeQuery("select 1 from pg_advisory_xact_lock(hashtextextended(:lockKey, 0))", Integer.class)
                    .setFlushMode(FlushModeType.COMMIT)
                    .setParameter("lockKey", lockKey)
                    .getSingleResult();
        }
    }

    private static boolean isPostgres(EntityManager em) {
        var emf = em.getEntityManagerFactory();
        if (emf == null) return false;
        var sfi = emf.unwrap(SessionFactoryImplementor.class);
        return sfi != null && sfi.getJdbcServices().getDialect() instanceof PostgreSQLDialect;
    }

    private static long monotonicTimestamp(Long previousSec, long occurredAtSec) {
        return previousSec == null ? occurredAtSec : Math.max(previousSec, occurredAtSec);
    }

    private static EntityManager entityManager(KeycloakSession session) {
        var jpa = session.getProvider(JpaConnectionProvider.class);
        if (jpa == null || jpa.getEntityManager() == null) {
            throw new IllegalStateException("JpaConnectionProvider is unavailable");
        }
        return jpa.getEntityManager();
    }

    static SecurityEventModels.DeliverySnapshot toSnapshot(
            SecurityEventDeliveryEntity d, SecurityEventOutboxEntity o) {
        return new SecurityEventModels.DeliverySnapshot(
                d.getDeliveryId(),
                d.getEventId(),
                o.getRealmId(),
                o.getSourceRef(),
                o.getSubject(),
                d.getTargetId(),
                d.getEndpointUrl(),
                d.getAudienceOrigin(),
                SecurityEventModels.EventType.valueOf(o.getEventType()),
                SecurityEventModels.AccountStatus.valueOf(o.getAccountStatus()),
                o.getStateVersion(),
                o.getRevocationVersion(),
                o.getRevokedThroughSec(),
                o.getOccurredAtSec(),
                SecurityEventModels.DeliveryStatus.valueOf(d.getStatus()),
                d.getAttemptCount(),
                d.getNextAttemptAt(),
                d.getLastHttpStatus(),
                d.getLastErrorCode(),
                d.getLockedUntil(),
                d.getDeliveredAt(),
                d.getReceiverAuditRef(),
                o.getCreatedAt());
    }
}
