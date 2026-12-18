package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.time.Clock;
import java.util.Objects;
import org.hibernate.dialect.PostgreSQLDialect;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Transactional PostgreSQL state machine for subject security state, outbox events, and per-target deliveries.
 * All writes execute in the caller's active JPA transaction behind a PostgreSQL transaction-scoped advisory lock
 * ({@code pg_advisory_xact_lock(hashtextextended('cn:sec-state:' || realmId || ':' || subject, 0))}).
 */
final class SecurityEventStore {
    enum ReplayOutcome {
        REPLAYED,
        NOT_FOUND,
        ALREADY_DELIVERED
    }

    private final Clock clock;
    private final Runnable onCommitWakeup;

    SecurityEventStore(Clock clock, Runnable onCommitWakeup) {
        this.clock = Objects.requireNonNull(clock);
        this.onCommitWakeup = onCommitWakeup == null ? () -> {} : onCommitWakeup;
    }

    SecurityEventModels.RecordedEvent recordAccountStatusFlip(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject,
            boolean targetEnabled,
            boolean requireExistingState) {
        var eventType = targetEnabled
                ? SecurityEventModels.EventType.ACCOUNT_ENABLED
                : SecurityEventModels.EventType.ACCOUNT_DISABLED;
        return recordTransition(session, realm, config, subject, eventType, targetEnabled, requireExistingState);
    }

    SecurityEventModels.RecordedEvent recordAccountDeleted(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject) {
        return recordTransition(session, realm, config, subject, SecurityEventModels.EventType.ACCOUNT_DELETED, false, false);
    }

    SecurityEventModels.RecordedEvent recordSessionsRevoked(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject,
            boolean currentUserEnabled) {
        return recordTransition(session, realm, config, subject, SecurityEventModels.EventType.SESSIONS_REVOKED, currentUserEnabled, false);
    }

    SecurityEventModels.RecordedEvent recordAuthorizationRevoked(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject,
            boolean currentUserEnabled) {
        return recordTransition(session, realm, config, subject, SecurityEventModels.EventType.AUTHORIZATION_REVOKED, currentUserEnabled, false);
    }

    private SecurityEventModels.RecordedEvent recordTransition(
            KeycloakSession session,
            RealmModel realm,
            SecurityEventConfig.RealmConfig config,
            String subject,
            SecurityEventModels.EventType eventType,
            boolean currentUserEnabled,
            boolean requireExistingState) {
        EntityManager em = entityManager(session);
        String realmId = realm.getId();
        lockSubjectState(em, realmId, subject);

        var id = new SubjectSecurityStateId(realmId, subject);
        SubjectSecurityStateEntity state = em.find(SubjectSecurityStateEntity.class, id, LockModeType.PESSIMISTIC_WRITE);
        if (state != null) {
            em.refresh(state);
        }
        if (state == null && requireExistingState) {
            return null;
        }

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
                if (currentStatus == SecurityEventModels.AccountStatus.DISABLED) {
                    return null;
                }
                nextStatus = SecurityEventModels.AccountStatus.DISABLED;
                nextStateVersion = currentStateVersion + 1L;
                nextRevocationVersion = currentRevocationVersion + 1L;
                nextRevokedThrough = monotonicTimestamp(currentRevokedThrough, occurredAtSec);
            }
            case ACCOUNT_ENABLED -> {
                if (currentStatus == SecurityEventModels.AccountStatus.ENABLED) {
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
        outbox.setSubject(subject);
        outbox.setEventType(eventType.name());
        outbox.setOccurredAtSec(occurredAtSec);
        outbox.setAccountStatus(nextStatus.name());
        outbox.setStateVersion(nextStateVersion);
        outbox.setRevocationVersion(nextRevocationVersion);
        outbox.setRevokedThroughSec(nextRevokedThrough);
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
            em.persist(delivery);
        }
        em.flush();

        enlistPostCommitWakeup(session);

        return new SecurityEventModels.RecordedEvent(
                eventId, realmId, config.sourceRef(), subject, eventType, nextStatus,
                nextStateVersion, nextRevocationVersion, nextRevokedThrough, occurredAtSec,
                config.targets().size());
    }

    SecurityEventModels.DeliverySnapshot findDelivery(KeycloakSession session, String realmId, String deliveryId) {
        EntityManager em = entityManager(session);
        SecurityEventDeliveryEntity delivery = em.find(SecurityEventDeliveryEntity.class, deliveryId);
        if (delivery == null) return null;
        SecurityEventOutboxEntity outbox = em.find(SecurityEventOutboxEntity.class, delivery.getEventId());
        if (outbox == null || !Objects.equals(realmId, outbox.getRealmId())) return null;
        return toSnapshot(delivery, outbox);
    }

    ReplayOutcome replayDelivery(KeycloakSession session, String realmId, String deliveryId) {
        EntityManager em = entityManager(session);
        SecurityEventDeliveryEntity delivery = em.find(SecurityEventDeliveryEntity.class, deliveryId, LockModeType.PESSIMISTIC_WRITE);
        if (delivery == null) return ReplayOutcome.NOT_FOUND;
        em.refresh(delivery);
        SecurityEventOutboxEntity outbox = em.find(SecurityEventOutboxEntity.class, delivery.getEventId());
        if (outbox == null || !Objects.equals(realmId, outbox.getRealmId())) return ReplayOutcome.NOT_FOUND;
        if (SecurityEventModels.DeliveryStatus.DELIVERED.name().equals(delivery.getStatus())) {
            return ReplayOutcome.ALREADY_DELIVERED;
        }
        long nowSec = clock.instant().getEpochSecond();
        delivery.setStatus(SecurityEventModels.DeliveryStatus.RETRYING.name());
        delivery.setAttemptCount(0);
        delivery.setNextAttemptAt(nowSec);
        delivery.setLockedUntil(null);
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

    static void lockSubjectState(EntityManager em, String realmId, String subject) {
        var emf = em.getEntityManagerFactory();
        if (emf != null) {
            var sfi = emf.unwrap(SessionFactoryImplementor.class);
            if (sfi != null && sfi.getJdbcServices().getDialect() instanceof PostgreSQLDialect) {
                em.createNativeQuery("select 1 from pg_advisory_xact_lock(hashtextextended(:lockKey, 0))", Integer.class)
                        .setParameter("lockKey", "cn:sec-state:" + realmId + ":" + subject)
                        .getSingleResult();
            }
        }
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
