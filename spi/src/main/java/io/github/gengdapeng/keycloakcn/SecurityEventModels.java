package io.github.gengdapeng.keycloakcn;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

final class SecurityEventModels {
    private static final DateTimeFormatter UTC_ISO_MILLIS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    enum AccountStatus {
        ENABLED,
        DISABLED,
        DELETED
    }

    enum EventType {
        ACCOUNT_DISABLED,
        ACCOUNT_ENABLED,
        ACCOUNT_DELETED,
        SESSIONS_REVOKED,
        AUTHORIZATION_REVOKED
    }

    enum DeliveryStatus {
        PENDING,
        RETRYING,
        DEGRADED_RETRYING,
        AUTH_BLOCKED,
        QUARANTINED,
        DELIVERED
    }

    record RecordedEvent(
            String eventId,
            String realmId,
            String sourceRef,
            String subject,
            EventType eventType,
            AccountStatus accountStatus,
            long stateVersion,
            long revocationVersion,
            Long revokedThroughSec,
            long occurredAtSec,
            int deliveryCount,
            boolean idempotentReplay) {}

    record DeliverySnapshot(
            String deliveryId,
            String eventId,
            String realmId,
            String sourceRef,
            String subject,
            String targetId,
            String endpointUrl,
            String audienceOrigin,
            EventType eventType,
            AccountStatus accountStatus,
            long stateVersion,
            long revocationVersion,
            Long revokedThroughSec,
            long occurredAtSec,
            DeliveryStatus status,
            int attemptCount,
            Long nextAttemptAt,
            Integer lastHttpStatus,
            String lastErrorCode,
            Long lockedUntil,
            Long deliveredAt,
            String receiverAuditRef,
            long createdAt) {}

    static String formatUtcIso(long epochSec) {
        return UTC_ISO_MILLIS.format(Instant.ofEpochSecond(epochSec));
    }

    private SecurityEventModels() {}
}
