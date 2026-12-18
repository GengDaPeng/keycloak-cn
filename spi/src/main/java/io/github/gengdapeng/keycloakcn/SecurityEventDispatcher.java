package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.LockModeType;
import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.util.JsonSerialization;

/** Single-threaded asynchronous outbox dispatcher using PostgreSQL SKIP LOCKED leases and on-demand JWS signing. */
final class SecurityEventDispatcher implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(SecurityEventDispatcher.class);
    static final long LEASE_MS = 30_000L;
    static final int HTTP_TIMEOUT_SECONDS = 10;
    static final int MAX_RESPONSE_BYTES = 64 * 1024;
    static final int DEGRADED_THRESHOLD = 10;
    static final long AUTH_BLOCKED_RETRY_MS = 5 * 60_000L;
    static final long DEGRADED_RETRY_MS = 15 * 60_000L;
    static final long[] BACKOFF_MS = {
            1_000L, 2_000L, 5_000L, 15_000L, 30_000L, 60_000L, 5 * 60_000L, 15 * 60_000L
    };
    private static final int MAX_PER_DRAIN = 50;

    enum OutcomeKind { DELIVERED, RETRYING, AUTH_BLOCKED, QUARANTINED }
    record DeliveryOutcome(OutcomeKind kind, Integer httpStatus, String errorCode, String auditRef) {}
    record ClaimedDelivery(String deliveryId, String realmName, String targetId, SecurityEventOutboxEntity outbox) {}

    @FunctionalInterface
    interface Transport {
        HttpTransport.HttpResult post(URI uri, String bearerToken, boolean allowInsecureHttp) throws IOException;
    }

    private final KeycloakSessionFactory sessionFactory;
    private final SecurityEventConfig config;
    private final Clock clock;
    private final Transport transport;
    private final ExecutorService executor;
    private final AtomicBoolean scheduled = new AtomicBoolean();
    private final AtomicBoolean pendingWake = new AtomicBoolean();
    private final AtomicBoolean closed = new AtomicBoolean();

    SecurityEventDispatcher(KeycloakSessionFactory sessionFactory, SecurityEventConfig config) {
        this(sessionFactory, config, Clock.systemUTC(),
                (uri, token, insecure) -> HttpTransport.postJson(uri, token, "{}", HTTP_TIMEOUT_SECONDS, MAX_RESPONSE_BYTES, insecure));
    }

    SecurityEventDispatcher(KeycloakSessionFactory sessionFactory, SecurityEventConfig config, Clock clock, Transport transport) {
        this.sessionFactory = sessionFactory;
        this.config = config;
        this.clock = clock;
        this.transport = transport;
        this.executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "cn-security-event-dispatcher");
            t.setDaemon(true);
            return t;
        });
    }

    void wakeUp() {
        if (closed.get() || sessionFactory == null) return;
        pendingWake.set(true);
        if (scheduled.compareAndSet(false, true)) {
            try {
                executor.execute(this::drainLoop);
            } catch (RuntimeException e) {
                scheduled.set(false);
            }
        }
    }

    private void drainLoop() {
        try {
            pendingWake.set(false);
            for (int i = 0; i < MAX_PER_DRAIN && !closed.get(); i++) {
                if (!processNext()) break;
            }
        } catch (RuntimeException e) {
            LOG.warnf(e, "Security-event dispatcher loop error");
        } finally {
            scheduled.set(false);
            if (pendingWake.getAndSet(false) && !closed.get()) wakeUp();
        }
    }

    boolean processNext() {
        var claimed = claimNext();
        if (claimed == null) return false;
        DeliveryOutcome outcome = deliver(claimed);
        recordOutcome(claimed.deliveryId(), outcome);
        return true;
    }

    static final String CLAIM_SQL = """
            SELECT delivery_id FROM {h-schema}cn_security_event_delivery
            WHERE status IN ('PENDING', 'RETRYING', 'DEGRADED_RETRYING', 'AUTH_BLOCKED')
              AND next_attempt_at <= :nowMs
              AND (locked_until IS NULL OR locked_until <= :nowMs)
            ORDER BY next_attempt_at ASC, created_at ASC
            FOR UPDATE SKIP LOCKED
            LIMIT 1
            """;

    private ClaimedDelivery claimNext() {
        ClaimedDelivery[] box = new ClaimedDelivery[1];
        KeycloakModelUtils.runJobInTransaction(sessionFactory, session -> {
            var em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            long nowMs = clock.millis();
            @SuppressWarnings("unchecked")
            List<String> ids = em.createNativeQuery(CLAIM_SQL)
                    .setParameter("nowMs", nowMs)
                    .getResultList();
            if (ids.isEmpty()) return;
            var delivery = em.find(SecurityEventDeliveryEntity.class, ids.getFirst());
            if (delivery == null) return;
            var outbox = em.find(SecurityEventOutboxEntity.class, delivery.getEventId());
            if (outbox == null) return;
            var realm = session.realms().getRealm(outbox.getRealmId());
            delivery.setLockedUntil(nowMs + LEASE_MS);
            delivery.setUpdatedAt(nowMs);
            em.flush();
            box[0] = new ClaimedDelivery(delivery.getDeliveryId(), realm == null ? null : realm.getName(),
                    delivery.getTargetId(), copyOutbox(outbox));
        });
        return box[0];
    }

    DeliveryOutcome deliver(ClaimedDelivery claimed) {
        SecurityEventConfig.TargetsConfig targets;
        SecurityEventConfig.SigningKeyConfig signingKey;
        try {
            targets = config.loadTargets();
            signingKey = config.loadSigningKey();
        } catch (RuntimeException e) {
            LOG.errorf(e, "cn_security_event_delivery_config_unavailable deliveryId=%s", claimed.deliveryId());
            return new DeliveryOutcome(OutcomeKind.RETRYING, null, "config_unavailable", null);
        }
        var realmConfig = claimed.realmName() == null ? null : targets.realms().get(claimed.realmName());
        var target = realmConfig == null ? null : realmConfig.findTarget(claimed.targetId());
        if (target == null) {
            LOG.errorf("cn_security_event_delivery_quarantined deliveryId=%s reason=target_not_configured targetId=%s",
                    claimed.deliveryId(), claimed.targetId());
            return new DeliveryOutcome(OutcomeKind.QUARANTINED, null, "target_not_configured", null);
        }

        String token;
        try {
            token = SecurityEventSigner.sign(signingKey, realmConfig.issuer(), target.audienceOrigin(),
                    target.targetId(), claimed.outbox(), clock.instant().getEpochSecond());
        } catch (RuntimeException e) {
            LOG.errorf(e, "cn_security_event_delivery_signing_failed deliveryId=%s targetId=%s",
                    claimed.deliveryId(), claimed.targetId());
            return new DeliveryOutcome(OutcomeKind.RETRYING, null, "signing_error", null);
        }
        try {
            var res = transport.post(target.endpointUrl(), token, config.allowInsecureHttp());
            return classify(res.status(), res.body(), claimed.outbox().getEventId());
        } catch (IOException | RuntimeException e) {
            LOG.warnf(e, "Security-event HTTP delivery failed deliveryId=%s targetId=%s",
                    claimed.deliveryId(), claimed.targetId());
            return new DeliveryOutcome(OutcomeKind.RETRYING, null, "io_error", null);
        }
    }

    private void recordOutcome(String deliveryId, DeliveryOutcome outcome) {
        KeycloakModelUtils.runJobInTransaction(sessionFactory, session -> {
            var em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            var delivery = em.find(SecurityEventDeliveryEntity.class, deliveryId, LockModeType.PESSIMISTIC_WRITE);
            if (delivery == null || SecurityEventOutboxService.DLV_DELIVERED.equals(delivery.getStatus())) return;
            applyOutcome(delivery, outcome, clock.millis(), Crypto.RANDOM.nextDouble());
            em.flush();
        });
    }

    static DeliveryOutcome classify(int status, byte[] body, String expectedEventId) {
        if (status == 200) {
            try {
                JsonNode root = JsonSerialization.mapper.readTree(body);
                JsonNode data = root != null && root.isObject() ? root.get("data") : null;
                if (data != null && data.isObject()
                        && "APPLIED".equals(text(data, "processingStatus"))
                        && expectedEventId.equals(text(data, "eventId"))) {
                    String auditRef = text(data, "auditRef");
                    if (auditRef != null && !auditRef.isBlank() && auditRef.length() <= 128) {
                        return new DeliveryOutcome(OutcomeKind.DELIVERED, 200, null, auditRef);
                    }
                }
            } catch (IOException | RuntimeException ignored) {}
            return new DeliveryOutcome(OutcomeKind.RETRYING, 200, "invalid_receipt", null);
        }
        if (status == 401 || status == 403) {
            return new DeliveryOutcome(OutcomeKind.AUTH_BLOCKED, status, "http_" + status, null);
        }
        if (status == 400 || status == 409) {
            return new DeliveryOutcome(OutcomeKind.QUARANTINED, status, "http_" + status, null);
        }
        return new DeliveryOutcome(OutcomeKind.RETRYING, status, "http_" + status, null);
    }

    static void applyOutcome(SecurityEventDeliveryEntity d, DeliveryOutcome outcome, long nowMs, double randomUnit) {
        int nextAttempts = d.getAttemptCount() + 1;
        d.setAttemptCount(nextAttempts);
        d.setLastHttpStatus(outcome.httpStatus());
        d.setLastErrorCode(outcome.errorCode());
        d.setLockedUntil(null);
        d.setUpdatedAt(nowMs);
        switch (outcome.kind()) {
            case DELIVERED -> {
                d.setStatus(SecurityEventOutboxService.DLV_DELIVERED);
                d.setDeliveredAt(nowMs);
                d.setReceiverAuditRef(outcome.auditRef());
            }
            case AUTH_BLOCKED -> {
                d.setStatus(SecurityEventOutboxService.DLV_AUTH_BLOCKED);
                d.setNextAttemptAt(nowMs + AUTH_BLOCKED_RETRY_MS);
                LOG.errorf("cn_security_event_delivery_auth_blocked deliveryId=%s eventId=%s targetId=%s httpStatus=%s",
                        d.getDeliveryId(), d.getEventId(), d.getTargetId(), outcome.httpStatus());
            }
            case QUARANTINED -> {
                d.setStatus(SecurityEventOutboxService.DLV_QUARANTINED);
                LOG.errorf("cn_security_event_delivery_quarantined deliveryId=%s eventId=%s targetId=%s httpStatus=%s error=%s",
                        d.getDeliveryId(), d.getEventId(), d.getTargetId(), outcome.httpStatus(), outcome.errorCode());
            }
            case RETRYING -> {
                long baseDelay = nextAttempts >= DEGRADED_THRESHOLD
                        ? DEGRADED_RETRY_MS
                        : BACKOFF_MS[Math.min(nextAttempts - 1, BACKOFF_MS.length - 1)];
                long jittered = Math.max(200L, Math.round(baseDelay * (0.8 + 0.4 * Math.clamp(randomUnit, 0.0, 1.0))));
                d.setNextAttemptAt(nowMs + jittered);
                if (nextAttempts >= DEGRADED_THRESHOLD) {
                    d.setStatus(SecurityEventOutboxService.DLV_DEGRADED);
                    LOG.errorf("cn_security_event_delivery_degraded deliveryId=%s eventId=%s targetId=%s attempts=%d error=%s",
                            d.getDeliveryId(), d.getEventId(), d.getTargetId(), nextAttempts, outcome.errorCode());
                } else {
                    d.setStatus(SecurityEventOutboxService.DLV_RETRYING);
                }
            }
        }
    }

    private static SecurityEventOutboxEntity copyOutbox(SecurityEventOutboxEntity src) {
        var copy = new SecurityEventOutboxEntity();
        copy.setEventId(src.getEventId());
        copy.setRealmId(src.getRealmId());
        copy.setSourceRef(src.getSourceRef());
        copy.setSubject(src.getSubject());
        copy.setEventType(src.getEventType());
        copy.setOccurredAtSec(src.getOccurredAtSec());
        copy.setAccountStatus(src.getAccountStatus());
        copy.setStateVersion(src.getStateVersion());
        copy.setRevocationVersion(src.getRevocationVersion());
        copy.setRevokedThroughSec(src.getRevokedThroughSec());
        copy.setOperationKey(src.getOperationKey());
        copy.setCreatedAt(src.getCreatedAt());
        return copy;
    }

    private static String text(JsonNode node, String field) {
        JsonNode child = node.get(field);
        return child != null && child.isTextual() ? child.asText() : null;
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) return;
        executor.shutdownNow();
        try {
            executor.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
