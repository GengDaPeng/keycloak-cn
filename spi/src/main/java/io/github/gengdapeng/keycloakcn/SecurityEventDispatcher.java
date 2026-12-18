package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongUnaryOperator;
import org.hibernate.dialect.PostgreSQLDialect;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.util.JsonSerialization;

/**
 * Lock-free-HTTP outbox delivery worker with single-item PostgreSQL {@code FOR UPDATE SKIP LOCKED} claiming,
 * unique 128-bit lease tokens with 30s crash recovery, dedicated non-Timer executor, bounded total-deadline
 * and streaming-capped HTTP transport, fresh per-attempt {@code secevent+jwt} signing ({@code exp = iat + 300}),
 * post-completion backoff, indefinite 15m {@code DEGRADED_RETRYING} continuation (never {@code DEAD}),
 * {@code AUTH_BLOCKED} probing, and {@code QUARANTINED} isolation.
 */
final class SecurityEventDispatcher {
    static final long LEASE_SECONDS = 30L;
    static final int CLAIM_BATCH_SIZE = 1;
    static final int MAX_DELIVERIES_PER_DRAIN = 50;
    static final int DEGRADED_THRESHOLD_ATTEMPTS = 10;
    static final long DEGRADED_INTERVAL_SECONDS = 900L;
    static final long AUTH_BLOCKED_INTERVAL_SECONDS = 300L;
    static final long[] BACKOFF_SECONDS = {1L, 2L, 5L, 15L, 30L, 60L, 300L, 900L};
    static final int DEFAULT_TOTAL_TIMEOUT_MS = 10_000;
    static final int MAX_RESPONSE_BYTES = 64 * 1024;

    private static final Logger LOG = Logger.getLogger(SecurityEventDispatcher.class);

    interface Transport {
        HttpResult post(String endpointUrl, String bearerToken) throws IOException, InterruptedException;
    }

    record HttpResult(int statusCode, String body) {}

    static final class ResponseTooLargeException extends IOException {
        ResponseTooLargeException() {
            super("Security event receiver response body exceeds limit");
        }
    }

    static final class TotalTimeoutException extends IOException {
        TotalTimeoutException() {
            super("Security event receiver request exceeded total deadline");
        }
    }

    record ClaimedDelivery(
            String deliveryId,
            String eventId,
            String realmId,
            String sourceRef,
            String issuer,
            String subject,
            String targetId,
            String endpointUrl,
            String audienceOrigin,
            SecurityEventModels.EventType eventType,
            long occurredAtSec,
            SecurityEventModels.AccountStatus accountStatus,
            long stateVersion,
            long revocationVersion,
            Long revokedThroughSec,
            int priorAttempts,
            long leaseUntil,
            String leaseToken) {}

    record DeliveryOutcome(
            SecurityEventModels.DeliveryStatus nextStatus,
            int attemptCount,
            Long nextAttemptAt,
            Integer lastHttpStatus,
            String lastErrorCode,
            Long deliveredAt,
            String receiverAuditRef) {}

    static final class DefaultTransport implements Transport {
        private static final HttpClient CLIENT = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        private final SecurityEventConfig config;
        private final long totalTimeoutMs;
        private final int maxResponseBytes;

        DefaultTransport(SecurityEventConfig config) {
            this(config, DEFAULT_TOTAL_TIMEOUT_MS, MAX_RESPONSE_BYTES);
        }

        DefaultTransport(SecurityEventConfig config, long totalTimeoutMs, int maxResponseBytes) {
            this.config = config;
            this.totalTimeoutMs = totalTimeoutMs;
            this.maxResponseBytes = maxResponseBytes;
        }

        @Override
        public HttpResult post(String endpointUrl, String bearerToken) throws IOException, InterruptedException {
            URI uri = HttpTransport.endpoint(URI.create(endpointUrl), config.allowInsecureHttp());
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofMillis(totalTimeoutMs))
                    .header("Authorization", "Bearer " + bearerToken)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{}", StandardCharsets.UTF_8))
                    .build();
            var pending = CLIENT.sendAsync(request, info -> new BoundedBodySubscriber(maxResponseBytes));
            try {
                HttpResponse<byte[]> response = pending.get(totalTimeoutMs, TimeUnit.MILLISECONDS);
                byte[] raw = response.body() == null ? new byte[0] : response.body();
                return new HttpResult(response.statusCode(), new String(raw, StandardCharsets.UTF_8));
            } catch (InterruptedException e) {
                pending.cancel(true);
                throw e;
            } catch (TimeoutException e) {
                pending.cancel(true);
                throw new TotalTimeoutException();
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                if (cause instanceof ResponseTooLargeException tooLarge) throw tooLarge;
                if (cause instanceof IOException ioe) throw ioe;
                throw new IOException("Security event HTTP dispatch failed", cause);
            }
        }
    }

    private static final class BoundedBodySubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate = HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;
        private int remaining;

        BoundedBodySubscriber(int maxBytes) {
            this.remaining = maxBytes;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return delegate.getBody();
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            delegate.onSubscribe(subscription);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            for (ByteBuffer buffer : items) {
                remaining -= buffer.remaining();
                if (remaining < 0) {
                    subscription.cancel();
                    delegate.onError(new ResponseTooLargeException());
                    return;
                }
            }
            delegate.onNext(items);
        }

        @Override
        public void onError(Throwable throwable) {
            delegate.onError(throwable);
        }

        @Override
        public void onComplete() {
            delegate.onComplete();
        }
    }

    private final SecurityEventConfig config;
    private final SecurityEventSigner signer;
    private final Transport transport;
    private final Clock clock;
    private final LongUnaryOperator jitter;
    private final AtomicLong degradedAlerts = new AtomicLong();
    private final AtomicLong authBlockedAlerts = new AtomicLong();
    private final AtomicLong quarantinedAlerts = new AtomicLong();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicBoolean wakeupRunning = new AtomicBoolean();
    private final AtomicBoolean wakeupPending = new AtomicBoolean();
    private volatile KeycloakSessionFactory sessionFactory;
    private volatile ExecutorService workerExecutor;

    SecurityEventDispatcher(SecurityEventConfig config, SecurityEventSigner signer) {
        this(config, signer, new DefaultTransport(config), Clock.systemUTC(), SecurityEventDispatcher::applyDefaultJitter);
    }

    SecurityEventDispatcher(
            SecurityEventConfig config,
            SecurityEventSigner signer,
            Transport transport,
            Clock clock,
            LongUnaryOperator jitter) {
        this.config = Objects.requireNonNull(config);
        this.signer = Objects.requireNonNull(signer);
        this.transport = Objects.requireNonNull(transport);
        this.clock = Objects.requireNonNull(clock);
        this.jitter = Objects.requireNonNull(jitter);
    }

    void bind(KeycloakSessionFactory factory) {
        this.closed.set(false);
        this.sessionFactory = factory;
        this.workerExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "cn-security-event-dispatcher");
            t.setDaemon(true);
            return t;
        });
    }

    void close() {
        this.closed.set(true);
        ExecutorService exec = this.workerExecutor;
        this.workerExecutor = null;
        this.sessionFactory = null;
        if (exec != null) {
            exec.shutdownNow();
            try {
                exec.awaitTermination(3, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** Non-blocking wakeup used by both TimerProvider ticks and post-commit hooks. */
    void wakeUp() {
        KeycloakSessionFactory factory = this.sessionFactory;
        ExecutorService exec = this.workerExecutor;
        if (closed.get() || factory == null || exec == null || exec.isShutdown() || !config.isTargetsConfigured()) {
            return;
        }
        wakeupPending.set(true);
        if (!wakeupRunning.compareAndSet(false, true)) {
            return;
        }
        try {
            exec.execute(() -> {
                try {
                    while (!closed.get() && wakeupPending.getAndSet(false)) {
                        KeycloakSessionFactory active = this.sessionFactory;
                        if (active == null || closed.get()) break;
                        drainOnce(active);
                    }
                } catch (RuntimeException e) {
                    LOG.errorf(e, "cn_security_event_dispatch_loop_failed");
                } finally {
                    wakeupRunning.set(false);
                    if (!closed.get() && wakeupPending.get() && this.sessionFactory != null) {
                        wakeUp();
                    }
                }
            });
        } catch (RuntimeException ignored) {
            wakeupRunning.set(false);
        }
    }

    int drainOnce(KeycloakSessionFactory factory) {
        if (closed.get() || factory == null || !config.isTargetsConfigured()) return 0;
        int totalProcessed = 0;
        for (int i = 0; i < MAX_DELIVERIES_PER_DRAIN; i++) {
            if (closed.get() || Thread.currentThread().isInterrupted()) break;
            List<ClaimedDelivery> claimed = claimBatch(factory, CLAIM_BATCH_SIZE);
            if (claimed.isEmpty()) break;
            for (ClaimedDelivery item : claimed) {
                if (closed.get() || Thread.currentThread().isInterrupted()) break;
                DeliveryOutcome outcome = deliverOne(item);
                if (!closed.get()) {
                    persistOutcome(factory, item, outcome);
                    totalProcessed++;
                }
            }
        }
        return totalProcessed;
    }

    List<ClaimedDelivery> claimBatch(KeycloakSessionFactory factory, int limit) {
        var result = new ArrayList<ClaimedDelivery>();
        KeycloakModelUtils.runJobInTransaction(factory, session -> result.addAll(claimBatchInSession(session, limit)));
        return result;
    }

    List<ClaimedDelivery> claimBatchInSession(KeycloakSession session, int limit) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        long nowSec = clock.instant().getEpochSecond();
        long leaseUntil = nowSec + LEASE_SECONDS;
        List<String> ids = selectClaimableDeliveryIds(em, nowSec, limit);
        if (ids.isEmpty()) return List.of();

        SecurityEventConfig.Snapshot liveCfg = null;
        try {
            liveCfg = config.load();
        } catch (RuntimeException ignored) {
            // Live routing refresh is best-effort; committed outbox issuer + delivery route stay usable.
        }

        var claimed = new ArrayList<ClaimedDelivery>(ids.size());
        for (String id : ids) {
            SecurityEventDeliveryEntity d = em.find(SecurityEventDeliveryEntity.class, id);
            if (d == null) continue;
            SecurityEventOutboxEntity o = em.find(SecurityEventOutboxEntity.class, d.getEventId());
            if (o == null) continue;

            // Refresh transport endpointUrl/audienceOrigin if live config updated them for the same targetId,
            // while keeping the event's immutable (sourceRef, issuer) snapshot intact.
            String endpointUrl = d.getEndpointUrl();
            String audienceOrigin = d.getAudienceOrigin();
            if (liveCfg != null) {
                var realm = session.realms() == null ? null : session.realms().getRealm(o.getRealmId());
                String realmName = realm == null ? null : realm.getName();
                var realmCfg = liveCfg.forSourceOrRealm(o.getSourceRef(), realmName, o.getRealmId());
                var liveTarget = realmCfg == null ? null : realmCfg.targetById(d.getTargetId());
                if (liveTarget != null) {
                    endpointUrl = liveTarget.endpointUrl();
                    audienceOrigin = liveTarget.audienceOrigin();
                    d.setEndpointUrl(endpointUrl);
                    d.setAudienceOrigin(audienceOrigin);
                } else {
                    LOG.warnf("cn_security_event_target_missing_in_live_config deliveryId=%s targetId=%s",
                            d.getDeliveryId(), d.getTargetId());
                }
            }

            String leaseToken = Crypto.randomHex(16);
            d.setLockedUntil(leaseUntil);
            d.setLeaseToken(leaseToken);

            claimed.add(new ClaimedDelivery(
                    d.getDeliveryId(),
                    o.getEventId(),
                    o.getRealmId(),
                    o.getSourceRef(),
                    o.getIssuer(),
                    o.getSubject(),
                    d.getTargetId(),
                    endpointUrl,
                    audienceOrigin,
                    SecurityEventModels.EventType.valueOf(o.getEventType()),
                    o.getOccurredAtSec(),
                    SecurityEventModels.AccountStatus.valueOf(o.getAccountStatus()),
                    o.getStateVersion(),
                    o.getRevocationVersion(),
                    o.getRevokedThroughSec(),
                    d.getAttemptCount(),
                    leaseUntil,
                    leaseToken));
        }
        em.flush();
        return claimed;
    }

    DeliveryOutcome deliverOne(ClaimedDelivery claim) {
        Instant signAt = clock.instant();
        int attempt = claim.priorAttempts() + 1;

        if (claim.issuer() == null || claim.issuer().isBlank()) {
            return retryableOutcome(claim, attempt, clock.instant().getEpochSecond(), null, "ISSUER_NOT_CONFIGURED");
        }
        SecurityEventSigner.SignedToken signed;
        try {
            var input = new SecurityEventSigner.SigningInput(
                    claim.issuer(),
                    claim.audienceOrigin(),
                    claim.eventId(),
                    claim.sourceRef(),
                    claim.subject(),
                    claim.targetId(),
                    claim.eventType(),
                    claim.occurredAtSec(),
                    claim.stateVersion(),
                    claim.accountStatus(),
                    claim.revocationVersion(),
                    claim.revokedThroughSec());
            signed = signer.sign(input, signAt);
        } catch (RuntimeException e) {
            return retryableOutcome(claim, attempt, clock.instant().getEpochSecond(), null, "SIGNING_KEY_UNAVAILABLE");
        }

        HttpResult result;
        try {
            result = transport.post(claim.endpointUrl(), signed.compactJws());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return retryableOutcome(claim, attempt, clock.instant().getEpochSecond(), null, "TRANSPORT_INTERRUPTED");
        } catch (TotalTimeoutException e) {
            return retryableOutcome(claim, attempt, clock.instant().getEpochSecond(), null, "TRANSPORT_TIMEOUT");
        } catch (ResponseTooLargeException e) {
            return retryableOutcome(claim, attempt, clock.instant().getEpochSecond(), null, "RESPONSE_TOO_LARGE");
        } catch (IOException | RuntimeException e) {
            return retryableOutcome(claim, attempt, clock.instant().getEpochSecond(), null, "TRANSPORT_ERROR");
        }

        // Compute backoff / deliveredAt strictly from post-HTTP completion time so slow timeouts
        // never eat into the retry cooldown window.
        long finishedAtSec = clock.instant().getEpochSecond();
        return classifyResponse(claim, attempt, finishedAtSec, result);
    }

    DeliveryOutcome classifyResponse(ClaimedDelivery claim, int attempt, long finishedAtSec, HttpResult result) {
        int status = result.statusCode();
        if (status == 200) {
            JsonNode json = tryParseObject(result.body());
            JsonNode data = json == null ? null : json.get("data");
            if (data != null && data.isObject()) {
                String processingStatus = textField(data, "processingStatus");
                String receiptEventId = textField(data, "eventId");
                String auditRef = textField(data, "auditRef");
                if ("APPLIED".equals(processingStatus)
                        && Objects.equals(claim.eventId(), receiptEventId)
                        && auditRef != null && !auditRef.isBlank() && auditRef.length() <= 128) {
                    return new DeliveryOutcome(
                            SecurityEventModels.DeliveryStatus.DELIVERED,
                            attempt,
                            null,
                            200,
                            null,
                            finishedAtSec,
                            auditRef);
                }
            }
            return retryableOutcome(claim, attempt, finishedAtSec, 200, "INVALID_RECEIVER_RESPONSE");
        }

        if (status == 401 || status == 403) {
            String errCode = extractErrorCode(result.body(), "HTTP_" + status);
            long count = authBlockedAlerts.incrementAndGet();
            LOG.errorf("cn_security_event_delivery_auth_blocked deliveryId=%s eventId=%s targetId=%s httpStatus=%d errorCode=%s attempts=%d alertCount=%d",
                    claim.deliveryId(), claim.eventId(), claim.targetId(), status, errCode, attempt, count);
            return new DeliveryOutcome(
                    SecurityEventModels.DeliveryStatus.AUTH_BLOCKED,
                    attempt,
                    finishedAtSec + AUTH_BLOCKED_INTERVAL_SECONDS,
                    status,
                    errCode,
                    null,
                    null);
        }

        if (status == 400 || status == 409) {
            String errCode = extractErrorCode(result.body(), "HTTP_" + status);
            long count = quarantinedAlerts.incrementAndGet();
            LOG.errorf("cn_security_event_delivery_quarantined deliveryId=%s eventId=%s targetId=%s httpStatus=%d errorCode=%s attempts=%d alertCount=%d",
                    claim.deliveryId(), claim.eventId(), claim.targetId(), status, errCode, attempt, count);
            return new DeliveryOutcome(
                    SecurityEventModels.DeliveryStatus.QUARANTINED,
                    attempt,
                    null,
                    status,
                    errCode,
                    null,
                    null);
        }

        String errCode = extractErrorCode(result.body(), "HTTP_" + status);
        return retryableOutcome(claim, attempt, finishedAtSec, status, errCode);
    }

    private DeliveryOutcome retryableOutcome(
            ClaimedDelivery claim, int attempt, long finishedAtSec, Integer httpStatus, String errorCode) {
        if (attempt >= DEGRADED_THRESHOLD_ATTEMPTS) {
            long count = degradedAlerts.incrementAndGet();
            LOG.errorf("cn_security_event_delivery_degraded deliveryId=%s eventId=%s targetId=%s httpStatus=%s errorCode=%s attempts=%d nextAttemptInSec=%d alertCount=%d",
                    claim.deliveryId(), claim.eventId(), claim.targetId(),
                    httpStatus == null ? "NONE" : httpStatus, errorCode, attempt, DEGRADED_INTERVAL_SECONDS, count);
            return new DeliveryOutcome(
                    SecurityEventModels.DeliveryStatus.DEGRADED_RETRYING,
                    attempt,
                    finishedAtSec + DEGRADED_INTERVAL_SECONDS,
                    httpStatus,
                    truncate(errorCode, 128),
                    null,
                    null);
        }
        long base = BACKOFF_SECONDS[Math.min(attempt - 1, BACKOFF_SECONDS.length - 1)];
        long delay = Math.max(1L, jitter.applyAsLong(base));
        return new DeliveryOutcome(
                SecurityEventModels.DeliveryStatus.RETRYING,
                attempt,
                finishedAtSec + delay,
                httpStatus,
                truncate(errorCode, 128),
                null,
                null);
    }

    void persistOutcome(KeycloakSessionFactory factory, ClaimedDelivery claim, DeliveryOutcome outcome) {
        KeycloakModelUtils.runJobInTransaction(factory, session -> persistOutcomeInSession(session, claim, outcome));
    }

    void persistOutcomeInSession(KeycloakSession session, ClaimedDelivery claim, DeliveryOutcome outcome) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        SecurityEventDeliveryEntity entity =
                em.find(SecurityEventDeliveryEntity.class, claim.deliveryId(), LockModeType.PESSIMISTIC_WRITE);
        if (entity == null) return;
        em.refresh(entity);
        if (SecurityEventModels.DeliveryStatus.DELIVERED.name().equals(entity.getStatus())) {
            return;
        }
        // Only a verified DELIVERED receipt may finalize regardless of a concurrent replay/lease takeover;
        // any non-DELIVERED outcome must match this claim's unique 128-bit leaseToken.
        if (outcome.nextStatus() != SecurityEventModels.DeliveryStatus.DELIVERED
                && !Objects.equals(entity.getLeaseToken(), claim.leaseToken())) {
            return;
        }
        entity.setStatus(outcome.nextStatus().name());
        entity.setAttemptCount(outcome.attemptCount());
        entity.setNextAttemptAt(outcome.nextAttemptAt());
        entity.setLastHttpStatus(outcome.lastHttpStatus());
        entity.setLastErrorCode(outcome.lastErrorCode());
        entity.setLockedUntil(null);
        entity.setLeaseToken(null);
        entity.setDeliveredAt(outcome.deliveredAt());
        entity.setReceiverAuditRef(outcome.receiverAuditRef());
        em.flush();
    }

    long degradedAlertCount() {
        return degradedAlerts.get();
    }

    long authBlockedAlertCount() {
        return authBlockedAlerts.get();
    }

    long quarantinedAlertCount() {
        return quarantinedAlerts.get();
    }

    @SuppressWarnings("unchecked")
    private static List<String> selectClaimableDeliveryIds(EntityManager em, long nowSec, int limit) {
        var emf = em.getEntityManagerFactory();
        boolean isPostgres = emf != null
                && emf.unwrap(SessionFactoryImplementor.class) != null
                && emf.unwrap(SessionFactoryImplementor.class).getJdbcServices().getDialect() instanceof PostgreSQLDialect;
        if (isPostgres) {
            return em.createNativeQuery("""
                    SELECT d.delivery_id
                    FROM cn_security_event_delivery d
                    WHERE d.status IN ('PENDING', 'RETRYING', 'DEGRADED_RETRYING', 'AUTH_BLOCKED')
                      AND (d.next_attempt_at IS NULL OR d.next_attempt_at <= :nowSec)
                      AND (d.locked_until IS NULL OR d.locked_until <= :nowSec)
                    ORDER BY COALESCE(d.next_attempt_at, 0) ASC, d.delivery_id ASC
                    LIMIT :batchSize
                    FOR UPDATE SKIP LOCKED
                    """)
                    .setParameter("nowSec", nowSec)
                    .setParameter("batchSize", limit)
                    .getResultList();
        }
        return em.createQuery("""
                select d.deliveryId from SecurityEventDeliveryEntity d
                where d.status in ('PENDING', 'RETRYING', 'DEGRADED_RETRYING', 'AUTH_BLOCKED')
                  and (d.nextAttemptAt is null or d.nextAttemptAt <= :nowSec)
                  and (d.lockedUntil is null or d.lockedUntil <= :nowSec)
                order by coalesce(d.nextAttemptAt, 0) asc, d.deliveryId asc
                """, String.class)
                .setParameter("nowSec", nowSec)
                .setMaxResults(limit)
                .getResultList();
    }

    static long applyDefaultJitter(long baseSeconds) {
        double factor = ThreadLocalRandom.current().nextDouble(0.8d, 1.2d);
        return Math.max(1L, Math.round(baseSeconds * factor));
    }

    private static JsonNode tryParseObject(String body) {
        if (body == null || body.isBlank()) return null;
        try {
            JsonNode node = JsonSerialization.mapper.readTree(body);
            return node != null && node.isObject() ? node : null;
        } catch (IOException e) {
            return null;
        }
    }

    private static String textField(JsonNode node, String field) {
        JsonNode child = node.get(field);
        return child != null && child.isTextual() ? child.asText().strip() : null;
    }

    private static String extractErrorCode(String body, String fallback) {
        JsonNode json = tryParseObject(body);
        if (json != null) {
            JsonNode data = json.get("data");
            if (data != null && data.isObject() && data.has("reasonCode") && data.get("reasonCode").isTextual()) {
                return truncate(data.get("reasonCode").asText(), 128);
            }
            if (json.has("code") && json.get("code").isTextual()) {
                return truncate(json.get("code").asText(), 128);
            }
            if (json.has("error") && json.get("error").isTextual()) {
                return truncate(json.get("error").asText(), 128);
            }
        }
        return truncate(fallback, 128);
    }

    private static String truncate(String value, int max) {
        if (value == null) return null;
        String stripped = value.strip();
        if (stripped.isEmpty()) return null;
        return stripped.length() <= max ? stripped : stripped.substring(0, max);
    }
}
