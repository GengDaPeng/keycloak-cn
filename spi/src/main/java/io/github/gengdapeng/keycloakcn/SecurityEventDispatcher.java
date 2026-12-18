package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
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
 * Lock-free-HTTP outbox delivery worker with PostgreSQL {@code FOR UPDATE SKIP LOCKED} claiming,
 * 30s lease recovery, fresh per-attempt {@code secevent+jwt} signing, bounded jittered backoff,
 * indefinite {@code DEGRADED_RETRYING} continuation (never {@code DEAD}), {@code AUTH_BLOCKED}
 * probing, and {@code QUARANTINED} isolation.
 */
final class SecurityEventDispatcher {
    static final long LEASE_SECONDS = 30L;
    static final int BATCH_SIZE = 20;
    static final int MAX_BATCHES_PER_DRAIN = 5;
    static final int DEGRADED_THRESHOLD_ATTEMPTS = 10;
    static final long DEGRADED_INTERVAL_SECONDS = 900L;
    static final long AUTH_BLOCKED_INTERVAL_SECONDS = 300L;
    static final long[] BACKOFF_SECONDS = {1L, 2L, 5L, 15L, 30L, 60L, 300L, 900L};

    private static final int MAX_RESPONSE_BYTES = 64 * 1024;
    private static final Logger LOG = Logger.getLogger(SecurityEventDispatcher.class);

    interface Transport {
        HttpResult post(String endpointUrl, String bearerToken) throws IOException, InterruptedException;
    }

    record HttpResult(int statusCode, String body) {}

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
            long leaseUntil) {}

    record DeliveryOutcome(
            SecurityEventModels.DeliveryStatus nextStatus,
            int attemptCount,
            Long nextAttemptAt,
            Integer lastHttpStatus,
            String lastErrorCode,
            Long deliveredAt,
            String receiverAuditRef) {}

    private static final class DefaultTransport implements Transport {
        private static final HttpClient CLIENT = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        private final SecurityEventConfig config;

        DefaultTransport(SecurityEventConfig config) {
            this.config = config;
        }

        @Override
        public HttpResult post(String endpointUrl, String bearerToken) throws IOException, InterruptedException {
            URI uri = HttpTransport.endpoint(URI.create(endpointUrl), config.allowInsecureHttp());
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(10))
                    .header("Authorization", "Bearer " + bearerToken)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{}", StandardCharsets.UTF_8))
                    .build();
            HttpResponse<byte[]> response = CLIENT.send(request, HttpResponse.BodyHandlers.ofByteArray());
            byte[] raw = response.body() == null ? new byte[0] : response.body();
            int len = Math.min(raw.length, MAX_RESPONSE_BYTES);
            return new HttpResult(response.statusCode(), new String(raw, 0, len, StandardCharsets.UTF_8));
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
    private final AtomicBoolean wakeupRunning = new AtomicBoolean();
    private final AtomicBoolean wakeupPending = new AtomicBoolean();
    private volatile KeycloakSessionFactory sessionFactory;
    private volatile ExecutorService wakeupExecutor;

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
        this.sessionFactory = factory;
        this.wakeupExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "cn-security-event-wakeup");
            t.setDaemon(true);
            return t;
        });
    }

    void close() {
        ExecutorService exec = this.wakeupExecutor;
        this.wakeupExecutor = null;
        this.sessionFactory = null;
        if (exec != null) {
            exec.shutdownNow();
        }
    }

    void wakeUp() {
        KeycloakSessionFactory factory = this.sessionFactory;
        ExecutorService exec = this.wakeupExecutor;
        if (factory == null || exec == null || exec.isShutdown() || !config.isTargetsConfigured()) {
            return;
        }
        wakeupPending.set(true);
        if (!wakeupRunning.compareAndSet(false, true)) {
            return;
        }
        try {
            exec.execute(() -> {
                try {
                    while (wakeupPending.getAndSet(false)) {
                        KeycloakSessionFactory active = this.sessionFactory;
                        if (active == null) break;
                        drainOnce(active);
                    }
                } catch (RuntimeException e) {
                    LOG.errorf(e, "cn_security_event_wakeup_failed");
                } finally {
                    wakeupRunning.set(false);
                    if (wakeupPending.get() && this.sessionFactory != null) {
                        wakeUp();
                    }
                }
            });
        } catch (RuntimeException ignored) {
            wakeupRunning.set(false);
        }
    }

    int drainOnce(KeycloakSessionFactory factory) {
        if (factory == null || !config.isTargetsConfigured()) return 0;
        int totalProcessed = 0;
        for (int round = 0; round < MAX_BATCHES_PER_DRAIN; round++) {
            List<ClaimedDelivery> claimed = claimBatch(factory, BATCH_SIZE);
            if (claimed.isEmpty()) break;
            for (ClaimedDelivery item : claimed) {
                DeliveryOutcome outcome = deliverOne(item);
                persistOutcome(factory, item, outcome);
                totalProcessed++;
            }
            if (claimed.size() < BATCH_SIZE) break;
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

        SecurityEventConfig.Snapshot cfg = config.load();
        var claimed = new ArrayList<ClaimedDelivery>(ids.size());
        for (String id : ids) {
            SecurityEventDeliveryEntity d = em.find(SecurityEventDeliveryEntity.class, id);
            if (d == null) continue;
            SecurityEventOutboxEntity o = em.find(SecurityEventOutboxEntity.class, d.getEventId());
            if (o == null) continue;
            d.setLockedUntil(leaseUntil);
            var realm = session.realms() == null ? null : session.realms().getRealm(o.getRealmId());
            String realmName = realm == null ? null : realm.getName();
            var realmCfg = cfg.forRealmOrSource(realmName, o.getRealmId(), o.getSourceRef());
            String issuer = realmCfg == null ? null : realmCfg.issuer();
            claimed.add(new ClaimedDelivery(
                    d.getDeliveryId(),
                    o.getEventId(),
                    o.getRealmId(),
                    o.getSourceRef(),
                    issuer,
                    o.getSubject(),
                    d.getTargetId(),
                    d.getEndpointUrl(),
                    d.getAudienceOrigin(),
                    SecurityEventModels.EventType.valueOf(o.getEventType()),
                    o.getOccurredAtSec(),
                    SecurityEventModels.AccountStatus.valueOf(o.getAccountStatus()),
                    o.getStateVersion(),
                    o.getRevocationVersion(),
                    o.getRevokedThroughSec(),
                    d.getAttemptCount(),
                    leaseUntil));
        }
        em.flush();
        return claimed;
    }

    DeliveryOutcome deliverOne(ClaimedDelivery claim) {
        Instant now = clock.instant();
        long nowSec = now.getEpochSecond();
        int attempt = claim.priorAttempts() + 1;

        if (claim.issuer() == null || claim.issuer().isBlank()) {
            return retryableOutcome(claim, attempt, nowSec, null, "ISSUER_NOT_CONFIGURED");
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
            signed = signer.sign(input, now, config.tokenTtlSeconds());
        } catch (RuntimeException e) {
            return retryableOutcome(claim, attempt, nowSec, null, "SIGNING_KEY_UNAVAILABLE");
        }

        HttpResult result;
        try {
            result = transport.post(claim.endpointUrl(), signed.compactJws());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return retryableOutcome(claim, attempt, nowSec, null, "TRANSPORT_INTERRUPTED");
        } catch (IOException | RuntimeException e) {
            return retryableOutcome(claim, attempt, nowSec, null, "TRANSPORT_ERROR");
        }

        return classifyResponse(claim, attempt, nowSec, result);
    }

    DeliveryOutcome classifyResponse(ClaimedDelivery claim, int attempt, long nowSec, HttpResult result) {
        int status = result.statusCode();
        if (status == 200) {
            JsonNode json = tryParseObject(result.body());
            JsonNode data = json == null ? null : json.get("data");
            String processingStatus = data != null && data.isObject() && data.has("processingStatus")
                    ? data.get("processingStatus").asText(null) : null;
            if ("APPLIED".equals(processingStatus)) {
                String auditRef = data.has("auditRef") && data.get("auditRef").isTextual()
                        ? truncate(data.get("auditRef").asText(), 128) : null;
                return new DeliveryOutcome(
                        SecurityEventModels.DeliveryStatus.DELIVERED,
                        attempt,
                        null,
                        200,
                        null,
                        nowSec,
                        auditRef);
            }
            return retryableOutcome(claim, attempt, nowSec, 200, "INVALID_RECEIVER_RESPONSE");
        }

        if (status == 401 || status == 403) {
            String errCode = extractErrorCode(result.body(), "HTTP_" + status);
            long count = authBlockedAlerts.incrementAndGet();
            LOG.errorf("cn_security_event_delivery_auth_blocked deliveryId=%s eventId=%s targetId=%s httpStatus=%d errorCode=%s attempts=%d alertCount=%d",
                    claim.deliveryId(), claim.eventId(), claim.targetId(), status, errCode, attempt, count);
            return new DeliveryOutcome(
                    SecurityEventModels.DeliveryStatus.AUTH_BLOCKED,
                    attempt,
                    nowSec + AUTH_BLOCKED_INTERVAL_SECONDS,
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
        return retryableOutcome(claim, attempt, nowSec, status, errCode);
    }

    private DeliveryOutcome retryableOutcome(
            ClaimedDelivery claim, int attempt, long nowSec, Integer httpStatus, String errorCode) {
        if (attempt >= DEGRADED_THRESHOLD_ATTEMPTS) {
            long delay = Math.max(1L, jitter.applyAsLong(DEGRADED_INTERVAL_SECONDS));
            long count = degradedAlerts.incrementAndGet();
            LOG.errorf("cn_security_event_delivery_degraded deliveryId=%s eventId=%s targetId=%s httpStatus=%s errorCode=%s attempts=%d nextAttemptInSec=%d alertCount=%d",
                    claim.deliveryId(), claim.eventId(), claim.targetId(),
                    httpStatus == null ? "NONE" : httpStatus, errorCode, attempt, delay, count);
            return new DeliveryOutcome(
                    SecurityEventModels.DeliveryStatus.DEGRADED_RETRYING,
                    attempt,
                    nowSec + delay,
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
                nowSec + delay,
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
        // Guard against overwriting an explicit manual replay that cleared our lease mid-flight,
        // unless our in-flight attempt actually succeeded (DELIVERED always wins).
        if (outcome.nextStatus() != SecurityEventModels.DeliveryStatus.DELIVERED
                && !Objects.equals(entity.getLockedUntil(), claim.leaseUntil())) {
            return;
        }
        entity.setStatus(outcome.nextStatus().name());
        entity.setAttemptCount(outcome.attemptCount());
        entity.setNextAttemptAt(outcome.nextAttemptAt());
        entity.setLastHttpStatus(outcome.lastHttpStatus());
        entity.setLastErrorCode(outcome.lastErrorCode());
        entity.setLockedUntil(null);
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
