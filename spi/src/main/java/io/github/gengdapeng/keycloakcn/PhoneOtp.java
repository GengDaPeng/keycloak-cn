package io.github.gengdapeng.keycloakcn;

import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.regex.Pattern;
import org.infinispan.Cache;
import org.jboss.logging.Logger;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.sessions.infinispan.entities.SingleUseObjectValueEntity;
import org.keycloak.models.utils.KeycloakModelUtils;

final class PhoneOtp {
    private static final Logger LOG = Logger.getLogger(PhoneOtp.class);
    private static final Pattern PHONE = Pattern.compile("(?:\\+86)?(1[3-9][0-9]{9})");
    private static final Pattern CODE = Pattern.compile("[0-9]{6}");
    private static final int ACQUIRE_CAS_RETRIES = 64;
    private static final int RELEASE_CAS_RETRIES = 128;
    private static final int EXACT_SOURCE_LIMIT = 64;
    private static final int SHORT_WINDOW_THRESHOLD_SECONDS = 300;
    private static final int ROLLING_COMPACT_AGE_SECONDS = 600;
    private static final int FINE_BUCKET_SECONDS = 60;
    private static final int COARSE_BUCKET_SECONDS = 3600;
    private static final int MAX_SOURCE_WINDOW_SECONDS = 86400;
    private static final long[] ASYNC_RETRY_DELAYS_MS = { 50L, 100L, 200L, 400L, 800L };

    private static final ScheduledExecutorService RELEASE_RETRY_EXECUTOR = Executors.newSingleThreadScheduledExecutor(r -> {
        var t = new Thread(r, "cn-otp-quota-release-retry");
        t.setDaemon(true);
        return t;
    });

    private final SingleUseObjectProvider cache;
    private final QuotaStore quotaStore;
    private final Clock clock;

    PhoneOtp(SingleUseObjectProvider cache) {
        this(cache, quotaStore(cache), cache instanceof QuotaStore direct ? direct.clock() : Clock.systemUTC());
    }

    PhoneOtp(SingleUseObjectProvider cache, Clock clock) {
        this(cache, quotaStore(cache), clock);
    }

    PhoneOtp(SingleUseObjectProvider cache, QuotaStore quotaStore, Clock clock) {
        this.cache = cache;
        this.quotaStore = quotaStore;
        this.clock = clock;
    }

    static PhoneOtp forSession(KeycloakSession session) {
        var store = quotaStore(session);
        return new PhoneOtp(session.singleUseObjects(), store, store != null ? store.clock() : Clock.systemUTC());
    }

    /** Atomic CAS map store backed by Keycloak's clustered Infinispan ACTION_TOKEN_CACHE in production. */
    interface QuotaStore {
        Map<String, String> get(String key);
        boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds);
        boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttlSeconds);
        boolean remove(String key, Map<String, String> expected);
        default Clock clock() { return Clock.systemUTC(); }
    }

    static QuotaStore quotaStore(KeycloakSession session) {
        if (session == null) return null;
        var provider = session.getProvider(InfinispanConnectionProvider.class);
        if (provider != null) {
            Cache<String, SingleUseObjectValueEntity> raw = provider.getCache(InfinispanConnectionProvider.ACTION_TOKEN_CACHE);
            if (raw == null) throw new IllegalStateException("Infinispan actionTokens cache unavailable");
            return new InfinispanQuotaStore(raw);
        }
        return quotaStore(session.singleUseObjects());
    }

    private static QuotaStore quotaStore(SingleUseObjectProvider cache) {
        if (cache instanceof QuotaStore direct) return direct;
        return new SingleUseFallbackStore(cache);
    }

    private record InfinispanQuotaStore(Cache<String, SingleUseObjectValueEntity> cache) implements QuotaStore {
        @Override
        public Map<String, String> get(String key) {
            var entity = cache.get(key);
            if (entity == null) return null;
            return entity.getNotes() == null ? Map.of() : Map.copyOf(entity.getNotes());
        }

        @Override
        public boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds) {
            long ttl = Math.max(1L, ttlSeconds);
            return cache.putIfAbsent(key, new SingleUseObjectValueEntity(Map.copyOf(value)), ttl, TimeUnit.SECONDS) == null;
        }

        @Override
        public boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttlSeconds) {
            long ttl = Math.max(1L, ttlSeconds);
            return cache.replace(key,
                    new SingleUseObjectValueEntity(Map.copyOf(expected)),
                    new SingleUseObjectValueEntity(Map.copyOf(next)),
                    ttl, TimeUnit.SECONDS);
        }

        @Override
        public boolean remove(String key, Map<String, String> expected) {
            return cache.remove(key, new SingleUseObjectValueEntity(Map.copyOf(expected)));
        }
    }

    private record SingleUseFallbackStore(SingleUseObjectProvider cache) implements QuotaStore {
        @Override
        public Map<String, String> get(String key) {
            synchronized (cache) {
                var data = cache.get(key);
                return data == null ? null : Map.copyOf(data);
            }
        }

        @Override
        public boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds) {
            synchronized (cache) {
                if (cache.contains(key)) return false;
                cache.put(key, Math.max(1L, ttlSeconds), Map.copyOf(value));
                return true;
            }
        }

        @Override
        public boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttlSeconds) {
            synchronized (cache) {
                var current = cache.get(key);
                if (current == null || !current.equals(expected)) return false;
                cache.put(key, Math.max(1L, ttlSeconds), Map.copyOf(next));
                return true;
            }
        }

        @Override
        public boolean remove(String key, Map<String, String> expected) {
            synchronized (cache) {
                var current = cache.get(key);
                if (current == null || !current.equals(expected)) return false;
                cache.remove(key);
                return true;
            }
        }
    }

    record State(String id, String phone, String salt, String hash, long expiresAt, int maxAttempts) {
        @Override
        public String toString() {
            return "PhoneOtp.State[id=" + id + "]";
        }
    }

    enum Result { SUCCESS, INVALID, LOCKED, EXPIRED }

    record QuotaPolicy(int cooldownSeconds, int maxPerPhoneHour, int maxPerPhoneDay,
                       int maxPerSourceWindow, int sourceWindowSeconds, int maxPerSourceDay) {
        static QuotaPolicy from(CnSettings sms) {
            return from(sms, 60, 3600);
        }

        static QuotaPolicy from(CnSettings sms, int defaultMaxPerIp, int defaultIpWindowSeconds) {
            int cooldown = sms.integer("sendCooldownSeconds", 60, 1, 600);
            int phoneHour = sms.integer("maxSendsPerPhoneHour", 5, 1, 100);
            int phoneDay = sms.integer("maxSendsPerPhoneDay", Math.max(10, phoneHour), 1, 200);
            int sourceWindow = sms.integer("maxSendsPerIp", defaultMaxPerIp, 1, 10000);
            int windowSeconds = sms.integer("ipWindowSeconds", defaultIpWindowSeconds, 1, 86400);
            int sourceDay = sms.integer("maxSendsPerIpDay", Math.max(200, sourceWindow), 1, 50000);
            return new QuotaPolicy(cooldown, phoneHour, phoneDay, sourceWindow, windowSeconds, sourceDay);
        }
    }

    enum SlotKind { COOLDOWN, PHONE_ROLLING, SOURCE_ROLLING, SOURCE_BUCKET }

    record ReservedSlot(SlotKind kind, String key, String ownerId, String bucketKey, int windowSeconds, long expiresAt) {}

    static final class QuotaReservation {
        private final QuotaStore store;
        private final Clock clock;
        private final List<ReservedSlot> slots;
        private final boolean[] released;

        private QuotaReservation(QuotaStore store, Clock clock, List<ReservedSlot> slots) {
            this.store = store;
            this.clock = clock;
            this.slots = List.copyOf(slots);
            this.released = new boolean[this.slots.size()];
        }

        List<ReservedSlot> slots() {
            return slots;
        }

        synchronized boolean isFullyReleased() {
            for (boolean done : released) {
                if (!done) return false;
            }
            return true;
        }

        boolean release() {
            return release(store);
        }

        synchronized boolean release(QuotaStore targetStore) {
            var effective = targetStore != null ? targetStore : store;
            if (effective == null || slots.isEmpty()) return true;
            long now = clock.instant().getEpochSecond();
            boolean allReleased = true;
            for (int i = slots.size() - 1; i >= 0; i--) {
                if (released[i]) continue;
                if (releaseSlot(effective, slots.get(i), now)) {
                    released[i] = true;
                } else {
                    allReleased = false;
                }
            }
            return allReleased;
        }
    }

    static boolean releaseWithRetry(KeycloakSession session, QuotaReservation reservation) {
        if (reservation == null) return true;
        var factory = session != null ? session.getKeycloakSessionFactory() : null;
        var store = session != null ? quotaStore(session) : null;
        return releaseWithRetry(factory, store, reservation);
    }

    static boolean releaseWithRetry(KeycloakSessionFactory factory, QuotaStore fallbackStore, QuotaReservation reservation) {
        if (reservation == null) return true;
        if (reservation.release(fallbackStore)) return true;
        scheduleAsyncRetry(factory, fallbackStore, reservation, 0);
        return false;
    }

    private static void scheduleAsyncRetry(KeycloakSessionFactory factory, QuotaStore fallbackStore,
                                           QuotaReservation reservation, int attempt) {
        if (attempt >= ASYNC_RETRY_DELAYS_MS.length) {
            LOG.warn("SMS quota release remained incomplete after bounded CAS retries");
            return;
        }
        RELEASE_RETRY_EXECUTOR.schedule(() -> {
            try {
                boolean done;
                if (factory != null) {
                    boolean[] result = { false };
                    KeycloakModelUtils.runJobInTransaction(factory,
                            worker -> result[0] = reservation.release(quotaStore(worker)));
                    done = result[0];
                } else {
                    done = reservation.release(fallbackStore);
                }
                if (!done) {
                    scheduleAsyncRetry(factory, fallbackStore, reservation, attempt + 1);
                }
            } catch (RuntimeException e) {
                LOG.warn("SMS quota async release retry failed");
                scheduleAsyncRetry(factory, fallbackStore, reservation, attempt + 1);
            }
        }, ASYNC_RETRY_DELAYS_MS[attempt], TimeUnit.MILLISECONDS);
    }

    private static boolean releaseSlot(QuotaStore store, ReservedSlot slot, long now) {
        return switch (slot.kind()) {
            case COOLDOWN -> {
                store.remove(slot.key(), Map.of("owner", slot.ownerId(), "until", Long.toString(slot.expiresAt())));
                yield true;
            }
            case PHONE_ROLLING -> releasePhoneRolling(store, slot, now);
            case SOURCE_ROLLING -> releaseSourceRolling(store, slot, now);
            case SOURCE_BUCKET -> releaseSourceBucket(store, slot, now);
        };
    }

    private static void pauseBackoff(int attempt) {
        if (attempt < 16) {
            Thread.onSpinWait();
        } else {
            LockSupport.parkNanos(10_000L * (1L << Math.min(attempt - 16, 4)));
        }
    }

    private static boolean releasePhoneRolling(QuotaStore store, ReservedSlot slot, long now) {
        for (int attempt = 0; attempt < RELEASE_CAS_RETRIES; attempt++) {
            var current = store.get(slot.key());
            if (current == null || !current.containsKey(slot.ownerId())) return true;
            var next = pruneRolling(current, now);
            next.remove(slot.ownerId());
            if (next.isEmpty()) {
                if (store.remove(slot.key(), current)) return true;
            } else {
                long ttl = maxRemaining(next, now, slot.windowSeconds());
                if (store.replace(slot.key(), current, next, ttl)) return true;
            }
            pauseBackoff(attempt);
        }
        return false;
    }

    private static boolean releaseSourceRolling(QuotaStore store, ReservedSlot slot, long now) {
        if (now >= slot.expiresAt()) return true;
        String rollingKey = slot.bucketKey();
        long sentAt = slot.expiresAt() - MAX_SOURCE_WINDOW_SECONDS;
        for (int attempt = 0; attempt < RELEASE_CAS_RETRIES; attempt++) {
            var current = store.get(slot.key());
            if (current == null) return true;
            var next = pruneAndCompactSource(current, now);
            if (next.containsKey(rollingKey)) {
                next.remove(rollingKey);
            } else if (sentAt <= now - ROLLING_COMPACT_AGE_SECONDS) {
                String compactedKey = findBucketKeyForRelease(next, "b:1:" + sentAt);
                if (compactedKey == null || !decrementBucket(next, compactedKey)) return true;
            } else {
                return true;
            }
            if (next.isEmpty()) {
                if (store.remove(slot.key(), current)) return true;
            } else if (store.replace(slot.key(), current, next, sourceMapTtl(next, now))) {
                return true;
            }
            pauseBackoff(attempt);
        }
        return false;
    }

    private static boolean releaseSourceBucket(QuotaStore store, ReservedSlot slot, long now) {
        if (now >= slot.expiresAt()) return true;
        for (int attempt = 0; attempt < RELEASE_CAS_RETRIES; attempt++) {
            var current = store.get(slot.key());
            if (current == null) return true;
            var next = pruneAndCompactSource(current, now);
            String targetKey = findBucketKeyForRelease(next, slot.bucketKey());
            if (targetKey == null || !decrementBucket(next, targetKey)) return true;
            if (next.isEmpty()) {
                if (store.remove(slot.key(), current)) return true;
            } else if (store.replace(slot.key(), current, next, sourceMapTtl(next, now))) {
                return true;
            }
            pauseBackoff(attempt);
        }
        return false;
    }

    private static boolean decrementBucket(Map<String, String> entries, String key) {
        String raw = entries.get(key);
        int count = parseBucketCount(raw);
        if (count <= 0) return false;
        if (count == 1) {
            entries.remove(key);
        } else {
            long maxTs = parseBucketMaxTs(raw);
            entries.put(key, (count - 1) + ":" + maxTs);
        }
        return true;
    }

    private static String findBucketKeyForRelease(Map<String, String> entries, String bucketKey) {
        if (entries.containsKey(bucketKey)) return bucketKey;
        long step = parseBucketStep(bucketKey);
        long start = parseBucketStart(bucketKey);
        if (step <= 0 || start == Long.MIN_VALUE) return null;
        if (step < FINE_BUCKET_SECONDS) {
            String fine = fineBucketKey(start);
            if (entries.containsKey(fine)) return fine;
        }
        if (step < COARSE_BUCKET_SECONDS) {
            String coarse = coarseBucketKey(start);
            if (entries.containsKey(coarse)) return coarse;
        }
        return null;
    }

    sealed interface QuotaResult permits QuotaResult.Admitted, QuotaResult.Denied, QuotaResult.Contended {
        record Admitted(QuotaReservation reservation) implements QuotaResult {}
        record Denied(String limitScope, int retryAfterSeconds) implements QuotaResult {}
        record Contended() implements QuotaResult {}
    }

    private sealed interface AcquireResult permits AcquireResult.Acquired, AcquireResult.Exceeded, AcquireResult.Contended {
        record Acquired(ReservedSlot slot) implements AcquireResult {}
        record Exceeded(int retryAfterSeconds) implements AcquireResult {}
        record Contended() implements AcquireResult {}
    }

    static String normalize(String input) {
        if (input == null || input.length() > 32) return null;
        var match = PHONE.matcher(input.strip());
        return match.matches() ? match.group(1) : null;
    }

    static String code() {
        return String.format(Locale.ROOT, "%06d", Crypto.RANDOM.nextInt(1_000_000));
    }

    State create(String id, String phone, String code, int ttl, int maxAttempts) {
        String salt = Crypto.randomHex(24);
        return new State(id, phone, salt, hash(salt, phone, code), clock.instant().getEpochSecond() + ttl, maxAttempts);
    }

    boolean reserveSend(String realmId, String phone, int seconds) {
        String key = "cn:otp:send:" + Crypto.sha256(realmId + "\n" + phone);
        return quotaStore.putIfAbsent(key, Map.of("owner", Crypto.randomHex(8)), seconds);
    }

    boolean reserveSource(String realmId, String address, int maximum, int windowSeconds) {
        if (address == null || address.isBlank()) return false;
        String key = sourceWindowKey(realmId, address);
        return acquireSourceSlot(key, maximum, windowSeconds, Crypto.randomHex(8)) instanceof AcquireResult.Acquired;
    }

    QuotaResult reserveRate(String key, String limitScope, int maximum, int windowSeconds) {
        var result = acquireSourceSlot(key, maximum, windowSeconds, Crypto.randomHex(8));
        if (result instanceof AcquireResult.Acquired acquired) {
            return new QuotaResult.Admitted(new QuotaReservation(quotaStore, clock, List.of(acquired.slot())));
        }
        if (result instanceof AcquireResult.Exceeded exceeded) {
            return new QuotaResult.Denied(limitScope, exceeded.retryAfterSeconds());
        }
        return new QuotaResult.Contended();
    }

    QuotaResult reserveQuota(String realmId, String phone, String source, QuotaPolicy policy) {
        if (source == null || source.isBlank()) {
            return new QuotaResult.Denied("source_window", policy.sourceWindowSeconds());
        }
        String ownerId = Crypto.randomHex(8);
        long now = clock.instant().getEpochSecond();
        var acquired = new ArrayList<ReservedSlot>(5);
        String phoneHash = Crypto.sha256(realmId + "\n" + phone);

        String cooldownKey = "cn:otp:send:" + phoneHash;
        long cooldownUntil = now + policy.cooldownSeconds();
        var cooldownVal = Map.of("owner", ownerId, "until", Long.toString(cooldownUntil));
        if (!quotaStore.putIfAbsent(cooldownKey, cooldownVal, policy.cooldownSeconds())) {
            var existing = quotaStore.get(cooldownKey);
            if (existing == null) {
                // Key expired between putIfAbsent conflict and get: retry once in place before denying.
                if (!quotaStore.putIfAbsent(cooldownKey, cooldownVal, policy.cooldownSeconds())) {
                    existing = quotaStore.get(cooldownKey);
                } else {
                    existing = null;
                    acquired.add(new ReservedSlot(SlotKind.COOLDOWN, cooldownKey, ownerId, "",
                            policy.cooldownSeconds(), cooldownUntil));
                }
            }
            if (acquired.isEmpty()) {
                long existingUntil = existing == null ? 0L : parseLong(existing.get("until"), 0L);
                int retryAfter = existingUntil > now
                        ? (int) Math.min(Integer.MAX_VALUE, Math.max(1L, existingUntil - now))
                        : policy.cooldownSeconds();
                return new QuotaResult.Denied("phone_cooldown", retryAfter);
            }
        } else {
            acquired.add(new ReservedSlot(SlotKind.COOLDOWN, cooldownKey, ownerId, "",
                    policy.cooldownSeconds(), cooldownUntil));
        }

        // Per-phone hourly and daily caps ALWAYS use exact rolling windows across every hour/day boundary (up to 200).
        var hourResult = acquirePhoneRolling("cn:otp:ph:" + phoneHash, policy.maxPerPhoneHour(), 3600, ownerId);
        if (!(hourResult instanceof AcquireResult.Acquired hourSlot)) {
            releaseWithRetry(null, quotaStore, new QuotaReservation(quotaStore, clock, acquired));
            return hourResult instanceof AcquireResult.Exceeded ex
                    ? new QuotaResult.Denied("phone_hour", ex.retryAfterSeconds())
                    : new QuotaResult.Contended();
        }
        acquired.add(hourSlot.slot());

        var dayResult = acquirePhoneRolling("cn:otp:pd:" + phoneHash, policy.maxPerPhoneDay(), 86400, ownerId);
        if (!(dayResult instanceof AcquireResult.Acquired daySlot)) {
            releaseWithRetry(null, quotaStore, new QuotaReservation(quotaStore, clock, acquired));
            return dayResult instanceof AcquireResult.Exceeded ex
                    ? new QuotaResult.Denied("phone_day", ex.retryAfterSeconds())
                    : new QuotaResult.Contended();
        }
        acquired.add(daySlot.slot());

        String sourceWindowKey = sourceWindowKey(realmId, source);
        var sourceWindowResult = acquireSourceSlot(sourceWindowKey, policy.maxPerSourceWindow(), policy.sourceWindowSeconds(), ownerId);
        if (!(sourceWindowResult instanceof AcquireResult.Acquired sourceWindowSlot)) {
            releaseWithRetry(null, quotaStore, new QuotaReservation(quotaStore, clock, acquired));
            return sourceWindowResult instanceof AcquireResult.Exceeded ex
                    ? new QuotaResult.Denied("source_window", ex.retryAfterSeconds())
                    : new QuotaResult.Contended();
        }
        acquired.add(sourceWindowSlot.slot());

        String sourceDayKey = "cn:otp:sd:" + Crypto.sha256(realmId + "\n" + source);
        var sourceDayResult = acquireSourceSlot(sourceDayKey, policy.maxPerSourceDay(), 86400, ownerId);
        if (!(sourceDayResult instanceof AcquireResult.Acquired sourceDaySlot)) {
            releaseWithRetry(null, quotaStore, new QuotaReservation(quotaStore, clock, acquired));
            return sourceDayResult instanceof AcquireResult.Exceeded ex
                    ? new QuotaResult.Denied("source_day", ex.retryAfterSeconds())
                    : new QuotaResult.Contended();
        }
        acquired.add(sourceDaySlot.slot());

        return new QuotaResult.Admitted(new QuotaReservation(quotaStore, clock, acquired));
    }

    private AcquireResult acquirePhoneRolling(String key, int maximum, int windowSeconds, String ownerId) {
        long now = clock.instant().getEpochSecond();
        long expiresAt = now + windowSeconds;
        for (int attempt = 0; attempt < ACQUIRE_CAS_RETRIES; attempt++) {
            var current = quotaStore.get(key);
            if (current == null) {
                var initial = Map.of(ownerId, Long.toString(expiresAt));
                if (quotaStore.putIfAbsent(key, initial, windowSeconds)) {
                    return new AcquireResult.Acquired(
                            new ReservedSlot(SlotKind.PHONE_ROLLING, key, ownerId, "", windowSeconds, expiresAt));
                }
                pauseBackoff(attempt);
                continue;
            }
            var next = pruneRolling(current, now);
            if (next.size() >= maximum) {
                long minExp = Long.MAX_VALUE;
                for (String rawExp : next.values()) {
                    long exp = parseLong(rawExp, Long.MAX_VALUE);
                    if (exp > now && exp < minExp) minExp = exp;
                }
                int retryAfter = minExp == Long.MAX_VALUE
                        ? windowSeconds
                        : (int) Math.clamp(minExp - now, 1L, windowSeconds);
                return new AcquireResult.Exceeded(retryAfter);
            }
            next.put(ownerId, Long.toString(expiresAt));
            long ttl = maxRemaining(next, now, windowSeconds);
            if (quotaStore.replace(key, current, next, ttl)) {
                return new AcquireResult.Acquired(
                        new ReservedSlot(SlotKind.PHONE_ROLLING, key, ownerId, "", windowSeconds, expiresAt));
            }
            pauseBackoff(attempt);
        }
        return new AcquireResult.Contended();
    }

    private AcquireResult acquireSourceSlot(String key, int maximum, int windowSeconds, String ownerId) {
        long now = clock.instant().getEpochSecond();
        int step = sourceBucketStep(windowSeconds);
        long bStart = (now / step) * step;
        String bucketKey = bucketKey(step, bStart);
        String rollingKey = "r:" + ownerId;
        long expiry = now + MAX_SOURCE_WINDOW_SECONDS;
        for (int attempt = 0; attempt < ACQUIRE_CAS_RETRIES; attempt++) {
            var current = quotaStore.get(key);
            if (current == null) {
                if (maximum <= EXACT_SOURCE_LIMIT) {
                    var initial = Map.of(rollingKey, Long.toString(now));
                    if (quotaStore.putIfAbsent(key, initial, MAX_SOURCE_WINDOW_SECONDS)) {
                        return new AcquireResult.Acquired(
                                new ReservedSlot(SlotKind.SOURCE_ROLLING, key, ownerId, rollingKey, windowSeconds, expiry));
                    }
                } else {
                    var initial = Map.of(bucketKey, "1:" + now);
                    if (quotaStore.putIfAbsent(key, initial, MAX_SOURCE_WINDOW_SECONDS)) {
                        return new AcquireResult.Acquired(
                                new ReservedSlot(SlotKind.SOURCE_BUCKET, key, ownerId, bucketKey, windowSeconds, expiry));
                    }
                }
                pauseBackoff(attempt);
                continue;
            }
            var next = pruneAndCompactSource(current, now);
            long myCutoff = now - windowSeconds;
            int active = 0;
            int rollingCount = 0;
            long earliestTs = Long.MAX_VALUE;
            for (var entry : next.entrySet()) {
                String k = entry.getKey();
                if (k.startsWith("r:")) {
                    rollingCount++;
                    long sentAt = parseLong(entry.getValue(), Long.MIN_VALUE);
                    if (sentAt > myCutoff) {
                        active++;
                        if (sentAt < earliestTs) earliestTs = sentAt;
                    }
                } else if (k.startsWith("b:")) {
                    long maxTs = parseBucketMaxTs(entry.getValue());
                    if (maxTs > myCutoff) {
                        active += parseBucketCount(entry.getValue());
                        if (maxTs < earliestTs) earliestTs = maxTs;
                    }
                }
            }
            if (active >= maximum) {
                int retryAfter = earliestTs == Long.MAX_VALUE
                        ? windowSeconds
                        : (int) Math.clamp((earliestTs + windowSeconds) - now, 1L, windowSeconds);
                return new AcquireResult.Exceeded(retryAfter);
            }
            boolean useRolling = maximum <= EXACT_SOURCE_LIMIT;
            if (useRolling && rollingCount >= EXACT_SOURCE_LIMIT) {
                if (!evictOldestExpiredRolling(next, now, myCutoff)) {
                    useRolling = false;
                }
            }
            if (useRolling) {
                next.put(rollingKey, Long.toString(now));
            } else {
                addBucketCount(next, bucketKey, 1, now);
            }
            long ttl = sourceMapTtl(next, now);
            if (quotaStore.replace(key, current, next, ttl)) {
                return new AcquireResult.Acquired(useRolling
                        ? new ReservedSlot(SlotKind.SOURCE_ROLLING, key, ownerId, rollingKey, windowSeconds, expiry)
                        : new ReservedSlot(SlotKind.SOURCE_BUCKET, key, ownerId, bucketKey, windowSeconds, expiry));
            }
            pauseBackoff(attempt);
        }
        return new AcquireResult.Contended();
    }

    private static int sourceBucketStep(int windowSeconds) {
        if (windowSeconds < SHORT_WINDOW_THRESHOLD_SECONDS) return 1;
        if (windowSeconds < MAX_SOURCE_WINDOW_SECONDS) return FINE_BUCKET_SECONDS;
        return COARSE_BUCKET_SECONDS;
    }

    private static Map<String, String> pruneRolling(Map<String, String> source, long now) {
        var active = new HashMap<String, String>(source.size() + 1);
        source.forEach((id, exp) -> {
            if (parseLong(exp, Long.MIN_VALUE) > now) active.put(id, exp);
        });
        return active;
    }

    private static long maxRemaining(Map<String, String> entries, long now, int fallbackSeconds) {
        long maxExp = now + 1L;
        for (String exp : entries.values()) {
            long value = parseLong(exp, Long.MIN_VALUE);
            if (value > maxExp) maxExp = value;
        }
        return Math.max(1L, Math.min(maxExp - now, Math.max(1L, fallbackSeconds)));
    }

    /**
     * Retains full 24h source history regardless of any caller's shorter window.
     * Exact rolling entries ('r:', capped at 64) stay individual timestamps until expired after 24h, or until
     * a low-volume admission explicitly evicts the single oldest entry that is both past the caller's window and
     * older than 10 minutes (far beyond HTTP timeout), preventing staggered sends from merging prematurely.
     * Bucket entries ('b:') store actual max send timestamp ('count:maxTs') and compact strictly after their
     * enclosing bucket leaves shorter windows (1s -> 60s -> 3600s), keeping total map size strictly O(1).
     */
    private static Map<String, String> pruneAndCompactSource(Map<String, String> source, long now) {
        long dayCutoff = now - MAX_SOURCE_WINDOW_SECONDS;
        long shortCutoff = now - SHORT_WINDOW_THRESHOLD_SECONDS;
        long hourCutoff = now - COARSE_BUCKET_SECONDS;
        var active = new HashMap<String, String>(source.size() + 2);
        for (var entry : source.entrySet()) {
            String k = entry.getKey();
            String v = entry.getValue();
            if (k.startsWith("r:")) {
                if (parseLong(v, Long.MIN_VALUE) > dayCutoff) active.put(k, v);
            } else if (k.startsWith("b:")) {
                long step = parseBucketStep(k);
                long start = parseBucketStart(k);
                int count = parseBucketCount(v);
                long maxTs = parseBucketMaxTs(v);
                if (step <= 0 || start == Long.MIN_VALUE || count <= 0 || maxTs <= dayCutoff) continue;
                if (step < COARSE_BUCKET_SECONDS && coarseBucketEnd(start) <= hourCutoff) {
                    addBucketCount(active, coarseBucketKey(start), count, maxTs);
                } else if (step < FINE_BUCKET_SECONDS && fineBucketEnd(start) <= shortCutoff) {
                    addBucketCount(active, fineBucketKey(start), count, maxTs);
                } else {
                    addBucketCount(active, k, count, maxTs);
                }
            }
        }
        return active;
    }

    private static boolean evictOldestExpiredRolling(Map<String, String> entries, long now, long callerCutoff) {
        long maxEvictTs = Math.min(callerCutoff, now - ROLLING_COMPACT_AGE_SECONDS);
        String oldestKey = null;
        long oldestTs = Long.MAX_VALUE;
        for (var entry : entries.entrySet()) {
            String k = entry.getKey();
            if (!k.startsWith("r:")) continue;
            long sentAt = parseLong(entry.getValue(), Long.MIN_VALUE);
            if (sentAt != Long.MIN_VALUE && sentAt <= maxEvictTs && sentAt < oldestTs) {
                oldestTs = sentAt;
                oldestKey = k;
            }
        }
        if (oldestKey == null) return false;
        entries.remove(oldestKey);
        long hourCutoff = now - COARSE_BUCKET_SECONDS;
        String targetBucket = coarseBucketEnd(oldestTs) <= hourCutoff
                ? coarseBucketKey(oldestTs)
                : fineBucketKey(oldestTs);
        addBucketCount(entries, targetBucket, 1, oldestTs);
        return true;
    }

    private static String bucketKey(int step, long start) {
        return "b:" + step + ":" + start;
    }

    private static long fineBucketEnd(long ts) {
        return ((ts / FINE_BUCKET_SECONDS) * FINE_BUCKET_SECONDS) + FINE_BUCKET_SECONDS - 1L;
    }

    private static long coarseBucketEnd(long ts) {
        return ((ts / COARSE_BUCKET_SECONDS) * COARSE_BUCKET_SECONDS) + COARSE_BUCKET_SECONDS - 1L;
    }

    private static String fineBucketKey(long ts) {
        return bucketKey(FINE_BUCKET_SECONDS, (ts / FINE_BUCKET_SECONDS) * FINE_BUCKET_SECONDS);
    }

    private static String coarseBucketKey(long ts) {
        return bucketKey(COARSE_BUCKET_SECONDS, (ts / COARSE_BUCKET_SECONDS) * COARSE_BUCKET_SECONDS);
    }

    private static void addBucketCount(Map<String, String> target, String key, int delta, long ts) {
        String existing = target.get(key);
        int count = parseBucketCount(existing) + delta;
        long maxTs = Math.max(parseBucketMaxTs(existing), ts);
        target.put(key, count + ":" + maxTs);
    }

    private static long sourceMapTtl(Map<String, String> entries, long now) {
        long maxExpiry = now + 1L;
        for (var entry : entries.entrySet()) {
            String k = entry.getKey();
            long candidate = Long.MIN_VALUE;
            if (k.startsWith("r:")) {
                long sentAt = parseLong(entry.getValue(), Long.MIN_VALUE);
                if (sentAt != Long.MIN_VALUE) candidate = sentAt + MAX_SOURCE_WINDOW_SECONDS;
            } else if (k.startsWith("b:")) {
                long maxTs = parseBucketMaxTs(entry.getValue());
                if (maxTs != Long.MIN_VALUE) candidate = maxTs + MAX_SOURCE_WINDOW_SECONDS;
            }
            if (candidate > maxExpiry) maxExpiry = candidate;
        }
        return Math.max(1L, maxExpiry - now);
    }

    private static long parseBucketStep(String key) {
        int first = key.indexOf(':');
        int last = key.lastIndexOf(':');
        if (first < 0 || last <= first + 1) return -1L;
        return parseLong(key.substring(first + 1, last), -1L);
    }

    private static long parseBucketStart(String key) {
        int last = key.lastIndexOf(':');
        if (last <= 2 || last + 1 >= key.length()) return Long.MIN_VALUE;
        return parseLong(key.substring(last + 1), Long.MIN_VALUE);
    }

    private static int parseBucketCount(String value) {
        if (value == null) return 0;
        int sep = value.indexOf(':');
        if (sep <= 0) return 0;
        return parsePositiveInt(value.substring(0, sep), 0);
    }

    private static long parseBucketMaxTs(String value) {
        if (value == null) return Long.MIN_VALUE;
        int sep = value.indexOf(':');
        if (sep <= 0 || sep + 1 >= value.length()) return Long.MIN_VALUE;
        return parseLong(value.substring(sep + 1), Long.MIN_VALUE);
    }

    private static long parseLong(String value, long fallback) {
        if (value == null) return fallback;
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int parsePositiveInt(String value, int fallback) {
        if (value == null) return fallback;
        try {
            int parsed = Integer.parseInt(value);
            return parsed > 0 ? parsed : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String sourceWindowKey(String realmId, String address) {
        return "cn:otp:sw:" + Crypto.sha256(realmId + "\n" + address);
    }

    Result verify(State state, String phone, String submitted) {
        return verify(state, phone, submitted, true);
    }

    Result verify(State state, String phone, String submitted, boolean consumeSuccess) {
        long remaining = state.expiresAt() - clock.instant().getEpochSecond();
        if (remaining <= 0) return Result.EXPIRED;
        if (!state.phone().equals(phone)) return Result.INVALID;
        String key = "cn:otp:" + state.id();
        if (cache.contains(key + ":used")) return Result.LOCKED;
        // Slot reservation is atomic even when the same browser form is submitted through two nodes.
        for (int slot = 1; slot <= state.maxAttempts(); slot++) {
            if (!cache.putIfAbsent(key + ":try:" + slot, remaining + 1)) continue;
            if (submitted != null && CODE.matcher(submitted).matches()
                    && Crypto.equal(state.hash(), hash(state.salt(), phone, submitted))) {
                if (!consumeSuccess) {
                    cache.remove(key + ":try:" + slot);
                    return Result.SUCCESS;
                }
                return cache.putIfAbsent(key + ":used", remaining + 1) ? Result.SUCCESS : Result.LOCKED;
            }
            return slot == state.maxAttempts() ? Result.LOCKED : Result.INVALID;
        }
        return Result.LOCKED;
    }

    void invalidate(State state) {
        long remaining = state.expiresAt() - clock.instant().getEpochSecond();
        if (remaining > 0) cache.putIfAbsent("cn:otp:" + state.id() + ":used", remaining + 1);
    }

    void invalidateImmediate(QuotaStore store, State state) {
        long remaining = state.expiresAt() - clock.instant().getEpochSecond();
        if (remaining <= 0) return;
        if (store != null) {
            store.putIfAbsent("cn:otp:" + state.id() + ":used", Map.of(), remaining + 1);
        } else {
            cache.putIfAbsent("cn:otp:" + state.id() + ":used", remaining + 1);
        }
    }

    /** Atomically publishes the latest OTP for a shared key via CAS and invalidates any replaced OTP. */
    boolean publishLatest(QuotaStore store, String key, Map<String, String> encoded, long ttlSeconds) {
        var next = Map.copyOf(encoded);
        for (int attempt = 0; attempt < ACQUIRE_CAS_RETRIES; attempt++) {
            var previous = store.get(key);
            if (previous == null) {
                if (store.putIfAbsent(key, next, ttlSeconds)) return true;
            } else if (store.replace(key, previous, next, ttlSeconds)) {
                invalidateImmediate(store, decode(previous));
                return true;
            }
            pauseBackoff(attempt);
        }
        return false;
    }

    static Map<String, String> encode(State state) {
        return Map.of("id", state.id(), "phone", state.phone(), "salt", state.salt(),
                "hash", state.hash(), "expiresAt", Long.toString(state.expiresAt()),
                "maxAttempts", Integer.toString(state.maxAttempts()));
    }

    static State decode(Map<String, String> data) {
        return new State(data.get("id"), data.get("phone"), data.get("salt"), data.get("hash"),
                Long.parseLong(data.get("expiresAt")), Integer.parseInt(data.get("maxAttempts")));
    }

    private static String hash(String salt, String phone, String code) {
        return Crypto.sha256(salt + ":" + phone + ":" + code);
    }
}
