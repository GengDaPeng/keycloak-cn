package io.github.gengdapeng.keycloakcn;

import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import org.infinispan.Cache;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.sessions.infinispan.entities.SingleUseObjectValueEntity;

final class PhoneOtp {
    private static final Pattern PHONE = Pattern.compile("(?:\\+86)?(1[3-9][0-9]{9})");
    private static final Pattern CODE = Pattern.compile("[0-9]{6}");
    private static final int CAS_RETRIES = 32;
    private static final int EXACT_SOURCE_LIMIT = 64;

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
        if (session != null) {
            try {
                var provider = session.getProvider(InfinispanConnectionProvider.class);
                if (provider != null) {
                    Cache<String, SingleUseObjectValueEntity> raw = provider.getCache(InfinispanConnectionProvider.ACTION_TOKEN_CACHE);
                    if (raw != null) return new InfinispanQuotaStore(raw);
                }
            } catch (RuntimeException ignored) {
                // Fall back to test/custom SingleUseObjectProvider in unit test environments.
            }
            return quotaStore(session.singleUseObjects());
        }
        return null;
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
        public synchronized Map<String, String> get(String key) {
            var data = cache.get(key);
            return data == null ? null : Map.copyOf(data);
        }

        @Override
        public synchronized boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds) {
            if (cache.contains(key)) return false;
            cache.put(key, Math.max(1L, ttlSeconds), Map.copyOf(value));
            return true;
        }

        @Override
        public synchronized boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttlSeconds) {
            var current = cache.get(key);
            if (current == null || !current.equals(expected)) return false;
            cache.put(key, Math.max(1L, ttlSeconds), Map.copyOf(next));
            return true;
        }

        @Override
        public synchronized boolean remove(String key, Map<String, String> expected) {
            var current = cache.get(key);
            if (current == null || !current.equals(expected)) return false;
            cache.remove(key);
            return true;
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

    enum SlotKind { COOLDOWN, ROLLING_SET, BUCKET_COUNTER }

    record ReservedSlot(SlotKind kind, String key, String ownerId, String bucketKey, int windowSeconds, long expiresAt) {}

    static final class QuotaReservation {
        private final QuotaStore store;
        private final Clock clock;
        private final List<ReservedSlot> slots;
        private boolean released;

        private QuotaReservation(QuotaStore store, Clock clock, List<ReservedSlot> slots) {
            this.store = store;
            this.clock = clock;
            this.slots = List.copyOf(slots);
        }

        List<ReservedSlot> slots() {
            return slots;
        }

        void release() {
            if (released) return;
            released = true;
            releaseSlots(store, clock, slots);
        }
    }

    static void releaseSlots(QuotaStore store, Clock clock, List<ReservedSlot> slots) {
        if (store == null || slots == null || slots.isEmpty()) return;
        long now = clock.instant().getEpochSecond();
        for (int i = slots.size() - 1; i >= 0; i--) {
            var slot = slots.get(i);
            switch (slot.kind()) {
                case COOLDOWN -> store.remove(slot.key(), Map.of("owner", slot.ownerId()));
                case ROLLING_SET -> releaseRollingEntry(store, slot, now);
                case BUCKET_COUNTER -> releaseBucketCounter(store, slot, now);
            }
        }
    }

    private static void releaseRollingEntry(QuotaStore store, ReservedSlot slot, long now) {
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = store.get(slot.key());
            if (current == null || !current.containsKey(slot.ownerId())) return;
            var next = pruneRolling(current, now);
            next.remove(slot.ownerId());
            if (next.isEmpty()) {
                if (store.remove(slot.key(), current)) return;
            } else {
                long ttl = maxRemaining(next, now, slot.windowSeconds());
                if (store.replace(slot.key(), current, next, ttl)) return;
            }
        }
    }

    private static void releaseBucketCounter(QuotaStore store, ReservedSlot slot, long now) {
        if (now >= slot.expiresAt()) return;
        String refundGuard = "cn:otp:refund:" + slot.key() + ":" + slot.ownerId();
        if (!store.putIfAbsent(refundGuard, Map.of("v", "1"), Math.max(1L, slot.expiresAt() - now + 60L))) {
            return;
        }
        int step = bucketStep(slot.windowSeconds());
        long minBucket = minActiveBucket(now, slot.windowSeconds(), step);
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = store.get(slot.key());
            if (current == null) return;
            String raw = current.get(slot.bucketKey());
            if (raw == null) return;
            int count;
            try { count = Integer.parseInt(raw); } catch (NumberFormatException e) { return; }
            if (count <= 0) return;
            var next = pruneBuckets(current, minBucket);
            if (!next.containsKey(slot.bucketKey())) return;
            if (count == 1) next.remove(slot.bucketKey());
            else next.put(slot.bucketKey(), Integer.toString(count - 1));
            if (next.isEmpty()) {
                if (store.remove(slot.key(), current)) return;
            } else if (store.replace(slot.key(), current, next, slot.windowSeconds())) {
                return;
            }
        }
    }

    sealed interface QuotaResult permits QuotaResult.Admitted, QuotaResult.Denied {
        record Admitted(QuotaReservation reservation) implements QuotaResult {}
        record Denied(String limitScope, int retryAfterSeconds) implements QuotaResult {}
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
        String ownerId = Crypto.randomHex(8);
        return (maximum <= EXACT_SOURCE_LIMIT
                ? acquireRollingSet(key, maximum, windowSeconds, ownerId)
                : acquireBucketCounter(key, maximum, windowSeconds, ownerId)) != null;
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
        if (!quotaStore.putIfAbsent(cooldownKey, Map.of("owner", ownerId), policy.cooldownSeconds())) {
            return new QuotaResult.Denied("phone_cooldown", policy.cooldownSeconds());
        }
        acquired.add(new ReservedSlot(SlotKind.COOLDOWN, cooldownKey, ownerId, "",
                policy.cooldownSeconds(), now + policy.cooldownSeconds()));

        // Per-phone hourly and daily caps ALWAYS use exact rolling windows across every hour/day boundary (up to 200).
        var hourSlot = acquireRollingSet("cn:otp:ph:" + phoneHash, policy.maxPerPhoneHour(), 3600, ownerId);
        if (hourSlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("phone_hour", 3600);
        }
        acquired.add(hourSlot);

        var daySlot = acquireRollingSet("cn:otp:pd:" + phoneHash, policy.maxPerPhoneDay(), 86400, ownerId);
        if (daySlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("phone_day", 86400);
        }
        acquired.add(daySlot);

        String sourceWindowKey = sourceWindowKey(realmId, source);
        var sourceWindowSlot = policy.maxPerSourceWindow() <= EXACT_SOURCE_LIMIT
                ? acquireRollingSet(sourceWindowKey, policy.maxPerSourceWindow(), policy.sourceWindowSeconds(), ownerId)
                : acquireBucketCounter(sourceWindowKey, policy.maxPerSourceWindow(), policy.sourceWindowSeconds(), ownerId);
        if (sourceWindowSlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("source_window", policy.sourceWindowSeconds());
        }
        acquired.add(sourceWindowSlot);

        String sourceDayKey = "cn:otp:sd:" + Crypto.sha256(realmId + "\n" + source);
        var sourceDaySlot = policy.maxPerSourceDay() <= EXACT_SOURCE_LIMIT
                ? acquireRollingSet(sourceDayKey, policy.maxPerSourceDay(), 86400, ownerId)
                : acquireBucketCounter(sourceDayKey, policy.maxPerSourceDay(), 86400, ownerId);
        if (sourceDaySlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("source_day", 86400);
        }
        acquired.add(sourceDaySlot);

        return new QuotaResult.Admitted(new QuotaReservation(quotaStore, clock, acquired));
    }

    private ReservedSlot acquireRollingSet(String key, int maximum, int windowSeconds, String ownerId) {
        long now = clock.instant().getEpochSecond();
        long expiresAt = now + windowSeconds;
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = quotaStore.get(key);
            if (current == null) {
                var initial = Map.of(ownerId, Long.toString(expiresAt));
                if (quotaStore.putIfAbsent(key, initial, windowSeconds)) {
                    return new ReservedSlot(SlotKind.ROLLING_SET, key, ownerId, "", windowSeconds, expiresAt);
                }
                continue;
            }
            var next = pruneRolling(current, now);
            if (next.size() >= maximum) return null;
            next.put(ownerId, Long.toString(expiresAt));
            long ttl = maxRemaining(next, now, windowSeconds);
            if (quotaStore.replace(key, current, next, ttl)) {
                return new ReservedSlot(SlotKind.ROLLING_SET, key, ownerId, "", windowSeconds, expiresAt);
            }
        }
        return null;
    }

    private ReservedSlot acquireBucketCounter(String key, int maximum, int windowSeconds, String ownerId) {
        long now = clock.instant().getEpochSecond();
        int step = bucketStep(windowSeconds);
        long bucket = now / step;
        String bucketKey = Long.toString(bucket);
        long minBucket = minActiveBucket(now, windowSeconds, step);
        long expiresAt = (bucket + 1L) * step + windowSeconds;
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = quotaStore.get(key);
            if (current == null) {
                if (quotaStore.putIfAbsent(key, Map.of(bucketKey, "1"), windowSeconds)) {
                    return new ReservedSlot(SlotKind.BUCKET_COUNTER, key, ownerId, bucketKey, windowSeconds, expiresAt);
                }
                continue;
            }
            var next = pruneBuckets(current, minBucket);
            int total = 0;
            for (String value : next.values()) {
                try { total += Integer.parseInt(value); } catch (NumberFormatException ignored) {}
            }
            if (total >= maximum) return null;
            int count = 0;
            String existing = next.get(bucketKey);
            if (existing != null) {
                try { count = Integer.parseInt(existing); } catch (NumberFormatException ignored) {}
            }
            next.put(bucketKey, Integer.toString(count + 1));
            if (quotaStore.replace(key, current, next, windowSeconds)) {
                return new ReservedSlot(SlotKind.BUCKET_COUNTER, key, ownerId, bucketKey, windowSeconds, expiresAt);
            }
        }
        return null;
    }

    private static Map<String, String> pruneRolling(Map<String, String> source, long now) {
        var active = new HashMap<String, String>(source.size() + 1);
        source.forEach((id, exp) -> {
            try {
                if (Long.parseLong(exp) > now) active.put(id, exp);
            } catch (NumberFormatException ignored) {}
        });
        return active;
    }

    private static long maxRemaining(Map<String, String> entries, long now, int fallbackSeconds) {
        long maxExp = now + 1L;
        for (String exp : entries.values()) {
            try {
                long value = Long.parseLong(exp);
                if (value > maxExp) maxExp = value;
            } catch (NumberFormatException ignored) {}
        }
        return Math.max(1L, Math.min(maxExp - now, Math.max(1L, fallbackSeconds)));
    }

    private static int bucketStep(int windowSeconds) {
        return Math.max(1, windowSeconds / 24);
    }

    private static long minActiveBucket(long now, int windowSeconds, int step) {
        long cutoff = now - windowSeconds;
        return cutoff <= 0 ? 0L : (cutoff / step) + 1L;
    }

    private static Map<String, String> pruneBuckets(Map<String, String> source, long minBucket) {
        var active = new HashMap<String, String>(source.size() + 1);
        source.forEach((bucketStr, count) -> {
            try {
                if (Long.parseLong(bucketStr) >= minBucket) active.put(bucketStr, count);
            } catch (NumberFormatException ignored) {}
        });
        return active;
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
