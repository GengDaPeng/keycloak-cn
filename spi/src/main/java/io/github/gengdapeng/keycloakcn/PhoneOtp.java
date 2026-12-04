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
    private static final int CAS_RETRIES = 64;
    private static final int EXACT_SOURCE_LIMIT = 64;
    private static final int MAX_SOURCE_WINDOW_SECONDS = 86400;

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
        Object rawProvider;
        try {
            rawProvider = session.getProvider(InfinispanConnectionProvider.class);
        } catch (ClassCastException ignored) {
            // Unit-test RETURNS_DEEP_STUBS returns a generic Provider mock for unstubbed getProvider(Class).
            rawProvider = null;
        }
        if (rawProvider instanceof InfinispanConnectionProvider provider) {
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

        boolean release() {
            boolean allReleased = true;
            long now = clock.instant().getEpochSecond();
            for (int i = slots.size() - 1; i >= 0; i--) {
                if (released[i]) continue;
                if (releaseSlot(store, slots.get(i), now)) {
                    released[i] = true;
                } else {
                    allReleased = false;
                }
            }
            return allReleased;
        }
    }

    static boolean releaseSlots(QuotaStore store, Clock clock, List<ReservedSlot> slots) {
        if (store == null || slots == null || slots.isEmpty()) return true;
        long now = clock.instant().getEpochSecond();
        boolean allReleased = true;
        for (int i = slots.size() - 1; i >= 0; i--) {
            if (!releaseSlot(store, slots.get(i), now)) allReleased = false;
        }
        return allReleased;
    }

    private static boolean releaseSlot(QuotaStore store, ReservedSlot slot, long now) {
        return switch (slot.kind()) {
            case COOLDOWN -> {
                store.remove(slot.key(), Map.of("owner", slot.ownerId()));
                yield true;
            }
            case PHONE_ROLLING -> releasePhoneRolling(store, slot, now);
            case SOURCE_ROLLING -> releaseSourceRolling(store, slot, now);
            case SOURCE_BUCKET -> releaseSourceBucket(store, slot, now);
        };
    }

    private static boolean releasePhoneRolling(QuotaStore store, ReservedSlot slot, long now) {
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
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
        }
        return false;
    }

    private static boolean releaseSourceRolling(QuotaStore store, ReservedSlot slot, long now) {
        String rollingKey = slot.bucketKey();
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = store.get(slot.key());
            if (current == null || !current.containsKey(rollingKey)) return true;
            int retention = Math.min(MAX_SOURCE_WINDOW_SECONDS,
                    Math.max(slot.windowSeconds(), parsePositiveInt(current.get("w"), slot.windowSeconds())));
            var next = pruneSourceEntries(current, now, retention);
            next.remove(rollingKey);
            if (next.isEmpty()) {
                if (store.remove(slot.key(), current)) return true;
            } else {
                next.put("w", Integer.toString(retention));
                if (store.replace(slot.key(), current, next, sourceMapTtl(next, now, retention))) return true;
            }
        }
        return false;
    }

    private static boolean releaseSourceBucket(QuotaStore store, ReservedSlot slot, long now) {
        if (now >= slot.expiresAt()) return true;
        String refundKey = "x:" + slot.ownerId();
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = store.get(slot.key());
            if (current == null || current.containsKey(refundKey)) return true;
            int retention = Math.min(MAX_SOURCE_WINDOW_SECONDS,
                    Math.max(slot.windowSeconds(), parsePositiveInt(current.get("w"), slot.windowSeconds())));
            var next = pruneSourceEntries(current, now, retention);
            int count = parsePositiveInt(next.get(slot.bucketKey()), 0);
            if (count <= 0) return true;
            if (count == 1) next.remove(slot.bucketKey());
            else next.put(slot.bucketKey(), Integer.toString(count - 1));
            // Commit decrement and idempotency refund marker in ONE atomic CAS update.
            next.put(refundKey, Long.toString(slot.expiresAt()));
            next.put("w", Integer.toString(retention));
            if (store.replace(slot.key(), current, next, sourceMapTtl(next, now, retention))) return true;
        }
        return false;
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
        return acquireSourceSlot(key, maximum, windowSeconds, Crypto.randomHex(8)) != null;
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
        var hourSlot = acquirePhoneRolling("cn:otp:ph:" + phoneHash, policy.maxPerPhoneHour(), 3600, ownerId);
        if (hourSlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("phone_hour", 3600);
        }
        acquired.add(hourSlot);

        var daySlot = acquirePhoneRolling("cn:otp:pd:" + phoneHash, policy.maxPerPhoneDay(), 86400, ownerId);
        if (daySlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("phone_day", 86400);
        }
        acquired.add(daySlot);

        String sourceWindowKey = sourceWindowKey(realmId, source);
        var sourceWindowSlot = acquireSourceSlot(sourceWindowKey, policy.maxPerSourceWindow(), policy.sourceWindowSeconds(), ownerId);
        if (sourceWindowSlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("source_window", policy.sourceWindowSeconds());
        }
        acquired.add(sourceWindowSlot);

        String sourceDayKey = "cn:otp:sd:" + Crypto.sha256(realmId + "\n" + source);
        var sourceDaySlot = acquireSourceSlot(sourceDayKey, policy.maxPerSourceDay(), 86400, ownerId);
        if (sourceDaySlot == null) {
            releaseSlots(quotaStore, clock, acquired);
            return new QuotaResult.Denied("source_day", 86400);
        }
        acquired.add(sourceDaySlot);

        return new QuotaResult.Admitted(new QuotaReservation(quotaStore, clock, acquired));
    }

    private ReservedSlot acquirePhoneRolling(String key, int maximum, int windowSeconds, String ownerId) {
        long now = clock.instant().getEpochSecond();
        long expiresAt = now + windowSeconds;
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = quotaStore.get(key);
            if (current == null) {
                var initial = Map.of(ownerId, Long.toString(expiresAt));
                if (quotaStore.putIfAbsent(key, initial, windowSeconds)) {
                    return new ReservedSlot(SlotKind.PHONE_ROLLING, key, ownerId, "", windowSeconds, expiresAt);
                }
                continue;
            }
            var next = pruneRolling(current, now);
            if (next.size() >= maximum) return null;
            next.put(ownerId, Long.toString(expiresAt));
            long ttl = maxRemaining(next, now, windowSeconds);
            if (quotaStore.replace(key, current, next, ttl)) {
                return new ReservedSlot(SlotKind.PHONE_ROLLING, key, ownerId, "", windowSeconds, expiresAt);
            }
        }
        return null;
    }

    private ReservedSlot acquireSourceSlot(String key, int maximum, int windowSeconds, String ownerId) {
        long now = clock.instant().getEpochSecond();
        int step = bucketStep(windowSeconds);
        long bStart = (now / step) * step;
        long bEnd = bStart + step - 1L;
        String bucketKey = "b:" + bStart + ":" + bEnd;
        String rollingKey = "r:" + ownerId;
        long rollingExpiry = now + windowSeconds;
        for (int attempt = 0; attempt < CAS_RETRIES; attempt++) {
            var current = quotaStore.get(key);
            if (current == null) {
                var initial = new HashMap<String, String>(2);
                initial.put("w", Integer.toString(windowSeconds));
                if (maximum <= EXACT_SOURCE_LIMIT) {
                    initial.put(rollingKey, Long.toString(now));
                    if (quotaStore.putIfAbsent(key, initial, windowSeconds)) {
                        return new ReservedSlot(SlotKind.SOURCE_ROLLING, key, ownerId, rollingKey, windowSeconds, rollingExpiry);
                    }
                } else {
                    long bucketExpiry = bEnd + windowSeconds + 1L;
                    initial.put(bucketKey, "1");
                    if (quotaStore.putIfAbsent(key, initial, Math.max(1L, bucketExpiry - now))) {
                        return new ReservedSlot(SlotKind.SOURCE_BUCKET, key, ownerId, bucketKey, windowSeconds, bucketExpiry);
                    }
                }
                continue;
            }
            int retention = Math.min(MAX_SOURCE_WINDOW_SECONDS,
                    Math.max(windowSeconds, parsePositiveInt(current.get("w"), windowSeconds)));
            var next = pruneSourceEntries(current, now, retention);
            long myCutoff = now - windowSeconds;
            int active = 0;
            int rollingCount = 0;
            for (var entry : next.entrySet()) {
                String k = entry.getKey();
                if (k.startsWith("r:")) {
                    rollingCount++;
                    long sentAt = parseLong(entry.getValue(), Long.MIN_VALUE);
                    if (sentAt > myCutoff) active++;
                } else if (k.startsWith("b:")) {
                    long end = parseBucketEnd(k);
                    if (end > myCutoff) active += parsePositiveInt(entry.getValue(), 0);
                }
            }
            if (active >= maximum) return null;
            next.put("w", Integer.toString(retention));
            boolean useRolling = maximum <= EXACT_SOURCE_LIMIT && rollingCount < EXACT_SOURCE_LIMIT;
            if (useRolling) {
                next.put(rollingKey, Long.toString(now));
            } else {
                int existing = parsePositiveInt(next.get(bucketKey), 0);
                next.put(bucketKey, Integer.toString(existing + 1));
            }
            long ttl = sourceMapTtl(next, now, retention);
            if (quotaStore.replace(key, current, next, ttl)) {
                return useRolling
                        ? new ReservedSlot(SlotKind.SOURCE_ROLLING, key, ownerId, rollingKey, windowSeconds, rollingExpiry)
                        : new ReservedSlot(SlotKind.SOURCE_BUCKET, key, ownerId, bucketKey, windowSeconds, bEnd + retention + 1L);
            }
        }
        return null;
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

    private static int bucketStep(int windowSeconds) {
        return Math.max(1, windowSeconds / 24);
    }

    private static Map<String, String> pruneSourceEntries(Map<String, String> source, long now, int retention) {
        long retainCutoff = now - retention;
        var active = new HashMap<String, String>(source.size() + 2);
        source.forEach((k, v) -> {
            if (k.startsWith("r:")) {
                if (parseLong(v, Long.MIN_VALUE) > retainCutoff) active.put(k, v);
            } else if (k.startsWith("b:")) {
                long end = parseBucketEnd(k);
                int count = parsePositiveInt(v, 0);
                if (end > retainCutoff && count > 0) active.put(k, v);
            } else if (k.startsWith("x:")) {
                if (parseLong(v, Long.MIN_VALUE) > now) active.put(k, v);
            }
        });
        return active;
    }

    private static long sourceMapTtl(Map<String, String> entries, long now, int retention) {
        long maxExpiry = now + 1L;
        for (var entry : entries.entrySet()) {
            String k = entry.getKey();
            long candidate = Long.MIN_VALUE;
            if (k.startsWith("r:")) {
                long sentAt = parseLong(entry.getValue(), Long.MIN_VALUE);
                if (sentAt != Long.MIN_VALUE) candidate = sentAt + retention;
            } else if (k.startsWith("b:")) {
                long end = parseBucketEnd(k);
                if (end != Long.MIN_VALUE) candidate = end + retention + 1L;
            } else if (k.startsWith("x:")) {
                candidate = parseLong(entry.getValue(), Long.MIN_VALUE);
            }
            if (candidate > maxExpiry) maxExpiry = candidate;
        }
        return Math.max(1L, maxExpiry - now);
    }

    private static long parseBucketEnd(String key) {
        int last = key.lastIndexOf(':');
        if (last <= 2 || last + 1 >= key.length()) return Long.MIN_VALUE;
        return parseLong(key.substring(last + 1), Long.MIN_VALUE);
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
