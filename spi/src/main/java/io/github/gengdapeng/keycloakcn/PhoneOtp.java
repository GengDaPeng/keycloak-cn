package io.github.gengdapeng.keycloakcn;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.keycloak.models.SingleUseObjectProvider;

final class PhoneOtp {
    private static final Pattern PHONE = Pattern.compile("(?:\\+86)?(1[3-9][0-9]{9})");
    private static final Pattern CODE = Pattern.compile("[0-9]{6}");
    private final SingleUseObjectProvider cache;
    private final Clock clock;

    PhoneOtp(SingleUseObjectProvider cache) {
        this(cache, Clock.systemUTC());
    }

    PhoneOtp(SingleUseObjectProvider cache, Clock clock) {
        this.cache = cache;
        this.clock = clock;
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

    static final class QuotaReservation {
        private final SingleUseObjectProvider cache;
        private final List<String> keys;
        private boolean released;

        private QuotaReservation(SingleUseObjectProvider cache, List<String> keys) {
            this.cache = cache;
            this.keys = List.copyOf(keys);
        }

        List<String> keys() {
            return keys;
        }

        void release() {
            if (released) return;
            released = true;
            for (int i = keys.size() - 1; i >= 0; i--) {
                cache.remove(keys.get(i));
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
        return cache.putIfAbsent("cn:otp:send:" + Crypto.sha256(realmId + "\n" + phone), seconds);
    }

    // Each admitted request holds one distributed slot for its own full rolling window.
    boolean reserveSource(String realmId, String address, int maximum, int windowSeconds) {
        return acquireSlot(sourceSlotPrefix(realmId, address), maximum, windowSeconds) != null;
    }

    QuotaResult reserveQuota(String realmId, String phone, String source, QuotaPolicy policy) {
        if (source == null || source.isBlank()) {
            return new QuotaResult.Denied("source_window", policy.sourceWindowSeconds());
        }
        var acquired = new ArrayList<String>(5);
        String phoneHash = Crypto.sha256(realmId + "\n" + phone);
        String cooldownKey = "cn:otp:send:" + phoneHash;
        if (!cache.putIfAbsent(cooldownKey, policy.cooldownSeconds())) {
            return new QuotaResult.Denied("phone_cooldown", policy.cooldownSeconds());
        }
        acquired.add(cooldownKey);

        String hourSlot = acquireSlot("cn:otp:phone-hour:" + phoneHash + ":", policy.maxPerPhoneHour(), 3600);
        if (hourSlot == null) {
            releaseAll(acquired);
            return new QuotaResult.Denied("phone_hour", 3600);
        }
        acquired.add(hourSlot);

        String daySlot = acquireSlot("cn:otp:phone-day:" + phoneHash + ":", policy.maxPerPhoneDay(), 86400);
        if (daySlot == null) {
            releaseAll(acquired);
            return new QuotaResult.Denied("phone_day", 86400);
        }
        acquired.add(daySlot);

        String sourceWindowSlot = acquireSlot(sourceSlotPrefix(realmId, source), policy.maxPerSourceWindow(), policy.sourceWindowSeconds());
        if (sourceWindowSlot == null) {
            releaseAll(acquired);
            return new QuotaResult.Denied("source_window", policy.sourceWindowSeconds());
        }
        acquired.add(sourceWindowSlot);

        String sourceDaySlot = acquireSlot("cn:otp:source-day:" + Crypto.sha256(realmId + "\n" + source) + ":", policy.maxPerSourceDay(), 86400);
        if (sourceDaySlot == null) {
            releaseAll(acquired);
            return new QuotaResult.Denied("source_day", 86400);
        }
        acquired.add(sourceDaySlot);
        return new QuotaResult.Admitted(new QuotaReservation(cache, acquired));
    }

    private String sourceSlotPrefix(String realmId, String address) {
        if (address == null || address.isBlank()) return null;
        return "cn:otp:source:" + Crypto.sha256(realmId + "\n" + address) + ":";
    }

    private String acquireSlot(String prefix, int maximum, int windowSeconds) {
        if (prefix == null) return null;
        for (int i = 0; i < maximum; i++) {
            String key = prefix + i;
            if (cache.putIfAbsent(key, windowSeconds)) return key;
        }
        return null;
    }

    private void releaseAll(List<String> keys) {
        for (int i = keys.size() - 1; i >= 0; i--) {
            cache.remove(keys.get(i));
        }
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
