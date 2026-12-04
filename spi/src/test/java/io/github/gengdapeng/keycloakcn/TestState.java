package io.github.gengdapeng.keycloakcn;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.keycloak.models.SingleUseObjectProvider;

final class TestState implements SingleUseObjectProvider, PhoneOtp.QuotaStore {
    private final Clock clock;
    private final Map<String, Long> slotExpiry = new ConcurrentHashMap<>();
    private final Map<String, Map<String, String>> entries = new ConcurrentHashMap<>();
    TestState() { this(Clock.systemUTC()); }
    TestState(Clock clock) { this.clock = clock; }
    @Override public Clock clock() { return clock; }
    @Override public synchronized void put(String key, long seconds, Map<String, String> value) {
        entries.put(key, Map.copyOf(value));
        slotExpiry.put(key, clock.instant().getEpochSecond() + seconds);
    }
    @Override public synchronized Map<String, String> get(String key) {
        purgeIfExpired(key);
        return entries.get(key);
    }
    @Override public synchronized Map<String, String> remove(String key) {
        purgeIfExpired(key);
        slotExpiry.remove(key);
        return entries.remove(key);
    }
    @Override public synchronized boolean replace(String key, Map<String, String> value) {
        purgeIfExpired(key);
        return entries.replace(key, Map.copyOf(value)) != null;
    }
    @Override public synchronized boolean putIfAbsent(String key, long seconds) {
        return putIfAbsent(key, Map.of(), seconds);
    }
    @Override public synchronized boolean putIfAbsent(String key, Map<String, String> value, long ttlSeconds) {
        purgeIfExpired(key);
        if (entries.putIfAbsent(key, Map.copyOf(value)) != null) return false;
        slotExpiry.put(key, clock.instant().getEpochSecond() + ttlSeconds);
        return true;
    }
    @Override public synchronized boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttlSeconds) {
        purgeIfExpired(key);
        var current = entries.get(key);
        if (current == null || !current.equals(expected)) return false;
        entries.put(key, Map.copyOf(next));
        slotExpiry.put(key, clock.instant().getEpochSecond() + ttlSeconds);
        return true;
    }
    @Override public synchronized boolean remove(String key, Map<String, String> expected) {
        purgeIfExpired(key);
        var current = entries.get(key);
        if (current == null || !current.equals(expected)) return false;
        entries.remove(key);
        slotExpiry.remove(key);
        return true;
    }
    @Override public synchronized boolean contains(String key) {
        purgeIfExpired(key);
        return entries.containsKey(key);
    }
    private void purgeIfExpired(String key) {
        long now = clock.instant().getEpochSecond();
        if (slotExpiry.getOrDefault(key, Long.MAX_VALUE) <= now) {
            entries.remove(key);
            slotExpiry.remove(key);
        }
    }
    @Override public void close() {}

    static final class Time extends Clock {
        private Instant instant = Instant.parse("2026-01-02T03:04:05Z");
        void advance(long seconds) { instant = instant.plusSeconds(seconds); }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant, zone); }
        @Override public Instant instant() { return instant; }
    }
}
