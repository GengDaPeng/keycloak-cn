package io.github.gengdapeng.keycloakcn;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.keycloak.models.SingleUseObjectProvider;

final class TestState implements SingleUseObjectProvider {
    private final Clock clock;
    private final Map<String, Long> slotExpiry = new ConcurrentHashMap<>();
    private final Map<String, Map<String, String>> entries = new ConcurrentHashMap<>();
    TestState() { this(Clock.systemUTC()); }
    TestState(Clock clock) { this.clock = clock; }
    @Override public void put(String key, long seconds, Map<String, String> value) { entries.put(key, value); }
    @Override public Map<String, String> get(String key) { return entries.get(key); }
    @Override public Map<String, String> remove(String key) { return entries.remove(key); }
    @Override public boolean replace(String key, Map<String, String> value) { return entries.replace(key, value) != null; }
    @Override public synchronized boolean putIfAbsent(String key, long seconds) {
        long now = clock.instant().getEpochSecond();
        if (slotExpiry.getOrDefault(key, Long.MAX_VALUE) <= now) entries.remove(key);
        if (entries.putIfAbsent(key, Map.of()) != null) return false;
        slotExpiry.put(key, now + seconds);
        return true;
    }
    @Override public boolean contains(String key) { return entries.containsKey(key); }
    @Override public void close() {}

    static final class Time extends Clock {
        private Instant instant = Instant.parse("2026-01-02T03:04:05Z");
        void advance(long seconds) { instant = instant.plusSeconds(seconds); }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant, zone); }
        @Override public Instant instant() { return instant; }
    }
}
