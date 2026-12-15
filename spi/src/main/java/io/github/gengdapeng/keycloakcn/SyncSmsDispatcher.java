package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Bounds concurrent synchronous outbound SMS HTTP calls to protect Keycloak HTTP worker threads. */
final class SyncSmsDispatcher {
    private static final int DEFAULT_MAX_CONCURRENCY = 32;
    private static final int MIN_CONCURRENCY = 4;
    private static final int MAX_CONCURRENCY = 256;
    private static final long DEFAULT_ACQUIRE_TIMEOUT_MS = 500L;

    private static volatile SyncSmsDispatcher active = new SyncSmsDispatcher(
            resolveMaxConcurrency(System.getProperty("kc.cn.sms.syncMaxConcurrency"),
                    System.getenv("KC_CN_SMS_SYNC_MAX_CONCURRENCY")),
            DEFAULT_ACQUIRE_TIMEOUT_MS);

    private final Semaphore capacity;
    private final long acquireTimeoutMs;

    SyncSmsDispatcher(int maxConcurrency, long acquireTimeoutMs) {
        if (maxConcurrency < 1) throw new IllegalArgumentException("maxConcurrency must be positive");
        if (acquireTimeoutMs < 0) throw new IllegalArgumentException("acquireTimeoutMs must be non-negative");
        this.capacity = new Semaphore(maxConcurrency);
        this.acquireTimeoutMs = acquireTimeoutMs;
    }

    static int resolveMaxConcurrency(String propertyValue, String envValue) {
        String raw = propertyValue != null && !propertyValue.isBlank() ? propertyValue : envValue;
        if (raw == null || raw.isBlank()) return DEFAULT_MAX_CONCURRENCY;
        try {
            return Math.clamp(Integer.parseInt(raw.strip()), MIN_CONCURRENCY, MAX_CONCURRENCY);
        } catch (NumberFormatException e) {
            return DEFAULT_MAX_CONCURRENCY;
        }
    }

    static void send(SmsSender sender, SmsSender.Message message) throws IOException {
        active.dispatch(sender, message);
    }

    void dispatch(SmsSender sender, SmsSender.Message message) throws IOException {
        boolean acquired;
        try {
            acquired = capacity.tryAcquire(acquireTimeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT,
                    "Interrupted while waiting for SMS dispatch capacity", e);
        }
        if (!acquired) {
            throw new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT,
                    "SMS dispatch concurrency saturated");
        }
        try {
            sender.send(message);
        } finally {
            capacity.release();
        }
    }

    static SyncSmsDispatcher swapForTest(SyncSmsDispatcher replacement) {
        SyncSmsDispatcher previous = active;
        active = replacement;
        return previous;
    }
}
