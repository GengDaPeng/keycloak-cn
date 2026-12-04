package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import org.jboss.logging.Logger;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.KeycloakModelUtils;

/** Keeps the public response independent of gateway latency and requires a successful delivery receipt. */
final class LoginSmsDelivery {
    private static final Logger LOG = Logger.getLogger(LoginSmsDelivery.class);
    private static final Semaphore CAPACITY = new Semaphore(32);

    static void schedule(KeycloakSession session, String realmId, Map<String, String> execution,
                         SmsSender.Message message, long expiresAt, List<String> quotaKeys) {
        var executor = session.getProvider(ExecutorsProvider.class).getExecutor("cn-login-sms");
        var factory = session.getKeycloakSessionFactory();
        var config = Map.copyOf(execution);
        var keys = quotaKeys == null ? List.<String>of() : List.copyOf(quotaKeys);
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override protected void commitImpl() { enqueue(executor, factory, realmId, config, message, expiresAt, keys); }
            @Override protected void rollbackImpl() {}
        });
    }

    private static void enqueue(Executor executor, KeycloakSessionFactory factory, String realmId,
                                Map<String, String> config, SmsSender.Message message, long expiresAt, List<String> quotaKeys) {
        if (!CAPACITY.tryAcquire()) {
            LOG.warn("SMS login delivery capacity exhausted");
            releaseInBackground(executor, factory, quotaKeys);
            return;
        }
        try {
            executor.execute(() -> {
                try {
                    // Request-scoped models and custom sender configuration belong to the worker's transaction.
                    KeycloakModelUtils.runJobInTransaction(factory, worker -> {
                        var realm = worker.realms().getRealm(realmId);
                        if (realm == null || !realm.isEnabled() || Instant.now().getEpochSecond() >= expiresAt) {
                            releaseKeys(worker, quotaKeys);
                            return;
                        }
                        worker.getContext().setRealm(realm);
                        var settings = new CnSettings("sms", config, realm);
                        try {
                            SmsSenders.create(settings).send(message);
                            long ttl = expiresAt - Instant.now().getEpochSecond();
                            if (ttl > 0) worker.singleUseObjects().putIfAbsent(receipt(message.requestId()), ttl);
                        } catch (SmsDeliveryException e) {
                            if (e.outcome() == SmsDeliveryException.Outcome.NOT_SENT) releaseKeys(worker, quotaKeys);
                            LOG.warn("SMS login delivery rejected by gateway");
                        } catch (IllegalArgumentException e) {
                            releaseKeys(worker, quotaKeys);
                            LOG.warn("SMS login delivery rejected by configuration");
                        } catch (IOException e) {
                            LOG.warn("SMS login delivery outcome unknown");
                        }
                    });
                } catch (RuntimeException e) {
                    LOG.warn("SMS login delivery could not complete");
                } finally {
                    CAPACITY.release();
                }
            });
        } catch (RejectedExecutionException e) {
            CAPACITY.release();
            LOG.warn("SMS login delivery executor unavailable");
        }
    }

    private static void releaseInBackground(Executor executor, KeycloakSessionFactory factory, List<String> quotaKeys) {
        if (quotaKeys.isEmpty() || factory == null) return;
        try {
            executor.execute(() -> {
                try {
                    KeycloakModelUtils.runJobInTransaction(factory, worker -> releaseKeys(worker, quotaKeys));
                } catch (RuntimeException e) {
                    LOG.warn("SMS login quota release could not complete");
                }
            });
        } catch (RejectedExecutionException e) {
            LOG.warn("SMS login quota release executor unavailable");
        }
    }

    private static void releaseKeys(KeycloakSession worker, List<String> quotaKeys) {
        var cache = worker.singleUseObjects();
        for (int i = quotaKeys.size() - 1; i >= 0; i--) {
            cache.remove(quotaKeys.get(i));
        }
    }

    static boolean accepted(KeycloakSession session, String id) {
        return session.singleUseObjects().contains(receipt(id));
    }

    private static String receipt(String id) { return "cn:otp:delivered:" + id; }

    private LoginSmsDelivery() {}
}
