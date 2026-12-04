package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.time.Instant;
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
                         SmsSender.Message message, long expiresAt, PhoneOtp.QuotaReservation reservation) {
        var executor = session.getProvider(ExecutorsProvider.class).getExecutor("cn-login-sms");
        var factory = session.getKeycloakSessionFactory();
        var config = Map.copyOf(execution);
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override protected void commitImpl() { enqueue(executor, factory, realmId, config, message, expiresAt, reservation); }
            @Override protected void rollbackImpl() { releaseDirect(factory, session, reservation); }
        });
    }

    private static void enqueue(Executor executor, KeycloakSessionFactory factory, String realmId,
                                Map<String, String> config, SmsSender.Message message, long expiresAt,
                                PhoneOtp.QuotaReservation reservation) {
        if (!CAPACITY.tryAcquire()) {
            LOG.warn("SMS login delivery capacity exhausted");
            releaseDirect(factory, null, reservation);
            return;
        }
        try {
            executor.execute(() -> {
                try {
                    // Request-scoped models and custom sender configuration belong to the worker's transaction.
                    KeycloakModelUtils.runJobInTransaction(factory, worker -> {
                        var realm = worker.realms().getRealm(realmId);
                        if (realm == null || !realm.isEnabled() || Instant.now().getEpochSecond() >= expiresAt) {
                            PhoneOtp.releaseWithRetry(factory, PhoneOtp.quotaStore(worker), reservation);
                            return;
                        }
                        worker.getContext().setRealm(realm);
                        var settings = new CnSettings("sms", config, realm);
                        try {
                            SmsSenders.create(settings).send(message);
                            long ttl = expiresAt - Instant.now().getEpochSecond();
                            if (ttl > 0) worker.singleUseObjects().putIfAbsent(receipt(message.requestId()), ttl);
                        } catch (SmsDeliveryException e) {
                            if (e.outcome() == SmsDeliveryException.Outcome.NOT_SENT) {
                                PhoneOtp.releaseWithRetry(factory, PhoneOtp.quotaStore(worker), reservation);
                            }
                            LOG.warn("SMS login delivery rejected by gateway");
                        } catch (IllegalArgumentException e) {
                            PhoneOtp.releaseWithRetry(factory, PhoneOtp.quotaStore(worker), reservation);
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
            releaseDirect(factory, null, reservation);
            LOG.warn("SMS login delivery executor unavailable");
        }
    }

    private static void releaseDirect(KeycloakSessionFactory factory, KeycloakSession fallbackSession,
                                      PhoneOtp.QuotaReservation reservation) {
        if (reservation == null) return;
        try {
            if (factory != null) {
                KeycloakModelUtils.runJobInTransaction(factory,
                        worker -> PhoneOtp.releaseWithRetry(factory, PhoneOtp.quotaStore(worker), reservation));
            } else if (fallbackSession != null) {
                PhoneOtp.releaseWithRetry(fallbackSession, reservation);
            } else {
                PhoneOtp.releaseWithRetry(null, null, reservation);
            }
        } catch (RuntimeException e) {
            LOG.warn("SMS login quota release could not complete");
        }
    }

    static boolean accepted(KeycloakSession session, String id) {
        return session.singleUseObjects().contains(receipt(id));
    }

    private static String receipt(String id) { return "cn:otp:delivered:" + id; }

    private LoginSmsDelivery() {}
}
