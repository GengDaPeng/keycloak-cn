package io.github.gengdapeng.keycloakcn;

import java.time.Clock;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.timer.TimerProvider;

/**
 * Global Keycloak EventListener SPI that captures authoritative central account lifecycle & subject-level
 * revocation events in the same PostgreSQL JPA transaction as the underlying mutation, while enforcing strict
 * zero-event guardrails on routine updates, self-service password/phone changes, single-session/grant deletes,
 * and service accounts.
 */
public final class SecurityEventListenerProvider implements EventListenerProvider {
    static final String ID = "cn-security-events";
    static final String TIMER_TASK_NAME = "cn-security-event-outbox-poll";
    private static final Logger LOG = Logger.getLogger(SecurityEventListenerProvider.class);

    private static volatile SecurityEventConfig sharedConfig = new SecurityEventConfig();
    private static volatile SecurityEventStore sharedStore = new SecurityEventStore(Clock.systemUTC(), () -> {});
    private static volatile SecurityEventDispatcher sharedDispatcher;

    private final KeycloakSession session;
    private final SecurityEventConfig config;
    private final SecurityEventStore store;

    SecurityEventListenerProvider(KeycloakSession session, SecurityEventConfig config, SecurityEventStore store) {
        this.session = session;
        this.config = config;
        this.store = store;
    }

    static SecurityEventConfig sharedConfig() {
        return sharedConfig;
    }

    static SecurityEventStore sharedStore() {
        return sharedStore;
    }

    static void setSharedForTest(SecurityEventConfig config, SecurityEventStore store) {
        sharedConfig = config;
        sharedStore = store;
    }

    @Override
    public void onEvent(Event event) {
        // Strictly NO-OP for user-facing login/logout/profile/password/REVOKE_GRANT events.
        // Self-service account deletion is captured transactionally via UserModel.UserRemovedEvent.
    }

    @Override
    public void onEvent(AdminEvent adminEvent, boolean includeRepresentation) {
        if (adminEvent == null || !config.isTargetsConfigured()) return;
        if (adminEvent.getError() != null && !adminEvent.getError().isBlank()) return;
        if (adminEvent.getResourceType() != ResourceType.USER) return;

        String path = normalizePath(adminEvent.getResourcePath());
        if (path == null) return;
        String[] segments = path.split("/");
        if (segments.length < 2 || !"users".equals(segments[0]) || segments[1].isBlank()) return;
        String userId = segments[1];

        RealmModel realm = session.realms().getRealm(adminEvent.getRealmId());
        if (realm == null) return;
        SecurityEventConfig.RealmConfig realmCfg = config.forRealm(realm);
        if (realmCfg == null) return;

        try {
            OperationType op = adminEvent.getOperationType();
            if (op == OperationType.UPDATE && segments.length == 2) {
                handleAdminUserUpdate(realm, realmCfg, userId, adminEvent.getDetails());
            } else if (op == OperationType.ACTION && segments.length == 3
                    && ("logout".equals(segments[2]) || "reset-password".equals(segments[2]))) {
                handleAdminUserSessionsRevoked(realm, realmCfg, userId);
            }
            // OperationType.DELETE is handled canonically via UserModel.UserRemovedEvent (covers both Admin DELETE
            // and self-service DELETE_ACCOUNT without emitting duplicates).
            // Single-client consent revocations (users/{id}/consents/{clientId}) are intentionally ignored.
        } catch (RuntimeException e) {
            markRollbackOnly(session);
            LOG.errorf(e, "cn_security_event_capture_failed realm=%s subject=%s op=%s path=%s",
                    realm.getName(), userId, adminEvent.getOperationType(), path);
            throw e;
        }
    }

    private void handleAdminUserUpdate(
            RealmModel realm, SecurityEventConfig.RealmConfig realmCfg, String userId, Map<String, String> details) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null || user.isServiceAccount()) return;

        if (details != null && details.containsKey("previous_enabled") && details.containsKey("updated_enabled")) {
            boolean previousEnabled = Boolean.parseBoolean(details.get("previous_enabled"));
            boolean updatedEnabled = Boolean.parseBoolean(details.get("updated_enabled"));
            if (previousEnabled == updatedEnabled) return;
            store.recordAccountStatusFlip(session, realm, realmCfg, userId, updatedEnabled, false);
            return;
        }
        // Without explicit enabled-flip details, only record if an existing tracked state actually diverged.
        // This ensures routine profile updates (name/email/attributes) never produce false-positive events.
        store.recordAccountStatusFlip(session, realm, realmCfg, userId, user.isEnabled(), true);
    }

    private void handleAdminUserSessionsRevoked(
            RealmModel realm, SecurityEventConfig.RealmConfig realmCfg, String userId) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null || user.isServiceAccount()) return;
        store.recordSessionsRevoked(session, realm, realmCfg, userId, user.isEnabled());
    }

    static void handleUserRemoved(
            UserModel.UserRemovedEvent removed, SecurityEventConfig config, SecurityEventStore store) {
        if (removed == null || !config.isTargetsConfigured()) return;
        RealmModel realm = removed.getRealm();
        UserModel user = removed.getUser();
        KeycloakSession activeSession = removed.getKeycloakSession();
        if (realm == null || user == null || activeSession == null || user.isServiceAccount()) return;
        SecurityEventConfig.RealmConfig realmCfg = config.forRealm(realm);
        if (realmCfg == null) return;
        try {
            store.recordAccountDeleted(activeSession, realm, realmCfg, user.getId());
        } catch (RuntimeException e) {
            markRollbackOnly(activeSession);
            LOG.errorf(e, "cn_security_event_delete_capture_failed realm=%s subject=%s", realm.getName(), user.getId());
            throw e;
        }
    }

    private static void markRollbackOnly(KeycloakSession session) {
        var tx = session.getTransactionManager();
        if (tx != null && tx.isActive()) {
            tx.setRollbackOnly();
        }
    }

    private static String normalizePath(String rawPath) {
        if (rawPath == null) return null;
        String stripped = rawPath.strip();
        while (stripped.startsWith("/")) stripped = stripped.substring(1);
        while (stripped.endsWith("/")) stripped = stripped.substring(0, stripped.length() - 1);
        return stripped.isEmpty() ? null : stripped;
    }

    @Override
    public void close() {}

    public static final class Factory implements EventListenerProviderFactory {
        private SecurityEventConfig config;
        private SecurityEventSigner signer;
        private SecurityEventDispatcher dispatcher;
        private SecurityEventStore store;
        private KeycloakSessionFactory sessionFactory;

        @Override
        public String getId() {
            return ID;
        }

        @Override
        public boolean isGlobal() {
            return true;
        }

        @Override
        public EventListenerProvider create(KeycloakSession session) {
            return new SecurityEventListenerProvider(session, config, store);
        }

        @Override
        public void init(Config.Scope scope) {
            this.config = new SecurityEventConfig();
            this.signer = new SecurityEventSigner();
            this.dispatcher = new SecurityEventDispatcher(config, signer);
            this.store = new SecurityEventStore(Clock.systemUTC(), dispatcher::wakeUp);
            sharedConfig = config;
            sharedStore = store;
            sharedDispatcher = dispatcher;
        }

        @Override
        public void postInit(KeycloakSessionFactory factory) {
            this.sessionFactory = factory;
            dispatcher.bind(factory);

            factory.register(providerEvent -> {
                if (providerEvent instanceof UserModel.UserRemovedEvent removed) {
                    handleUserRemoved(removed, config, store);
                } else if (providerEvent instanceof PostMigrationEvent) {
                    schedulePoller(factory);
                }
            });
        }

        private void schedulePoller(KeycloakSessionFactory factory) {
            if (!config.isTargetsConfigured()) {
                if (config.isSigningKeyConfigured()) {
                    LOG.warn("cn_security_event_partial_config: signing key configured without targets file; dispatcher disabled");
                } else {
                    LOG.info("cn_security_event_outbox_disabled: KC_CN_SECURITY_EVENT_TARGETS_FILE not set");
                }
                return;
            }
            if (!config.isSigningKeyConfigured()) {
                LOG.error("cn_security_event_missing_signing_key: targets file configured without KC_CN_SECURITY_EVENT_SIGNING_KEY_FILE");
            }
            long intervalMs = config.pollIntervalMs();
            KeycloakModelUtils.runJobInTransaction(factory, session -> {
                TimerProvider timer = session.getProvider(TimerProvider.class);
                if (timer != null) {
                    timer.schedule(
                            () -> {
                                try {
                                    dispatcher.drainOnce(factory);
                                } catch (RuntimeException e) {
                                    LOG.errorf(e, "cn_security_event_poller_tick_failed");
                                }
                            },
                            intervalMs,
                            TIMER_TASK_NAME);
                    LOG.infof("cn_security_event_poller_scheduled intervalMs=%d", intervalMs);
                }
            });
        }

        @Override
        public void close() {
            if (sessionFactory != null) {
                try {
                    KeycloakModelUtils.runJobInTransaction(sessionFactory, session -> {
                        TimerProvider timer = session.getProvider(TimerProvider.class);
                        if (timer != null) {
                            timer.cancelTask(TIMER_TASK_NAME);
                        }
                    });
                } catch (RuntimeException ignored) {
                    // Best-effort shutdown cleanup.
                }
            }
            if (dispatcher != null) {
                dispatcher.close();
            }
            if (sharedDispatcher == dispatcher) {
                sharedDispatcher = null;
            }
        }
    }
}
