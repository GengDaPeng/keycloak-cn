package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityTransaction;
import java.time.Clock;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.ModelException;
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
        // Strictly ignore ordinary login/logout/profile/password/REVOKE_GRANT/temporary-lockout user events.
        // Only capture native permanent brute-force lockout (which calls user.setEnabled(false)) so central
        // security state never drifts from Keycloak's enabled flag. Self-service account deletion is captured
        // via UserModel.UserRemovedEvent.
        if (event == null || event.getType() != EventType.USER_DISABLED_BY_PERMANENT_LOCKOUT) return;
        if (!config.isTargetsConfigured()) return;
        if (event.getError() != null && !event.getError().isBlank()) return;
        if (event.getRealmId() == null || event.getUserId() == null || event.getUserId().isBlank()) return;
        RealmModel realm = session.realms().getRealm(event.getRealmId());
        if (realm == null) return;
        try {
            SecurityEventConfig.RealmConfig realmCfg = config.forRealm(realm);
            if (realmCfg == null) return;
            UserModel user = session.users().getUserById(realm, event.getUserId());
            if (user == null || user.isServiceAccount()) return;
            store.recordAccountStatusFlip(session, realm, realmCfg, user.getId(), false);
        } catch (RuntimeException e) {
            abortActiveTransaction(session, "Security event permanent lockout capture failed", e);
            LOG.errorf(e, "cn_security_event_lockout_capture_failed realm=%s subject=%s", realm.getName(), event.getUserId());
            throw e;
        }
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

        OperationType op = adminEvent.getOperationType();
        boolean isEnabledFlipCandidate = op == OperationType.UPDATE && segments.length == 2
                && hasAuthoritativeEnabledFlip(adminEvent.getDetails());
        boolean isSessionRevokeAction = op == OperationType.ACTION && segments.length == 3
                && ("logout".equals(segments[2]) || "reset-password".equals(segments[2]));
        if (!isEnabledFlipCandidate && !isSessionRevokeAction) {
            return;
        }

        RealmModel realm = session.realms().getRealm(adminEvent.getRealmId());
        if (realm == null) return;

        try {
            // Config loading MUST stay inside the abort boundary so malformed/unreadable targets fail closed
            // and never allow an authoritative disable/logout/reset-password to commit without an outbox event.
            SecurityEventConfig.RealmConfig realmCfg = config.forRealm(realm);
            if (realmCfg == null) return;

            if (isEnabledFlipCandidate) {
                handleAdminUserUpdate(realm, realmCfg, userId, adminEvent.getDetails());
            } else {
                handleAdminUserSessionsRevoked(realm, realmCfg, userId);
            }
        } catch (RuntimeException e) {
            abortActiveTransaction(session, "Security event capture failed for " + path, e);
            LOG.errorf(e, "cn_security_event_capture_failed realm=%s subject=%s op=%s path=%s",
                    realm.getName(), userId, op, path);
            throw e;
        }
    }

    private static boolean hasAuthoritativeEnabledFlip(Map<String, String> details) {
        if (details == null || !details.containsKey("previous_enabled") || !details.containsKey("updated_enabled")) {
            return false;
        }
        return Boolean.parseBoolean(details.get("previous_enabled"))
                != Boolean.parseBoolean(details.get("updated_enabled"));
    }

    private void handleAdminUserUpdate(
            RealmModel realm, SecurityEventConfig.RealmConfig realmCfg, String userId, Map<String, String> details) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null || user.isServiceAccount()) return;
        boolean updatedEnabled = Boolean.parseBoolean(details.get("updated_enabled"));
        store.recordAccountStatusFlip(session, realm, realmCfg, userId, updatedEnabled);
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
        try {
            SecurityEventConfig.RealmConfig realmCfg = config.forRealm(realm);
            if (realmCfg == null) return;
            store.recordAccountDeleted(activeSession, realm, realmCfg, user.getId());
        } catch (RuntimeException e) {
            abortActiveTransaction(activeSession, "Security event delete capture failed", e);
            LOG.errorf(e, "cn_security_event_delete_capture_failed realm=%s subject=%s", realm.getName(), user.getId());
            throw e;
        }
    }

    /**
     * Forces both KeycloakTransactionManager and the underlying JPA EntityTransaction to abort on commit,
     * because Keycloak 26.8.2's {@code DefaultKeycloakTransactionManager.commit()} does not check its own
     * {@code rollback} flag when {@code UserResource.updateUser()} explicitly calls {@code commit()} after
     * {@code AdminEventBuilder.send()} swallows listener exceptions.
     */
    static void abortActiveTransaction(KeycloakSession session, String reason, Throwable cause) {
        if (session == null) return;
        var jpa = session.getProvider(JpaConnectionProvider.class);
        if (jpa != null) {
            EntityManager em = jpa.getEntityManager();
            if (em != null) {
                try {
                    EntityTransaction jpaTx = em.getTransaction();
                    if (jpaTx != null && jpaTx.isActive()) {
                        jpaTx.setRollbackOnly();
                    }
                } catch (RuntimeException ignored) {
                    // Fallback enlisted abort transaction below still blocks explicit commit().
                }
            }
        }
        var tx = session.getTransactionManager();
        if (tx != null && tx.isActive()) {
            tx.setRollbackOnly();
            tx.enlist(new AbstractKeycloakTransaction() {
                @Override
                protected void commitImpl() {
                    throw new ModelException(reason, cause);
                }

                @Override
                protected void rollbackImpl() {}
            });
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
                    // Submit non-blocking wakeup so Keycloak's shared java.util.Timer thread never runs HTTP I/O.
                    timer.schedule(dispatcher::wakeUp, intervalMs, TIMER_TASK_NAME);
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
