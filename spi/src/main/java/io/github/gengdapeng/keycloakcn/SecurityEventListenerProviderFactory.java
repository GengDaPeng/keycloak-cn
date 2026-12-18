package io.github.gengdapeng.keycloakcn;

import java.time.Clock;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.provider.ProviderEventListener;
import org.keycloak.timer.TimerProvider;

/** Global event listener capturing authoritative account security changes and driving the async delivery timer. */
public final class SecurityEventListenerProviderFactory implements EventListenerProviderFactory {
    static final String ID = "cn-security-events";
    private static final String TIMER_TASK_NAME = "cn-security-event-dispatcher";
    private static final Logger LOG = Logger.getLogger(SecurityEventListenerProviderFactory.class);

    private final SecurityEventConfig config;
    private final Clock clock;
    private volatile KeycloakSessionFactory sessionFactory;
    private volatile SecurityEventDispatcher dispatcher;
    private volatile SecurityEventOutboxService outboxService;
    private volatile ProviderEventListener lifecycleListener;

    public SecurityEventListenerProviderFactory() {
        this(new SecurityEventConfig(), Clock.systemUTC());
    }

    SecurityEventListenerProviderFactory(SecurityEventConfig config, Clock clock) {
        this.config = config;
        this.clock = clock;
        this.outboxService = new SecurityEventOutboxService(config, this::wakeUpDispatcher, clock);
    }

    @Override public String getId() { return ID; }
    @Override public boolean isGlobal() { return true; }
    @Override public void init(Config.Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        this.sessionFactory = factory;
        this.dispatcher = new SecurityEventDispatcher(factory, config);
        this.outboxService = new SecurityEventOutboxService(config, this::wakeUpDispatcher, clock);
        this.lifecycleListener = event -> {
            if (event instanceof PostMigrationEvent) {
                scheduleTimer(factory);
            } else if (event instanceof UserModel.UserRemovedEvent removed) {
                onUserRemoved(removed);
            }
        };
        factory.register(lifecycleListener);
    }

    private void scheduleTimer(KeycloakSessionFactory factory) {
        long intervalMs = SecurityEventConfig.DEFAULT_POLL_INTERVAL_MS;
        try {
            intervalMs = config.pollIntervalMs();
        } catch (RuntimeException e) {
            LOG.warnf(e, "Invalid %s; falling back to %dms", SecurityEventConfig.POLL_INTERVAL_ENV, intervalMs);
        }
        try (KeycloakSession session = factory.create()) {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            if (timer != null) {
                timer.scheduleTask(s -> wakeUpDispatcher(), intervalMs, TIMER_TASK_NAME);
            }
        }
    }

    private void onUserRemoved(UserModel.UserRemovedEvent removed) {
        RealmModel realm = removed.getRealm();
        UserModel user = removed.getUser();
        KeycloakSession session = removed.getKeycloakSession();
        if (realm == null || user == null || session == null || user.isServiceAccount()) return;
        outboxService.captureEvent(session, realm, user.getId(), SecurityEventOutboxService.TYPE_DELETED, false);
    }

    void wakeUpDispatcher() {
        if (config.isDisabled()) return;
        var active = dispatcher;
        if (active != null) active.wakeUp();
    }

    SecurityEventOutboxService outboxService() { return outboxService; }

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new Listener(session, outboxService);
    }

    @Override
    public void close() {
        var factory = sessionFactory;
        if (factory != null && lifecycleListener != null) {
            factory.unregister(lifecycleListener);
            try (KeycloakSession session = factory.create()) {
                TimerProvider timer = session.getProvider(TimerProvider.class);
                if (timer != null) timer.cancelTask(TIMER_TASK_NAME);
            } catch (RuntimeException ignored) {}
        }
        var active = dispatcher;
        if (active != null) active.close();
    }

    static final class Listener implements EventListenerProvider {
        private final KeycloakSession session;
        private final SecurityEventOutboxService outbox;

        Listener(KeycloakSession session, SecurityEventOutboxService outbox) {
            this.session = session;
            this.outbox = outbox;
        }

        @Override
        public void onEvent(Event event) {
            // Self-service password/phone changes, normal web logout, and single-client REVOKE_GRANT must never emit.
            // Self-service DELETE_ACCOUNT is captured atomically via UserModel.UserRemovedEvent.
            // Record single-use permanent-lockout evidence (zero outbox write) so subsequent Admin re-enable is not deduped.
            if (event == null || event.getType() != EventType.USER_DISABLED_BY_PERMANENT_LOCKOUT
                    || event.getRealmId() == null || event.getUserId() == null) return;
            RealmModel realm = session.realms().getRealm(event.getRealmId());
            if (realm == null) return;
            UserModel user = session.users().getUserById(realm, event.getUserId());
            if (user == null || user.isServiceAccount()) return;
            outbox.markPermanentLockout(session, realm, user.getId());
        }

        @Override
        public void onEvent(AdminEvent event, boolean includeRepresentation) {
            if (event == null || event.getError() != null || event.getResourceType() != ResourceType.USER) return;
            String path = event.getResourcePath();
            if (path == null || path.isBlank()) return;
            String normalized = path.startsWith("/") ? path.substring(1) : path;
            String[] parts = normalized.split("/");
            if (parts.length < 2 || !"users".equals(parts[0]) || parts[1].isBlank()) return;

            String subject = parts[1];
            String eventType = matchAdminEvent(event.getOperationType(), parts, event.getDetails());
            if (eventType == null) return;

            RealmModel realm = session.realms().getRealm(event.getRealmId());
            if (realm == null) return;
            UserModel user = session.users().getUserById(realm, subject);
            if (user == null || user.isServiceAccount()) return;

            outbox.captureEvent(session, realm, subject, eventType, user.isEnabled());
        }

        static String matchAdminEvent(OperationType op, String[] parts, Map<String, String> details) {
            if (op == OperationType.UPDATE && parts.length == 2) {
                if (details == null) return null;
                String prev = details.get("previous_enabled");
                String next = details.get("updated_enabled");
                if ("true".equals(prev) && "false".equals(next)) return SecurityEventOutboxService.TYPE_DISABLED;
                if ("false".equals(prev) && "true".equals(next)) return SecurityEventOutboxService.TYPE_ENABLED;
                return null;
            }
            if (op == OperationType.ACTION && parts.length == 3
                    && ("logout".equals(parts[2]) || "reset-password".equals(parts[2]))) {
                return SecurityEventOutboxService.TYPE_SESSIONS_REVOKED;
            }
            return null;
        }

        @Override public void close() {}
    }
}
