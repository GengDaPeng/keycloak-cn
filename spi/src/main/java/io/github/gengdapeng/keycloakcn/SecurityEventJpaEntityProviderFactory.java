package io.github.gengdapeng.keycloakcn;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public final class SecurityEventJpaEntityProviderFactory implements JpaEntityProviderFactory {
    static final String ID = "cn-security-events";
    private static final List<Class<?>> ENTITIES = List.of(
            SubjectSecurityStateEntity.class,
            SecurityEventOutboxEntity.class,
            SecurityEventDeliveryEntity.class);

    @Override
    public JpaEntityProvider create(KeycloakSession session) {
        return new JpaEntityProvider() {
            @Override public List<Class<?>> getEntities() { return ENTITIES; }
            @Override public String getChangelogLocation() { return "META-INF/cn-security-events-changelog.xml"; }
            @Override public String getFactoryId() { return ID; }
            @Override public void close() {}
        };
    }

    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
    @Override public String getId() { return ID; }
}
