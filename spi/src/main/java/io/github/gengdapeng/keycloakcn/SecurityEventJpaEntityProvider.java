package io.github.gengdapeng.keycloakcn;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public final class SecurityEventJpaEntityProvider implements JpaEntityProvider {
    static final String ID = "cn-security-events";
    static final String CHANGELOG = "META-INF/cn-security-events-changelog.xml";

    @Override
    public List<Class<?>> getEntities() {
        return List.of(
                SubjectSecurityStateEntity.class,
                SecurityEventOutboxEntity.class,
                SecurityEventDeliveryEntity.class);
    }

    @Override
    public String getChangelogLocation() {
        return CHANGELOG;
    }

    @Override
    public String getFactoryId() {
        return ID;
    }

    @Override
    public void close() {}

    public static final class Factory implements JpaEntityProviderFactory {
        @Override
        public JpaEntityProvider create(KeycloakSession session) {
            return new SecurityEventJpaEntityProvider();
        }

        @Override
        public void init(Config.Scope config) {}

        @Override
        public void postInit(KeycloakSessionFactory factory) {}

        @Override
        public void close() {}

        @Override
        public String getId() {
            return ID;
        }
    }
}
