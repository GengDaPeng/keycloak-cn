package io.github.gengdapeng.keycloakcn;

import java.util.ArrayList;
import java.util.List;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.AbstractIdentityProviderFactory;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

abstract class CnIdentityProviderFactory extends AbstractIdentityProviderFactory<CnIdentityProvider> {
    abstract String authorizationUrl();
    abstract String tokenUrl();
    abstract String userInfoUrl();
    abstract CnIdentityProvider createProvider(KeycloakSession session, OAuth2IdentityProviderConfig config);

    @Override public final CnIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        return createProvider(session, configure(model));
    }

    @Override public final IdentityProviderModel createConfig() {
        return configure(null);
    }

    private OAuth2IdentityProviderConfig configure(IdentityProviderModel model) {
        var config = new OAuth2IdentityProviderConfig(model);
        if (config.getAuthorizationUrl() == null) config.setAuthorizationUrl(authorizationUrl());
        if (config.getTokenUrl() == null) config.setTokenUrl(tokenUrl());
        if (config.getUserInfoUrl() == null) config.setUserInfoUrl(userInfoUrl());
        config.setTrustEmail(false);
        config.setStoreToken(false);
        return config;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return new ArrayList<>(List.of(
                property("clientId", "App ID / Client ID", ProviderConfigProperty.STRING_TYPE, null),
                property("clientSecret", "App secret", ProviderConfigProperty.PASSWORD, null),
                property("authorizationUrl", "Authorization URL", ProviderConfigProperty.STRING_TYPE, authorizationUrl()),
                property("tokenUrl", "Token URL", ProviderConfigProperty.STRING_TYPE, tokenUrl()),
                property("userInfoUrl", "User info URL", ProviderConfigProperty.STRING_TYPE, userInfoUrl())));
    }

    static ProviderConfigProperty property(String key, String label, String type, String defaultValue) {
        return new ProviderConfigProperty(key, label, label, type, defaultValue);
    }
}
