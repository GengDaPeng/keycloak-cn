package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.util.List;
import java.util.Map;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.util.JsonSerialization;

public final class DingTalkIdentityProvider extends CnIdentityProvider {
    DingTalkIdentityProvider(KeycloakSession session, OAuth2IdentityProviderConfig config) {
        super(session, config);
    }

    @Override
    URI authorization(String redirect, String state) {
        return authorizationUrl(Map.of("client_id", getConfig().getClientId(), "response_type", "code",
                "scope", "openid", "prompt", "consent"), redirect, state);
    }

    @Override
    BrokeredIdentityContext resolve(String code, String redirect) throws IOException {
        String json = JsonSerialization.writeValueAsString(Map.of("clientId", getConfig().getClientId(),
                "clientSecret", clientSecret(), "code", code, "grantType", "authorization_code"));
        var tokenRequest = HttpTransport.request(URI.create(getConfig().getTokenUrl()))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json)).build();
        var token = HttpTransport.json(tokenRequest);
        String accessToken = required(token, "accessToken");
        var profileRequest = HttpTransport.request(URI.create(getConfig().getUserInfoUrl()))
                .header("x-acs-dingtalk-access-token", accessToken).GET().build();
        var profile = HttpTransport.json(profileRequest);
        String claim = getConfig().getConfig().getOrDefault("idClaim", "unionId");
        if (!List.of("unionId", "openId").contains(claim)) throw new IOException("Unsupported DingTalk identity claim");
        return identity(required(profile, claim), text(profile, "nick"));
    }

    public static final class Factory extends CnIdentityProviderFactory {
        @Override public String getId() { return "dingtalk"; }
        @Override public String getName() { return "DingTalk"; }
        @Override String authorizationUrl() { return "https://login.dingtalk.com/oauth2/auth"; }
        @Override String tokenUrl() { return "https://api.dingtalk.com/v1.0/oauth2/userAccessToken"; }
        @Override String userInfoUrl() { return "https://api.dingtalk.com/v1.0/contact/users/me"; }
        @Override CnIdentityProvider createProvider(KeycloakSession session, OAuth2IdentityProviderConfig config) {
            return new DingTalkIdentityProvider(session, config);
        }
        @Override public List<ProviderConfigProperty> getConfigProperties() {
            var properties = super.getConfigProperties();
            properties.add(property("idClaim", "Identity claim (unionId or openId)", ProviderConfigProperty.STRING_TYPE, "unionId"));
            return properties;
        }
    }
}
