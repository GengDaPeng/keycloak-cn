package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

public final class WeChatIdentityProvider extends CnIdentityProvider {
    WeChatIdentityProvider(KeycloakSession session, OAuth2IdentityProviderConfig config) {
        super(session, config);
    }

    @Override
    URI authorization(String redirect, String state) {
        var url = authorizationUrl(Map.of("appid", getConfig().getClientId(), "response_type", "code",
                "scope", "snsapi_login"), redirect, state);
        return URI.create(url.toASCIIString() + "#wechat_redirect");
    }

    @Override
    BrokeredIdentityContext resolve(String code, String redirect) throws IOException {
        var tokenUri = HttpTransport.query(URI.create(getConfig().getTokenUrl()), Map.of(
                "appid", getConfig().getClientId(), "secret", clientSecret(), "code", code,
                "grant_type", "authorization_code"));
        var token = HttpTransport.json(HttpTransport.request(tokenUri).GET().build());
        checkError(token, "errcode", false);
        String accessToken = required(token, "access_token");
        String openId = required(token, "openid");
        var profileUri = HttpTransport.query(URI.create(getConfig().getUserInfoUrl()),
                Map.of("access_token", accessToken, "openid", openId, "lang", "zh_CN"));
        var profile = HttpTransport.json(HttpTransport.request(profileUri).GET().build());
        checkError(profile, "errcode", false);
        if (!openId.equals(required(profile, "openid"))) throw new IOException("WeChat account mismatch");
        String unionId = text(profile, "unionid");
        String tokenUnionId = text(token, "unionid");
        if (unionId == null) unionId = tokenUnionId;
        if (unionId != null && tokenUnionId != null && !unionId.equals(tokenUnionId)) {
            throw new IOException("WeChat unionid mismatch");
        }
        if (unionId == null && !"false".equals(getConfig().getConfig().get("requireUnionId"))) {
            throw new IOException("WeChat unionid required");
        }
        String id = unionId == null ? "openid:" + getConfig().getClientId() + ":" + openId : unionId;
        return identity(id, text(profile, "nickname"));
    }

    public static final class Factory extends CnIdentityProviderFactory {
        @Override public String getId() { return "wechat"; }
        @Override public String getName() { return "WeChat Open Platform"; }
        @Override String authorizationUrl() { return "https://open.weixin.qq.com/connect/qrconnect"; }
        @Override String tokenUrl() { return "https://api.weixin.qq.com/sns/oauth2/access_token"; }
        @Override String userInfoUrl() { return "https://api.weixin.qq.com/sns/userinfo"; }
        @Override CnIdentityProvider createProvider(KeycloakSession session, OAuth2IdentityProviderConfig config) {
            return new WeChatIdentityProvider(session, config);
        }
        @Override public List<ProviderConfigProperty> getConfigProperties() {
            var properties = super.getConfigProperties();
            properties.add(property("requireUnionId", "Require unionid", ProviderConfigProperty.BOOLEAN_TYPE, "true"));
            return properties;
        }
    }
}
