package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

public final class WeComIdentityProvider extends CnIdentityProvider {
    private static final String QR_URL = "https://login.work.weixin.qq.com/wwlogin/sso/login";
    private static final String OAUTH_URL = "https://open.weixin.qq.com/connect/oauth2/authorize";
    private final TokenCache tokens;

    WeComIdentityProvider(KeycloakSession session, OAuth2IdentityProviderConfig config, TokenCache tokens) {
        super(session, config);
        this.tokens = tokens;
    }

    @Override
    URI authorization(String redirect, String state) {
        var parameters = new LinkedHashMap<>(Map.of("appid", getConfig().getClientId(),
                "agentid", agentId()));
        String mode = getConfig().getConfig().getOrDefault("mode", "web_qr");
        switch (mode) {
            case "web_qr" -> parameters.put("login_type", "CorpApp");
            case "oauth2" -> {
                parameters.put("response_type", "code");
                parameters.put("scope", getConfig().getConfig().getOrDefault("scope", "snsapi_base"));
            }
            default -> throw new IllegalArgumentException("Unknown WeCom authorization mode");
        }
        var url = authorizationUrl(parameters, redirect, state);
        return "oauth2".equals(mode) ? URI.create(url.toASCIIString() + "#wechat_redirect") : url;
    }

    private String agentId() {
        String value = getConfig().getConfig().get("agentId");
        if (value == null || !value.matches("[0-9]+")) throw new IllegalArgumentException("WeCom agentId required");
        return value;
    }

    @Override
    BrokeredIdentityContext resolve(String code, String redirect) throws IOException {
        String corpId = getConfig().getClientId();
        if (corpId == null || !corpId.matches("[a-zA-Z0-9_-]+")) throw new IOException("Invalid WeCom corp ID");
        String secret = clientSecret();
        String fingerprint = Crypto.sha256(corpId + "\n" + getConfig().getTokenUrl() + "\n" + secret);
        Token token = tokens.get(fingerprint, () -> fetchToken(corpId, secret));
        var user = userInfo(token.value(), code);
        int error = errorCode(user, "errcode", true);
        if (error == 40014 || error == 42001) {
            tokens.invalidate(fingerprint, token);
            token = tokens.get(fingerprint, () -> fetchToken(corpId, secret));
            user = userInfo(token.value(), code);
            checkError(user, "errcode", true);
        } else if (error != 0) {
            throw new IOException("WeCom rejected the authorization code");
        }

        String member = first(text(user, "userid"), text(user, "UserId"));
        String openMember = first(text(user, "open_userid"), text(user, "OpenUserId"));
        if (member != null && member.indexOf(':') < 0) return identity(corpId + ":" + member, null);
        if (openMember != null) return identity(corpId + ":open_userid:" + openMember, null);
        String external = first(text(user, "openid"), text(user, "OpenId"));
        if (external != null && "true".equals(getConfig().getConfig().get("allowExternal"))) {
            return identity(corpId + ":external:" + external, null);
        }
        throw new IOException("WeCom membership required");
    }

    private static String first(String current, String legacy) {
        return current == null ? legacy : current;
    }

    private TokenResponse fetchToken(String corpId, String secret) throws IOException {
        var endpoint = HttpTransport.query(URI.create(getConfig().getTokenUrl()), Map.of("corpid", corpId, "corpsecret", secret));
        var response = HttpTransport.json(HttpTransport.request(endpoint).GET().build());
        checkError(response, "errcode", true);
        JsonNode expiry = response.path("expires_in");
        if (!expiry.isIntegralNumber() || !expiry.canConvertToInt() || expiry.intValue() <= 0) {
            throw new IOException("Invalid WeCom token expiry");
        }
        return new TokenResponse(required(response, "access_token"), expiry.intValue());
    }

    private JsonNode userInfo(String accessToken, String code) throws IOException {
        var endpoint = HttpTransport.query(URI.create(getConfig().getUserInfoUrl()),
                Map.of("access_token", accessToken, "code", code));
        return HttpTransport.json(HttpTransport.request(endpoint).GET().build());
    }

    record TokenResponse(String value, int expiresIn) {
        @Override public String toString() { return "WeCom token response"; }
    }

    record Token(String value, long refreshAt) {
        @Override public String toString() { return "WeCom cached token"; }
    }

    @FunctionalInterface
    interface Loader { TokenResponse load() throws IOException; }

    static final class TokenCache {
        private final Clock clock;
        private final LinkedHashMap<String, Slot> entries = new LinkedHashMap<>(32, .75f, true);

        TokenCache(Clock clock) {
            this.clock = clock;
        }

        Token get(String key, Loader loader) throws IOException {
            Slot slot;
            synchronized (entries) {
                slot = entries.computeIfAbsent(key, ignored -> new Slot());
                if (entries.size() > 1024) entries.pollFirstEntry();
            }
            synchronized (slot) {
                if (slot.token == null || clock.instant().getEpochSecond() >= slot.token.refreshAt()) {
                    long start = clock.instant().getEpochSecond();
                    var response = loader.load();
                    slot.token = new Token(response.value(), start + Math.max(0, response.expiresIn() - 120));
                }
                return slot.token;
            }
        }

        void invalidate(String key, Token rejected) {
            Slot slot;
            synchronized (entries) {
                slot = entries.get(key);
            }
            if (slot == null) return;
            synchronized (slot) {
                if (slot.token == rejected) slot.token = null;
            }
        }

        private static final class Slot { private Token token; }
    }

    public static final class Factory extends CnIdentityProviderFactory {
        private final TokenCache tokens = new TokenCache(Clock.systemUTC());

        @Override public String getId() { return "wecom"; }
        @Override public String getName() { return "WeCom"; }
        @Override String authorizationUrl() { return QR_URL; }
        @Override String tokenUrl() { return "https://qyapi.weixin.qq.com/cgi-bin/gettoken"; }
        @Override String userInfoUrl() { return "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo"; }
        @Override CnIdentityProvider createProvider(KeycloakSession session, OAuth2IdentityProviderConfig config) {
            if ("oauth2".equals(config.getConfig().get("mode")) && QR_URL.equals(config.getAuthorizationUrl())) {
                config.setAuthorizationUrl(OAUTH_URL);
            }
            return new WeComIdentityProvider(session, config, tokens);
        }
        @Override public List<ProviderConfigProperty> getConfigProperties() {
            var properties = super.getConfigProperties();
            properties.add(property("mode", "Authorization mode (web_qr or oauth2)", ProviderConfigProperty.STRING_TYPE, "web_qr"));
            properties.add(property("agentId", "WeCom agent ID", ProviderConfigProperty.STRING_TYPE, null));
            properties.add(property("allowExternal", "Allow external OpenID", ProviderConfigProperty.BOOLEAN_TYPE, "false"));
            return properties;
        }
    }
}
