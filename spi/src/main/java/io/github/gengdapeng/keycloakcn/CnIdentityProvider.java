package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import java.io.IOException;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.AuthenticationRequest;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.ErrorPage;
import org.keycloak.services.messages.Messages;

abstract class CnIdentityProvider extends AbstractOAuth2IdentityProvider<OAuth2IdentityProviderConfig> {
    CnIdentityProvider(KeycloakSession session, OAuth2IdentityProviderConfig config) {
        super(session, config);
    }

    @Override protected final String getDefaultScopes() { return ""; }

    @Override
    public final Object callback(RealmModel realm, AuthenticationCallback callback, EventBuilder event) {
        return new Callback(this, callback, event);
    }

    @Override
    protected final UriBuilder createAuthorizationUrl(AuthenticationRequest request) {
        return UriBuilder.fromUri(authorization(request.getRedirectUri(), request.getState().getEncoded()));
    }

    abstract URI authorization(String redirect, String state);

    abstract BrokeredIdentityContext resolve(String code, String redirect) throws IOException;

    final String clientSecret() {
        try (var secret = session.vault().getStringSecret(getConfig().getClientSecret())) {
            return secret.get().orElse(getConfig().getClientSecret());
        }
    }

    final URI authorizationUrl(Map<String, String> params, String redirect, String state) {
        var all = new LinkedHashMap<>(params);
        all.put("redirect_uri", redirect);
        all.put("state", state);
        String url = getConfig().getAuthorizationUrl();
        return HttpTransport.query(HttpTransport.endpoint(URI.create(url),
                Boolean.parseBoolean(System.getenv("KC_CN_ALLOW_INSECURE_HTTP"))), all);
    }

    final BrokeredIdentityContext identity(String id, String name) {
        var identity = new BrokeredIdentityContext(id, getConfig());
        identity.setBrokerUserId(getConfig().getAlias() + "." + id);
        identity.setUsername(getConfig().getAlias() + "-" + Crypto.sha256(id).substring(0, 32));
        if (name != null) identity.setName(name);
        return identity;
    }

    static String text(JsonNode json, String key) {
        String value = json.path(key).textValue();
        return value == null || value.isBlank() || value.length() > 4096 ? null : value;
    }

    static String required(JsonNode json, String key) throws IOException {
        String value = text(json, key);
        if (value == null) throw new IOException("Missing identity provider field: " + key);
        return value;
    }

    static int errorCode(JsonNode json, String field, boolean required) throws IOException {
        if (!json.has(field) && !required) return 0;
        JsonNode value = json.path(field);
        if (!value.isIntegralNumber() || !value.canConvertToInt()) {
            throw new IOException("Malformed identity provider status");
        }
        return value.intValue();
    }

    static void checkError(JsonNode json, String field, boolean required) throws IOException {
        if (errorCode(json, field, required) != 0) throw new IOException("Identity provider rejected the request");
    }

    public static final class Callback {
        private final CnIdentityProvider provider;
        private final AuthenticationCallback callback;
        private final EventBuilder event;

        Callback(CnIdentityProvider provider, AuthenticationCallback callback, EventBuilder event) {
            this.provider = provider;
            this.callback = callback;
            this.event = event;
        }

        @GET
        public Response authenticate(@QueryParam("state") String state, @QueryParam("code") String code,
                                     @QueryParam("authCode") String dingCode, @QueryParam("error") String error) {
            if (state == null || state.isBlank()) return fail(400);
            try {
                var auth = callback.getAndVerifyAuthenticationSession(state);
                provider.session.getContext().setAuthenticationSession(auth);
                if ("access_denied".equals(error)) return callback.cancelled(provider.getConfig());
                if (error != null || code != null && dingCode != null) return fail(400);
                String authorizationCode = code == null && provider instanceof DingTalkIdentityProvider ? dingCode : code;
                if (authorizationCode == null || authorizationCode.isBlank() || authorizationCode.length() > 4096) {
                    return fail(400);
                }
                var context = provider.session.getContext();
                String redirect = org.keycloak.services.Urls.identityProviderAuthnResponse(context.getUri().getBaseUri(),
                        provider.getConfig().getAlias(), context.getRealm().getName()).toString();
                var identity = provider.resolve(authorizationCode, redirect);
                identity.setIdp(provider);
                identity.setAuthenticationSession(auth);
                return callback.authenticated(identity);
            } catch (WebApplicationException e) {
                return e.getResponse();
            } catch (IOException | IllegalArgumentException e) {
                return fail(502);
            }
        }

        private Response fail(int status) {
            event.event(EventType.IDENTITY_PROVIDER_LOGIN).error(Errors.IDENTITY_PROVIDER_LOGIN_FAILURE);
            return ErrorPage.error(provider.session, null, Response.Status.fromStatusCode(status),
                    Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR);
        }
    }
}
