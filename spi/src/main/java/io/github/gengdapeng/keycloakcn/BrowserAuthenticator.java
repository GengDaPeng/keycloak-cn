package io.github.gengdapeng.keycloakcn;

import java.util.List;
import java.util.Map;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;

abstract class BrowserAuthenticator implements Authenticator, AuthenticatorFactory {
    @Override public Authenticator create(KeycloakSession session) { return this; }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
    @Override public boolean requiresUser() { return false; }
    @Override public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) { return true; }
    @Override public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}
    @Override public String getReferenceCategory() { return null; }
    @Override public boolean isConfigurable() { return true; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public Requirement[] getRequirementChoices() {
        return new Requirement[]{Requirement.REQUIRED, Requirement.ALTERNATIVE, Requirement.DISABLED};
    }

    static Map<String, String> configuration(AuthenticationFlowContext context) {
        var config = context.getAuthenticatorConfig();
        return config == null ? Map.of() : config.getConfig();
    }

    static String scope(AuthenticationFlowContext context) {
        var auth = context.getAuthenticationSession();
        return "browser\n" + context.getRealm().getId() + "\n" + auth.getParentSession().getId()
                + "\n" + auth.getTabId() + "\n" + context.getExecution().getId();
    }

    static ProviderConfigProperty property(String name, String label, String type) {
        var property = new ProviderConfigProperty(name, label,
                "Leave empty to use realm attributes and environment variables.", type, null);
        if (ProviderConfigProperty.PASSWORD.equals(type)) {
            property.setSecret(true);
            property.setHelpText("Use a protected execution setting or inject the secret via the environment.");
        }
        return property;
    }

    static LocalCaptchaService.Challenge newCaptcha(AuthenticationFlowContext context, int ttl) {
        var auth = context.getAuthenticationSession();
        var captcha = new LocalCaptchaService(context.getSession().singleUseObjects());
        String scope = scope(context);
        String note = "cn.captcha." + context.getExecution().getId();
        captcha.consume(scope, auth.getAuthNote(note), null);
        var next = captcha.create(scope, ttl);
        auth.setAuthNote(note, next.challengeId());
        return next;
    }

    static int captchaTtl(CnSettings settings) {
        return settings.integer("captchaTtlSeconds", LocalCaptchaService.DEFAULT_TTL, 1, 900);
    }

    @Override public List<ProviderConfigProperty> getConfigProperties() {
        return List.of(property("captchaTtlSeconds", "Captcha lifetime (seconds)", ProviderConfigProperty.STRING_TYPE));
    }
}
