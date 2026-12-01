package io.github.gengdapeng.keycloakcn;

import java.util.ArrayList;
import java.util.List;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordFormFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

public final class CnLoginAuthenticatorFactory extends UsernamePasswordFormFactory {
    @Override public String getId() { return "cn-login"; }
    @Override public String getDisplayType() { return "CN Password & SMS Login"; }
    @Override public String getHelpText() { return "Password, passkey and SMS sign-in on one page."; }
    @Override public boolean isConfigurable() { return true; }
    @Override public Authenticator create(KeycloakSession session) { return new CnLoginAuthenticator(session); }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        var properties = new ArrayList<>(new PhoneOtpAuthenticator().getConfigProperties());
        var mode = BrowserAuthenticator.property("loginIdentifierMode", "Password login identifier", ProviderConfigProperty.LIST_TYPE);
        mode.setDefaultValue("all");
        mode.setOptions(List.of("all", "phone"));
        mode.setHelpText("all (default): username or verified mobile number. phone: verified mobile number. Both allow email when enabled by the realm.");
        properties.add(mode);
        return List.copyOf(properties);
    }
}
