package io.github.gengdapeng.keycloakcn;

import java.util.Objects;
import org.keycloak.Config;
import org.keycloak.authentication.InitiatedActionSupport;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.managers.AuthenticationManager;

/**
 * Application-initiated action proving fresh current-password authentication for an exact subject during
 * old-phone-unavailable phone change. Never accepts SSO or SMS login as password proof.
 */
public final class CnPhoneChangeReauthAction implements RequiredActionProvider, RequiredActionFactory {
    static final String ID = "cn-phone-change-reauth";

    @Override public String getId() { return ID; }
    @Override public String getDisplayText() { return "CN Phone Change Fresh Password Verification"; }
    @Override public InitiatedActionSupport initiatedActionSupport() { return InitiatedActionSupport.SUPPORTED; }
    @Override public int getMaxAuthAge(KeycloakSession session) { return -1; }
    @Override public boolean isOneTimeAction() { return true; }
    @Override public void evaluateTriggers(RequiredActionContext context) {}
    @Override public RequiredActionProvider create(KeycloakSession session) { return this; }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        verifyAndComplete(context);
    }

    @Override
    public void processAction(RequiredActionContext context) {
        verifyAndComplete(context);
    }

    private void verifyAndComplete(RequiredActionContext context) {
        var auth = context.getAuthenticationSession();
        var user = context.getUser();
        var store = new ActionTicketStore(context.getSession().singleUseObjects());
        String ticketId = auth.getClientNote(Constants.KC_ACTION_PARAMETER);
        var ticket = store.loadActive(ticketId);
        if (ticket == null || ticket.kind() != ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH
                || !Objects.equals(ticket.realmId(), context.getRealm().getId())
                || !Objects.equals(ticket.targetClientId(), auth.getClient().getClientId())) {
            context.failure("cnActionExpired");
            return;
        }
        if (user == null || !Objects.equals(ticket.subject(), user.getId())) {
            store.consume(ticket.ticketId());
            store.saveResult(ticket, "FAILED", false, "subject_mismatch");
            context.failure("cnAccountMismatch");
            return;
        }
        boolean freshPassword = Objects.equals(user.getId(), auth.getAuthNote(CnLoginAuthenticator.FRESH_AUTH_SUBJECT))
                && "password".equals(auth.getAuthNote(CnLoginAuthenticator.FRESH_AUTH_METHOD))
                && "true".equals(auth.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED));
        if (!freshPassword) {
            store.saveResult(ticket, "FAILED", false, "password_reauth_required");
            context.failure("cnActionExpired");
            return;
        }
        if (!store.consume(ticket.ticketId())) {
            context.failure("cnActionExpired");
            return;
        }
        ActionTicketStore.afterCommit(context.getSession(),
                objects -> new ActionTicketStore(objects).saveResult(ticket, "VERIFIED", false, ""));
        context.success();
    }
}
