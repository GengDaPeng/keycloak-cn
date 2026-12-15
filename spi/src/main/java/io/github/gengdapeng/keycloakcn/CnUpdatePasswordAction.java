package io.github.gengdapeng.keycloakcn;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.requiredactions.UpdatePassword;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.cache.CachedUserModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Extends Keycloak's built-in UPDATE_PASSWORD required action with server-side subject binding and fresh
 * authentication enforcement for application-initiated password set/update flows, while preserving standard
 * admin-forced required actions and standalone deployments.
 */
public final class CnUpdatePasswordAction extends UpdatePassword {
    @Override
    public int order() {
        return 10;
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return this;
    }

    @Override
    public int getMaxAuthAge(KeycloakSession session) {
        var auth = session.getContext().getAuthenticationSession();
        var realm = session.getContext().getRealm();
        if (auth != null && realm != null && requiresTicket(realm, auth)) {
            return -1;
        }
        return super.getMaxAuthAge(session);
    }

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        if (!requiresTicket(context.getRealm(), context.getAuthenticationSession())) {
            boolean hasPassword = PhoneAccounts.hasPassword(context.getUser());
            context.form().setAttribute("cnPasswordMode", hasPassword ? "update" : "set");
            super.requiredActionChallenge(context);
            return;
        }
        var verified = verifyContext(context, false);
        if (verified == null) return;
        boolean hasPassword = verified.hasPassword() || PhoneAccounts.hasPassword(context.getUser());
        context.form().setAttribute("cnPasswordMode", hasPassword ? "update" : "set");
        super.requiredActionChallenge(context);
    }

    @Override
    public void processAction(RequiredActionContext context) {
        var formData = context.getHttpRequest().getDecodedFormParameters();
        boolean logoutOtherSessions = "on".equals(formData.getFirst("logout-sessions"));
        if (!requiresTicket(context.getRealm(), context.getAuthenticationSession())) {
            boolean hasPassword = PhoneAccounts.hasPassword(context.getUser());
            context.form().setAttribute("cnPasswordMode", hasPassword ? "update" : "set");
            context.form().setAttribute("cnLogoutOtherSessions", logoutOtherSessions);
            super.processAction(context);
            return;
        }
        var verified = verifyContext(context, true);
        if (verified == null) return;

        boolean hasPassword = verified.hasPassword() || PhoneAccounts.hasPassword(context.getUser());
        context.form().setAttribute("cnPasswordMode", hasPassword ? "update" : "set");
        context.form().setAttribute("cnLogoutOtherSessions", logoutOtherSessions);

        super.processAction(context);
        if (context.getStatus() != RequiredActionContext.Status.SUCCESS) return;

        long completedAt = Instant.now().getEpochSecond();
        var user = context.getUser();
        var target = user instanceof CachedUserModel cached ? cached.getDelegateForUpdate() : user;
        PhoneNumberStore.recordPasswordOperation(context.getSession(), context.getRealm(), target,
                verified.subject(), verified.callerClientId(), verified.ticketId(), verified.operationId(),
                completedAt, logoutOtherSessions);
        PhoneNumberStore.flushJpa(context.getSession());
        var store = new ActionTicketStore(context.getSession().singleUseObjects());
        if (!store.consume(verified.ticketId())) {
            context.getSession().getTransactionManager().setRollbackOnly();
            context.failure("cnActionExpired");
            return;
        }
        ActionTicketStore.afterCommit(context.getSession(),
                objects -> new ActionTicketStore(objects).saveResult(verified, "COMPLETED", logoutOtherSessions, "", completedAt));
    }

    @Override
    public void initiatedActionCanceled(KeycloakSession session, AuthenticationSessionModel authSession) {
        if (authSession == null || !isUpdatePasswordAia(authSession)) return;
        String ticketId = authSession.getClientNote(Constants.KC_ACTION_PARAMETER);
        if (!ActionTicketStore.validId(ticketId)) return;
        var realm = session.getContext().getRealm();
        var client = authSession.getClient();
        var user = authSession.getAuthenticatedUser();
        var store = new ActionTicketStore(session.singleUseObjects());
        var ticket = store.loadActive(ticketId);
        if (ticket != null && ticket.kind() == ActionTicketStore.Kind.PASSWORD_ACTION
                && realm != null && Objects.equals(ticket.realmId(), realm.getId())
                && client != null && Objects.equals(ticket.targetClientId(), client.getClientId())
                && (user == null || Objects.equals(ticket.subject(), user.getId()))) {
            store.cancel(session, ticket);
        }
    }

    static boolean isUpdatePasswordAia(AuthenticationSessionModel auth) {
        return auth != null && UserModel.RequiredAction.UPDATE_PASSWORD.name().equals(auth.getClientNote(Constants.KC_ACTION));
    }

    private static boolean requiresTicket(RealmModel realm, AuthenticationSessionModel auth) {
        if (!isUpdatePasswordAia(auth)) return false;
        String param = auth.getClientNote(Constants.KC_ACTION_PARAMETER);
        if (param != null && !param.isBlank()) return true;
        return new CnSettings("password_action", Map.of(), realm).flag("requireTicket", false);
    }

    private ActionTicketStore.Ticket verifyContext(RequiredActionContext context, boolean serializeWrite) {
        var auth = context.getAuthenticationSession();
        var user = context.getUser();
        var store = new ActionTicketStore(context.getSession().singleUseObjects());
        String ticketId = auth.getClientNote(Constants.KC_ACTION_PARAMETER);
        var ticket = store.loadActive(ticketId);
        if (ticket == null || ticket.kind() != ActionTicketStore.Kind.PASSWORD_ACTION
                || !Objects.equals(ticket.realmId(), context.getRealm().getId())
                || !Objects.equals(ticket.targetClientId(), auth.getClient().getClientId())) {
            context.failure("cnActionExpired");
            return null;
        }
        if (user == null || !Objects.equals(ticket.subject(), user.getId())) {
            store.fail(context.getSession(), ticket, "subject_mismatch");
            context.failure("cnAccountMismatch");
            return null;
        }
        // Always serialize ticketed password writes per subject so both first-set TOCTOU and concurrent cn_pwd_op merges are atomic.
        boolean dbHasPassword = serializeWrite
                && PhoneNumberStore.lockPasswordActionAndHasPassword(context.getSession(), context.getRealm(), user.getId());
        String freshSubject = auth.getAuthNote(CnLoginAuthenticator.FRESH_AUTH_SUBJECT);
        String freshMethod = auth.getAuthNote(CnLoginAuthenticator.FRESH_AUTH_METHOD);
        boolean requiresPassword = ticket.hasPassword() || PhoneAccounts.hasPassword(user) || dbHasPassword;
        boolean fresh = Objects.equals(user.getId(), freshSubject) && (requiresPassword
                ? "password".equals(freshMethod) && "true".equals(auth.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED))
                : "sms".equals(freshMethod) || "password".equals(freshMethod));
        if (!fresh) {
            store.fail(context.getSession(), ticket, "reauth_required");
            context.failure("cnActionExpired");
            return null;
        }
        return ticket;
    }
}
