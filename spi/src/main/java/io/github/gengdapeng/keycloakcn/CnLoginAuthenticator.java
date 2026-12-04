package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.util.Objects;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.AuthenticationManager;

public final class CnLoginAuthenticator extends UsernamePasswordForm {
    static final String FRESH_AUTH_METHOD = "cn.freshAuthMethod";
    static final String FRESH_AUTH_SUBJECT = "cn.freshAuthSubject";
    static final String FRESH_AUTH_AT = "cn.freshAuthAt";
    private static final String ACTIVE_TAB = "cn.login.activeTab";

    // The factory creates a fresh authenticator for each invocation.
    private AuthenticationFlowContext context;
    private PhoneOtpAuthenticator.SmsPage smsPage;
    private String enteredPhone;

    CnLoginAuthenticator(KeycloakSession session) {
        super(session);
    }

    static void markFreshAuth(AuthenticationFlowContext context, UserModel user, String method) {
        if (user == null) return;
        var auth = context.getAuthenticationSession();
        auth.setAuthNote(FRESH_AUTH_METHOD, method);
        auth.setAuthNote(FRESH_AUTH_SUBJECT, user.getId());
        auth.setAuthNote(FRESH_AUTH_AT, Long.toString(Instant.now().getEpochSecond()));
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        this.context = context;
        var auth = context.getAuthenticationSession();
        var ticket = activeTicket(context);
        if (isSensitiveAction(auth, ticket)) {
            auth.removeAuthNote(AuthenticationManager.PASSWORD_VALIDATED);
            auth.removeAuthNote(FRESH_AUTH_METHOD);
            auth.removeAuthNote(FRESH_AUTH_SUBJECT);
            auth.removeAuthNote(FRESH_AUTH_AT);
        }
        if (rejectSubjectMismatch(context, ticket)) return;
        super.authenticate(context);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        this.context = context;
        var auth = context.getAuthenticationSession();
        var ticket = activeTicket(context);
        if (rejectSubjectMismatch(context, ticket)) return;
        var form = context.getHttpRequest().getDecodedFormParameters();
        String intent = form.getFirst("intent");
        boolean smsSubmission = "sms".equals(form.getFirst("cnAuthMethod"))
                || "consent_accept".equals(intent)
                || "consent_decline".equals(intent);
        if (smsEnabled(ticket) && (smsSubmission || fixedUserSmsMode(ticket))) {
            auth.setAuthNote(ACTIVE_TAB, "sms");
            PhoneOtpAuthenticator.handleAction(context, page -> {
                smsPage = page;
                // The native challenge prepares Conditional UI before rendering login.ftl.
                context.challenge(challenge(context, null, null));
            });
        } else {
            auth.removeAuthNote(ACTIVE_TAB);
            super.action(context);
        }
    }

    private ActionTicketStore.Ticket activeTicket(AuthenticationFlowContext context) {
        var auth = context.getAuthenticationSession();
        if (auth == null || context.getRealm() == null || auth.getClient() == null) return null;
        String action = auth.getClientNote(Constants.KC_ACTION);
        String param = auth.getClientNote(Constants.KC_ACTION_PARAMETER);
        if (param == null || param.isBlank()) return null;
        ActionTicketStore.Kind expected;
        if (CnUpdatePasswordAction.isUpdatePasswordAia(auth)) {
            expected = ActionTicketStore.Kind.PASSWORD_ACTION;
        } else if (CnPhoneChangeReauthAction.ID.equals(action)) {
            expected = ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH;
        } else {
            return null;
        }
        var ticket = new ActionTicketStore(context.getSession().singleUseObjects()).loadActive(param);
        if (ticket == null || ticket.kind() != expected
                || !Objects.equals(ticket.realmId(), context.getRealm().getId())
                || !Objects.equals(ticket.targetClientId(), auth.getClient().getClientId())) {
            return null;
        }
        return ticket;
    }

    private static boolean isSensitiveAction(org.keycloak.sessions.AuthenticationSessionModel auth,
                                             ActionTicketStore.Ticket ticket) {
        if (auth == null) return false;
        return ticket != null || CnPhoneChangeReauthAction.ID.equals(auth.getClientNote(Constants.KC_ACTION));
    }

    private boolean isPasswordOnlyAction(ActionTicketStore.Ticket ticket) {
        var auth = context.getAuthenticationSession();
        if (auth == null) return false;
        String action = auth.getClientNote(Constants.KC_ACTION);
        if (CnPhoneChangeReauthAction.ID.equals(action)) return true;
        return CnUpdatePasswordAction.isUpdatePasswordAia(auth) && ticket != null && ticket.hasPassword();
    }

    private boolean fixedUserSmsMode(ActionTicketStore.Ticket ticket) {
        var user = context.getUser();
        if (user == null || isPasswordOnlyAction(ticket)) return false;
        if (PhoneAccounts.hasPassword(user)) return false;
        return PhoneOtpAuthenticator.fixedUserPhone(context, PhoneOtpAuthenticator.settings(context)) != null;
    }

    private boolean smsEnabled(ActionTicketStore.Ticket ticket) {
        if (isPasswordOnlyAction(ticket)) return false;
        if (fixedUserSmsMode(ticket)) return true;
        return context.getUser() == null && !isUserAlreadySetBeforeUsernamePasswordAuth(context);
    }

    private boolean rejectSubjectMismatch(AuthenticationFlowContext context, ActionTicketStore.Ticket ticket) {
        var user = context.getUser();
        if (user == null || ticket == null || Objects.equals(ticket.subject(), user.getId())) return false;
        var store = new ActionTicketStore(context.getSession().singleUseObjects());
        store.consume(ticket.ticketId());
        store.saveResult(ticket, "FAILED", false, "subject_mismatch");
        var form = context.form();
        form.setAttribute("cnAccountMismatch", true);
        form.setAttribute("cnSmsTabEnabled", false);
        form.setAttribute("cnPasswordDisabled", true);
        form.setError("cnAccountMismatch");
        context.failureChallenge(AuthenticationFlowError.INVALID_USER, form.createLoginUsernamePassword());
        return true;
    }

    private static String mode(CnSettings settings) {
        return "phone".equals(settings.get("loginIdentifierMode", "all")) ? "phone" : "all";
    }

    @Override
    protected boolean validateForm(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
        boolean valid = validateCredentials(context, formData);
        if (valid && context.getUser() != null) {
            markFreshAuth(context, context.getUser(), "password");
        }
        return valid;
    }

    private boolean validateCredentials(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
        if (isUserAlreadySetBeforeUsernamePasswordAuth(context)) return super.validateForm(context, formData);
        var settings = PhoneOtpAuthenticator.settings(context);
        String input = formData.getFirst("username");
        String publicInput = input == null ? "" : input;
        String raw = publicInput.strip();
        String phone = PhoneOtp.normalize(raw);
        if (phone != null) {
            PhoneAccounts accounts;
            try {
                accounts = new PhoneAccounts(context.getSession(), context.getRealm(),
                        settings.get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE));
            } catch (IllegalArgumentException invalidPhoneConfiguration) {
                return rejectIdentifier(context);
            }
            var users = accounts.lookup(phone);
            if (users.size() == 1 && PhoneAccounts.verified(users.getFirst())) {
                return validatePhonePassword(context, formData, publicInput, users.getFirst());
            }
        }
        if ("phone".equals(mode(settings))) {
            if (context.getRealm().isLoginWithEmailAllowed() && raw.contains("@")) {
                UserModel emailOwner;
                try {
                    emailOwner = context.getSession().users().getUserByEmail(context.getRealm(), raw);
                } catch (ModelDuplicateException ambiguous) {
                    return rejectIdentifier(context);
                }
                if (emailOwner != null) {
                    return validatePhonePassword(context, formData, publicInput, emailOwner);
                }
            }
            return rejectIdentifier(context);
        }
        return super.validateForm(context, formData);
    }

    private boolean validatePhonePassword(AuthenticationFlowContext context, MultivaluedMap<String, String> formData,
                                          String raw, UserModel owner) {
        var realm = context.getRealm();
        var session = context.getSession();
        String username = owner.getUsername();
        // Keycloak looks up email-shaped usernames by email first. Keep the verified owner binding.
        if (username.contains("@") && realm.isLoginWithEmailAllowed()) {
            try {
                var nativeUser = KeycloakModelUtils.findUserByNameOrEmail(session, realm, username);
                if (nativeUser == null || !owner.getId().equals(nativeUser.getId())) return rejectIdentifier(context);
            } catch (ModelDuplicateException ambiguous) {
                return rejectIdentifier(context);
            }
        }
        var resolved = new MultivaluedHashMap<>(formData);
        resolved.putSingle("username", username);
        enteredPhone = raw;
        boolean valid = super.validateForm(context, resolved);
        if (!valid && realm.isBruteForceProtected()) {
            // The flow processor attributes failures AFTER action() returns. Use the canonical
            // name for its lookup, then persist only the public identifier in the auth session.
            var auth = context.getAuthenticationSession();
            auth.setAuthNote(ATTEMPTED_USERNAME, username);
            session.getTransactionManager().enlistPrepare(new AbstractKeycloakTransaction() {
                @Override protected void commitImpl() { auth.setAuthNote(ATTEMPTED_USERNAME, raw); }
                @Override protected void rollbackImpl() {}
            });
        }
        return valid;
    }

    private boolean rejectIdentifier(AuthenticationFlowContext context) {
        context.clearUser();
        context.getAuthenticationSession().removeAuthNote(ATTEMPTED_USERNAME);
        testInvalidUser(context, null);
        return false;
    }

    // UsernamePasswordForm's initial challenge renders directly, unlike its error challenge.
    @Override
    protected Response challenge(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
        var form = context.form();
        if (!formData.isEmpty()) form.setFormData(formData);
        return createLoginForm(form);
    }

    @Override
    protected Response setDuplicateUserChallenge(AuthenticationFlowContext context, String eventError,
            String formError, AuthenticationFlowError flowError) {
        context.getEvent().error(eventError);
        var response = challenge(context, formError, null);
        context.failureChallenge(flowError, response);
        return response;
    }

    @Override
    protected Response createLoginForm(LoginFormsProvider form) {
        var auth = context.getAuthenticationSession();
        var ticket = activeTicket(context);
        if (enteredPhone != null) {
            auth.setAuthNote(ATTEMPTED_USERNAME, enteredPhone);
            var echo = new MultivaluedHashMap<String, String>();
            echo.putSingle("username", enteredPhone);
            String remember = context.getHttpRequest().getDecodedFormParameters().getFirst("rememberMe");
            if (remember != null) echo.putSingle("rememberMe", remember);
            form.setFormData(echo);
        }
        boolean fixedSms = fixedUserSmsMode(ticket);
        boolean enabled = smsEnabled(ticket);
        boolean defaultSms = fixedSms || (enabled && ticket != null
                && ticket.kind() == ActionTicketStore.Kind.PASSWORD_ACTION && !ticket.hasPassword());
        String activeTab = fixedSms ? "sms"
                : enabled && ("sms".equals(auth.getAuthNote(ACTIVE_TAB)) || (defaultSms && auth.getAuthNote(ACTIVE_TAB) == null))
                        ? "sms" : "password";
        form.setAttribute("cnSmsTabEnabled", enabled);
        form.setAttribute("cnPasswordDisabled", fixedSms);
        form.setAttribute("cnActiveTab", activeTab);
        form.setAttribute("cnLoginIdentifierMode", mode(PhoneOtpAuthenticator.settings(context)));
        if (enabled) {
            var page = smsPage == null ? PhoneOtpAuthenticator.initialPage(context) : smsPage;
            page.apply(context, form);
        }
        return super.createLoginForm(form);
    }
}
