package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;

public final class CnLoginAuthenticator extends UsernamePasswordForm {
    private static final String ACTIVE_TAB = "cn.login.activeTab";
    // The factory creates a fresh authenticator for each invocation.
    private AuthenticationFlowContext context;
    private PhoneOtpAuthenticator.SmsPage smsPage;
    private String enteredPhone;

    CnLoginAuthenticator(KeycloakSession session) {
        super(session);
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        this.context = context;
        super.authenticate(context);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        this.context = context;
        var auth = context.getAuthenticationSession();
        var form = context.getHttpRequest().getDecodedFormParameters();
        if (smsEnabled() && "sms".equals(form.getFirst("cnAuthMethod"))) {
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

    private boolean smsEnabled() {
        return context.getUser() == null && !isUserAlreadySetBeforeUsernamePasswordAuth(context);
    }

    private static String mode(CnSettings settings) {
        return "phone".equals(settings.get("loginIdentifierMode", "all")) ? "phone" : "all";
    }

    @Override
    protected boolean validateForm(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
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
        if (enteredPhone != null) {
            auth.setAuthNote(ATTEMPTED_USERNAME, enteredPhone);
            var echo = new MultivaluedHashMap<String, String>();
            echo.putSingle("username", enteredPhone);
            String remember = context.getHttpRequest().getDecodedFormParameters().getFirst("rememberMe");
            if (remember != null) echo.putSingle("rememberMe", remember);
            form.setFormData(echo);
        }
        boolean enabled = smsEnabled();
        form.setAttribute("cnSmsTabEnabled", enabled);
        form.setAttribute("cnActiveTab", enabled && "sms".equals(auth.getAuthNote(ACTIVE_TAB)) ? "sms" : "password");
        form.setAttribute("cnLoginIdentifierMode", mode(PhoneOtpAuthenticator.settings(context)));
        if (enabled) {
            var page = smsPage == null ? PhoneOtpAuthenticator.initialPage(context) : smsPage;
            page.apply(context, form);
        }
        return super.createLoginForm(form);
    }
}
