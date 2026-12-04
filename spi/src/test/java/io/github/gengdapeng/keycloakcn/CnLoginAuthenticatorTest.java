package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME;
import static org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator.USER_SET_BEFORE_USERNAME_PASSWORD_AUTH;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.mockito.ArgumentCaptor;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.common.Profile;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.hash.PasswordHashProvider;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.keycloak.userprofile.UserProfileProvider;

class CnLoginAuthenticatorTest {
    private static final String PHONE = "13900001001";
    private final AuthenticationFlowContext context = mock(RETURNS_DEEP_STUBS);
    private final UserModel owner = mock(RETURNS_DEEP_STUBS);
    private final LoginFormsProvider form = mock(RETURNS_SELF);
    private final Response response = mock();
    private final MultivaluedHashMap<String, String> post = new MultivaluedHashMap<>();
    private final Map<String, String> notes = new HashMap<>();
    private RealmModel realm;
    private KeycloakSession session;

    @BeforeAll static void enableDefaultFeatures() { Profile.configure(); }
    @AfterAll static void clearFeatures() { Profile.reset(); }

    @BeforeEach void setup() {
        session = context.getSession();
        realm = context.getRealm();
        when(context.getUser()).thenReturn(null);
        when(context.getAuthenticatorConfig()).thenReturn(null);
        when(context.form()).thenReturn(form);
        when(form.createLoginUsernamePassword()).thenReturn(response);
        when(context.getHttpRequest().getDecodedFormParameters()).thenReturn(post);
        when(session.getContext().getRealm()).thenReturn(null);
        when(session.singleUseObjects()).thenReturn(new TestState());
        doReturn(null).when(session).getProvider(InfinispanConnectionProvider.class);
        doReturn(mock(PasswordHashProvider.class)).when(session).getProvider(PasswordHashProvider.class);
        var profile = mock(UserProfileProvider.class);
        doReturn(profile).when(session).getProvider(UserProfileProvider.class);
        when(profile.getConfiguration()).thenReturn(new UPConfig());
        when(realm.getAttribute("cn_login_identifier_mode")).thenReturn("phone");
        var auth = context.getAuthenticationSession();
        when(auth.getAuthNote(anyString())).thenAnswer(call -> notes.get(call.getArgument(0)));
        doAnswer(call -> notes.put(call.getArgument(0), call.getArgument(1))).when(auth).setAuthNote(anyString(), anyString());
        doAnswer(call -> notes.remove(call.getArgument(0))).when(auth).removeAuthNote(anyString());
        when(owner.getUsername()).thenReturn("demo");
        when(owner.isEnabled()).thenReturn(true);
        when(owner.getAttributeStream("phone_number")).thenAnswer(call -> Stream.of(PHONE));
        when(owner.getAttributeStream(PhoneAccounts.VERIFIED)).thenAnswer(call -> Stream.of("true"));
        when(session.users().searchForUserByUserAttributeStream(realm, "phone_number", PHONE)).thenAnswer(call -> Stream.of(owner));
        when(session.users().getUserByUsername(realm, "demo")).thenReturn(owner);
        when(session.users().getUserByEmail(realm, "demo@example.test")).thenReturn(owner);
        when(owner.credentialManager().isConfiguredFor(PasswordCredentialModel.TYPE)).thenReturn(true);
        when(owner.credentialManager().isValid(any(CredentialInput.class))).thenAnswer(call ->
                "correct".equals(call.<CredentialInput>getArgument(0).getChallengeResponse()));
    }

    private void submit(String identifier, String password) {
        post.putSingle("username", identifier);
        post.putSingle("password", password);
        new CnLoginAuthenticatorFactory().create(session).action(context);
    }

    @ParameterizedTest
    @CsvSource({
        "phone, false, 13900001001",
        "phone, true, demo@example.test",
        "all, true, 13900001001",
        "all, true, demo",
        "all, true, demo@example.test",
        "invalid-setting, false, demo"
    })
    void nativePasswordSuccess(String mode, boolean email, String identifier) {
        when(realm.getAttribute("cn_login_identifier_mode")).thenReturn(mode);
        when(realm.isLoginWithEmailAllowed()).thenReturn(email);
        submit(identifier, "correct");
        verify(context).setUser(owner);
        verify(context).success("password");
        assertEquals(identifier, post.getFirst("username"));
    }

    @Test void wrongPasswordRendersOnlyTheEnteredPhone() {
        String entered = " " + PHONE + " ";
        when(form.createLoginUsernamePassword()).thenAnswer(call -> {
            assertEquals(entered, notes.get(ATTEMPTED_USERNAME));
            return response;
        });
        submit(entered, "wrong");
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, response);
        verify(form).setFormData(argThat(data -> entered.equals(data.getFirst("username")) && !data.containsKey("password")));
        verify(form).setAttribute("cnSmsTabEnabled", true);
        verify(form).setAttribute("cnActiveTab", "password");
        assertEquals(entered, notes.get(ATTEMPTED_USERNAME));
    }

    @Test void phoneModeEmailRejectsUsernameContainingAt() {
        when(realm.isLoginWithEmailAllowed()).thenReturn(true);
        var namedAt = mock(UserModel.class, RETURNS_DEEP_STUBS);
        when(namedAt.getUsername()).thenReturn("staff@local");
        when(namedAt.isEnabled()).thenReturn(true);
        when(session.users().getUserByUsername(realm, "staff@local")).thenReturn(namedAt);
        when(session.users().getUserByEmail(realm, "staff@local")).thenReturn(null);
        when(namedAt.credentialManager().isValid(any(CredentialInput.class))).thenReturn(true);
        submit("staff@local", "correct");
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_USER, response);
        verify(context, never()).success(anyString());
    }

    @Test void protectedRealmRendersPhoneAndPersistsPhoneAfterOfficialFailureAccounting() {
        when(realm.isBruteForceProtected()).thenReturn(true);
        when(form.createLoginUsernamePassword()).thenAnswer(call -> {
            assertEquals(PHONE, notes.get(ATTEMPTED_USERNAME));
            return response;
        });
        submit(PHONE, "wrong");
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, response);
        assertEquals("demo", notes.get(ATTEMPTED_USERNAME));
        var prepare = ArgumentCaptor.forClass(KeycloakTransaction.class);
        verify(session.getTransactionManager()).enlistPrepare(prepare.capture());
        prepare.getValue().begin();
        prepare.getValue().commit();
        assertEquals(PHONE, notes.get(ATTEMPTED_USERNAME));
    }

    @Test void nativeEmailLookupCannotChangeTheOwnerOfTheVerifiedPhone() {
        when(realm.isLoginWithEmailAllowed()).thenReturn(true);
        when(owner.getId()).thenReturn("phone-owner");
        when(owner.getUsername()).thenReturn("collision@example.test");
        var other = mock(UserModel.class);
        when(other.getId()).thenReturn("email-owner");
        when(session.users().getUserByEmail(realm, "collision@example.test")).thenReturn(other);
        submit(PHONE, "correct");
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_USER, response);
        verify(context, never()).success(anyString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"unverified", "duplicate", "missing", "misconfigured", "demo", "demo@example.test"})
    void phoneModeRejectsWithNativeInvalidUser(String kind) {
        String identifier = PHONE;
        switch (kind) {
            case "unverified" -> when(owner.getAttributeStream(PhoneAccounts.VERIFIED)).thenReturn(Stream.of("false"));
            case "duplicate" -> when(session.users().searchForUserByUserAttributeStream(realm, "phone_number", PHONE))
                    .thenReturn(Stream.of(owner, owner));
            case "misconfigured" -> when(realm.getAttribute("cn_sms_phone_attribute")).thenReturn("username");
            case "missing" -> identifier = "13900001002";
            default -> identifier = kind;
        }
        submit(identifier, "correct");
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_USER, response);
        verify(form).addError(argThat(error -> "invalidUserMessage".equals(error.getMessage()) && "username".equals(error.getField())));
        verify(context, never()).success(anyString());
    }

    @Test void allModeFallsBackToNumericUsername() {
        when(realm.getAttribute("cn_login_identifier_mode")).thenReturn("all");
        when(owner.getAttributeStream(PhoneAccounts.VERIFIED)).thenReturn(Stream.of("false"));
        when(session.users().getUserByUsername(realm, PHONE)).thenReturn(owner);
        submit(PHONE, "correct");
        verify(context).success("password");
    }

    @Test void smsVerificationRedisplaysLoginWithFreshCaptcha() {
        post.putSingle("cnAuthMethod", "sms");
        post.putSingle("phone", PHONE);
        post.putSingle("otp", "123456");
        new CnLoginAuthenticator(session).action(context);
        assertFieldError("otp", "cnOtpRequired");
        verify(form).setAttribute("cnActiveTab", "sms");
        verify(form).setAttribute("cnPhone", PHONE);
        verify(form).setAttribute(eq("cnCaptchaImage"), startsWith("data:image/png;base64,"));
        verify(context).challenge(response);
        verify(context, never()).success(anyString());
    }

    private void assertFieldError(String field, String key) {
        verify(form).addError(argThat(message -> field.equals(message.getField()) && key.equals(message.getMessage())));
        verify(form, never()).setError(key);
    }

    @ParameterizedTest @CsvSource({
        "cnPhoneInvalid, phone", "cnPhoneUnavailable, phone", "cnCaptchaInvalid, captcha",
        "cnOtpRequired, otp", "cnOtpInvalid, otp", "cnOtpLocked, otp", "cnOtpExpired, otp",
        "cnRegistrationConfirm, confirmRegistration"
    })
    void smsHtmlAssignsErrorToControl(String key, String field) {
        new PhoneOtpAuthenticator.SmsPage(PHONE, key, false, false).apply(context, form);
        assertFieldError(field, key);
    }

    @ParameterizedTest @ValueSource(strings = {"cnSendCooldown", "cnSmsUnavailable"})
    void smsFlowErrorsRemainGlobal(String key) {
        var page = new PhoneOtpAuthenticator.SmsPage(PHONE, key, false, false);
        page.apply(context, form);
        verify(form).setError(key);
        verify(form, never()).addError(any());
        assertNull(page.response(context).field());
    }

    @Test void smsSentIsGlobalSuccess() {
        new PhoneOtpAuthenticator.SmsPage(PHONE, null, true, false).apply(context, form);
        verify(form).setSuccess("cnOtpSent");
        verify(form, never()).addError(any());
    }

    @Test void standaloneCaptchaHtmlAssignsErrorToControl() {
        new LocalCaptchaAuthenticator().action(context);
        assertFieldError("captcha", "cnCaptchaInvalid");
    }

    private CaptchaActionResponse captchaAction(String provider, String intent) {
        post.putSingle("intent", intent);
        post.putSingle("cnAuthMethod", "sms");
        when(context.getHttpRequest().getHttpHeaders().getHeaderString("Accept")).thenReturn("text/plain, application/json");
        when(context.getHttpRequest().getHttpHeaders().getHeaderString("X-Requested-With")).thenReturn("fetch");
        when(context.generateAccessCode()).thenReturn("next-code");
        var next = URI.create("https://example.test/login-actions/authenticate?session_code=next-code");
        when(context.getActionUrl("next-code")).thenReturn(next);
        switch (provider) {
            case "combined" -> new CnLoginAuthenticator(session).action(context);
            case "sms" -> new PhoneOtpAuthenticator().action(context);
            case "captcha" -> new LocalCaptchaAuthenticator().action(context);
            default -> throw new AssertionError(provider);
        }
        var challenge = ArgumentCaptor.forClass(Response.class);
        verify(context).challenge(challenge.capture());
        verify(context).generateAccessCode();
        verify(context, never()).form();
        if (provider.equals("combined")) assertEquals("sms", notes.get("cn.login.activeTab"));
        var json = challenge.getValue();
        assertEquals(200, json.getStatus());
        assertEquals("application/json", json.getMediaType().toString());
        assertEquals("no-store", json.getHeaderString("Cache-Control"));
        assertEquals(next.toString(), json.getHeaderString("X-Login-Action"));
        var result = assertInstanceOf(CaptchaActionResponse.class, json.getEntity());
        assertTrue(result.captchaImage().startsWith("data:image/png;base64,"));
        assertEquals(result.challengeId(), notes.get("cn.captcha." + context.getExecution().getId()));
        return result;
    }

    @ParameterizedTest @ValueSource(strings = {"combined", "sms", "captcha"})
    void jsonRefreshReplacesSingleUseChallenge(String provider) {
        var previous = BrowserAuthenticator.newCaptcha(context, 90);
        post.putSingle("phone", PHONE);
        var result = captchaAction(provider, "refresh");
        assertNotEquals(previous.challengeId(), result.challengeId());
        assertFalse(session.singleUseObjects().contains(LocalCaptchaService.key(BrowserAuthenticator.scope(context), previous.challengeId())));
        assertEquals(provider.equals("captcha") ? "" : PHONE, result.phone());
        assertEquals(0, result.cooldownSeconds());
        assertEquals("ok", result.status());
        assertNull(result.messageKey());
        assertNull(result.field());
    }

    @ParameterizedTest @CsvSource({"sms, commit", "combined, rollback"})
    void jsonSendSharesOtpStateAndDeliversOnlyAfterCommit(String provider, String outcome) {
        when(realm.getId()).thenReturn("realm");
        when(context.getConnection().getRemoteAddr()).thenReturn("127.0.0.1");
        when(owner.getId()).thenReturn("owner");
        var executors = mock(ExecutorsProvider.class);
        doReturn(executors).when(session).getProvider(ExecutorsProvider.class);
        var executor = mock(java.util.concurrent.ExecutorService.class);
        when(executors.getExecutor("cn-login-sms")).thenReturn(executor);
        String id = Crypto.randomHex(16);
        session.singleUseObjects().put(LocalCaptchaService.key(BrowserAuthenticator.scope(context), id), 60, Map.of(
                "hash", LocalCaptchaService.digest(id, "ABCDE"), "until", Long.toString(java.time.Instant.now().getEpochSecond() + 60)));
        post.putSingle("challengeId", id);
        post.putSingle("captcha", "ABCDE");
        post.putSingle("phone", PHONE);
        var result = captchaAction(provider, "send");
        assertEquals("sent", result.status(), result.messageKey());
        assertEquals("cnOtpSent", result.messageKey());
        assertNull(result.field());
        assertEquals(PHONE, result.phone());
        assertTrue(result.cooldownSeconds() > 0 && result.cooldownSeconds() <= 60);
        assertNotNull(notes.get("cn.otp"));
        var tx = ArgumentCaptor.forClass(KeycloakTransaction.class);
        verify(session.getTransactionManager()).enlistAfterCompletion(tx.capture());
        verifyNoInteractions(executor);
        tx.getValue().begin();
        if (outcome.equals("commit")) {
            tx.getValue().commit();
            verify(executor).execute(any());
        } else {
            tx.getValue().rollback();
            verifyNoInteractions(executor);
        }
    }

    @ParameterizedTest @CsvSource({"sms, invalid, cnPhoneInvalid, phone", "combined, 13900001001, cnCaptchaInvalid, captcha"})
    void jsonSendKeepsValidationErrors(String provider, String phone, String error, String field) {
        post.putSingle("phone", phone);
        var result = captchaAction(provider, "send");
        assertEquals("error", result.status());
        assertEquals(error, result.messageKey());
        assertEquals(field, result.field());
        assertNull(notes.get("cn.otp"));
    }

    @ParameterizedTest @CsvSource({
        "refresh, application/json, XMLHttpRequest", "send, text/html, fetch",
        "verify, application/json, fetch", "login, application/json, fetch"
    })
    void htmlChallengesRemainAvailable(String intent, String accept, String requestedWith) {
        post.putSingle("intent", intent);
        when(context.getHttpRequest().getHttpHeaders().getHeaderString("Accept")).thenReturn(accept);
        when(context.getHttpRequest().getHttpHeaders().getHeaderString("X-Requested-With")).thenReturn(requestedWith);
        new PhoneOtpAuthenticator().action(context);
        verify(form).createForm("cn-phone-login.ftl");
        new LocalCaptchaAuthenticator().action(context);
        verify(form).createForm("cn-local-captcha.ftl");
        verify(context, never()).generateAccessCode();
    }

    @Test void boundUserConfirmsPasswordEvenWhenThePostSelectsSms() {
        when(context.getUser()).thenReturn(owner);
        notes.put(USER_SET_BEFORE_USERNAME_PASSWORD_AUTH, "true");
        post.putSingle("cnAuthMethod", "sms");
        submit("", "wrong");
        verify(form).setAttribute("cnSmsTabEnabled", false);
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, response);
    }

    @Test void passwordlessBoundUserReauthenticatesViaFixedPhoneSms() {
        when(session.getContext().getRealm()).thenReturn(realm);
        when(owner.getId()).thenReturn("user-nopass");
        when(owner.credentialManager().isConfiguredFor(PasswordCredentialModel.TYPE)).thenReturn(false);
        when(context.getUser()).thenReturn(owner);
        notes.put(USER_SET_BEFORE_USERNAME_PASSWORD_AUTH, "true");
        new CnLoginAuthenticatorFactory().create(session).authenticate(context);
        verify(form).setAttribute("cnSmsTabEnabled", true);
        verify(form).setAttribute("cnPasswordDisabled", true);
        verify(form).setAttribute("cnActiveTab", "sms");
        verify(form).setAttribute("cnFixedPhoneMasked", "139****1001");
    }

    @Test void ssoSubjectMismatchBlocksActionTicketBeforeRenderingForm() {
        when(session.getKeycloakSessionFactory()).thenReturn(null);
        var auth = context.getAuthenticationSession();
        var client = mock(ClientModel.class);
        when(client.getClientId()).thenReturn("jwxt-web");
        when(auth.getClient()).thenReturn(client);
        when(realm.getId()).thenReturn("realm-1");
        when(owner.getId()).thenReturn("user-b");
        when(context.getUser()).thenReturn(owner);

        var store = new ActionTicketStore(session.singleUseObjects());
        var ticket = store.issue(ActionTicketStore.Kind.PASSWORD_ACTION, "realm-1", "bff", "jwxt-web",
                "user-a", "WEB", "login-ref-1", "op-pwd-1", "", "", true, 300);
        when(auth.getClientNote(Constants.KC_ACTION)).thenReturn(UserModel.RequiredAction.UPDATE_PASSWORD.name());
        when(auth.getClientNote(Constants.KC_ACTION_PARAMETER)).thenReturn(ticket.ticketId());
        notes.put(AuthenticationManager.PASSWORD_VALIDATED, "true");

        new CnLoginAuthenticatorFactory().create(session).authenticate(context);
        assertNull(notes.get(AuthenticationManager.PASSWORD_VALIDATED));
        verify(form).setAttribute("cnAccountMismatch", true);
        verify(form).setAttribute("cnPasswordDisabled", true);
        verify(form).setError("cnAccountMismatch");
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_USER, response);
        assertNull(store.loadActive(ticket.ticketId()));
        assertEquals("subject_mismatch", store.loadResult(ticket.ticketId()).reason());
    }

    @Test void phoneChangeReauthForcesPasswordOnlyTab() {
        when(session.getContext().getRealm()).thenReturn(realm);
        var auth = context.getAuthenticationSession();
        var client = mock(ClientModel.class);
        when(client.getClientId()).thenReturn("jwxt-web");
        when(auth.getClient()).thenReturn(client);
        when(realm.getId()).thenReturn("realm-1");
        var store = new ActionTicketStore(session.singleUseObjects());
        var ticket = store.issue(ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH, "realm-1", "bff", "jwxt-web",
                "user-a", "WEB", "login-ref-1", "op-chg-1", PHONE, "rev-1", true, 300);
        when(auth.getClientNote(Constants.KC_ACTION)).thenReturn(CnPhoneChangeReauthAction.ID);
        when(auth.getClientNote(Constants.KC_ACTION_PARAMETER)).thenReturn(ticket.ticketId());

        new CnLoginAuthenticatorFactory().create(session).authenticate(context);
        verify(form).setAttribute("cnSmsTabEnabled", false);
        verify(form).setAttribute("cnActiveTab", "password");
    }

    @Test void combinedFactoryKeepsAllSmsSecretsAndConfiguration() {
        var shared = new PhoneOtpAuthenticator().getConfigProperties();
        var combined = new CnLoginAuthenticatorFactory().getConfigProperties();
        assertEquals(shared.size() + 1, combined.size());
        for (var property : shared) {
            var copy = combined.stream().filter(p -> p.getName().equals(property.getName())).findFirst().orElseThrow();
            assertEquals(property.isSecret(), copy.isSecret());
        }
        for (String key : List.of("accessKeyId", "accessKeySecret", "aliyunAccessKeySecret", "webhookSecret", "consentSecret")) {
            assertTrue(combined.stream().anyMatch(p -> p.getName().equals(key) && p.isSecret()));
        }
        var key = "loginIdentifierMode";
        var env = Map.of("KC_CN_LOGIN_IDENTIFIER_MODE", "phone");
        var attrs = Map.of("cn_login_identifier_mode", "all");
        assertEquals("phone", new CnSettings("sms", Map.of(), Map.<String,String>of()::get, env::get).get(key, "all"));
        assertEquals("all", new CnSettings("sms", Map.of(), attrs::get, env::get).get(key, "all"));
        assertEquals("phone", new CnSettings("sms", Map.of(key, "phone"), attrs::get, env::get).get(key, "all"));
    }
}
