package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.component.ComponentModel;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.keycloak.services.managers.AppAuthManager.BearerTokenAuthenticator;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.storage.UserStorageProvider;
import org.keycloak.userprofile.UserProfileProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

class AppAuthResourceTest {
    private static final String PHONE = "13900001800";
    private static final String REF = "Signup_01";
    private static final String CODE = "123456";
    private static final String KEY = "cn:app-auth:otp:" + Crypto.sha256("realm\nbff\n" + PHONE);
    private final TestState.Time clock = new TestState.Time();
    private final TestState cache = new TestState(clock);
    private final KeycloakSession session = mock(RETURNS_DEEP_STUBS);
    private final RealmModel realm = mock();
    private final ClientModel client = mock();
    private final UserModel service = mock();
    private final UserModel user = mock();
    private final SmsSender sender = mock();
    private final AccessToken token = new AccessToken();
    private final Map<String, String> config = new HashMap<>();
    private final AppAuthResource api = new AppAuthResource(session);
    private AuthResult auth;
    private boolean tokenError;
    private boolean localOwner = true;
    private boolean occupied;
    private boolean flushError;
    private MockedConstruction<BearerTokenAuthenticator> bearers;
    private MockedConstruction<PhoneNumberStore> stores;
    private MockedConstruction<EventBuilder> events;
    private MockedStatic<SmsSenders> senders;

    @BeforeEach void setup() {
        when(session.users()).thenReturn(mock(UserProvider.class));
        when(session.singleUseObjects()).thenReturn(cache);
        when(session.getKeycloakSessionFactory()).thenReturn(null);
        doReturn(null).when(session).getProvider(InfinispanConnectionProvider.class);
        when(session.getContext().getRealm()).thenReturn(realm);
        when(realm.getId()).thenReturn("realm");
        when(realm.isEnabled()).thenReturn(true);
        when(realm.getAttribute(anyString())).thenAnswer(call -> config.get(call.getArgument(0)));
        config.put("cn_app_auth_clients", "another, bff ");
        when(client.getId()).thenReturn("internal");
        when(client.getClientId()).thenReturn("bff");
        when(client.isEnabled()).thenReturn(true);
        when(client.isServiceAccountsEnabled()).thenReturn(true);
        when(service.isServiceAccount()).thenReturn(true);
        when(service.getServiceAccountClientLink()).thenReturn("internal");
        token.issuedFor("bff");
        auth = new AuthResult(service, null, token, client);
        var profile = mock(UserProfileProvider.class);
        doReturn(profile).when(session).getProvider(UserProfileProvider.class);
        when(profile.getConfiguration()).thenReturn(new UPConfig());
        when(user.getId()).thenReturn("subject");
        when(user.isEnabled()).thenReturn(true);
        when(user.getAttributeStream(PhoneAccounts.DEFAULT_ATTRIBUTE)).thenAnswer(call -> Stream.of(PHONE));
        when(user.getAttributeStream(PhoneAccounts.VERIFIED)).thenAnswer(call -> Stream.of("true"));
        when(session.users().getUserByUsername(realm, REF)).thenReturn(null);
        when(session.users().addUser(realm, REF)).thenReturn(user);
        bearers = mockConstruction(BearerTokenAuthenticator.class, withSettings().defaultAnswer(RETURNS_SELF),
                (bearer, unused) -> when(bearer.authenticate()).thenAnswer(call -> {
                    if (tokenError) throw new WebApplicationException(401);
                    return auth;
                }));
        stores = mockConstruction(PhoneNumberStore.class, (store, unused) -> {
            when(store.verifiedLoginOwner("subject", PHONE)).thenAnswer(call -> localOwner);
            when(store.readVerifiedLoginOwner("subject", PHONE)).thenAnswer(call -> localOwner);
            when(store.occupiedByOther(PHONE, null)).thenAnswer(call -> occupied);
            doAnswer(call -> {
                if (flushError) throw new IllegalStateException("write failed");
                return null;
            }).when(store).flush();
        });
        events = mockConstruction(EventBuilder.class, withSettings().defaultAnswer(RETURNS_SELF));
        senders = mockStatic(SmsSenders.class);
        senders.when(() -> SmsSenders.create(any())).thenReturn(sender);
    }

    @AfterEach void closeMocks() {
        senders.close();
        events.close();
        stores.close();
        bearers.close();
    }

    private static Response call(Supplier<Response> request, int status) {
        Response response;
        try { response = request.get(); }
        catch (WebApplicationException e) { response = e.getResponse(); }
        assertEquals(status, response.getStatus());
        assertEquals("no-store", response.getHeaderString("Cache-Control"));
        assertEquals("application/json", response.getMediaType().toString());
        return response;
    }

    private static void error(Supplier<Response> request, int status, String error) {
        assertEquals(Map.of("error", error), call(request, status).getEntity());
    }

    @ParameterizedTest
    @ValueSource(strings = {"realm", "disabledRealm", "absent", "invalid", "client", "disabledClient", "public",
            "serviceDisabled", "human", "foreignService", "azp", "emptyList", "unlisted"})
    void authorization(String reason) {
        switch (reason) {
            case "realm" -> when(session.getContext().getRealm()).thenReturn(null);
            case "disabledRealm" -> when(realm.isEnabled()).thenReturn(false);
            case "absent" -> auth = null;
            case "invalid" -> tokenError = true;
            case "client" -> auth = new AuthResult(service, null, token, null);
            case "disabledClient" -> when(client.isEnabled()).thenReturn(false);
            case "public" -> when(client.isPublicClient()).thenReturn(true);
            case "serviceDisabled" -> when(client.isServiceAccountsEnabled()).thenReturn(false);
            case "human" -> when(service.isServiceAccount()).thenReturn(false);
            case "foreignService" -> when(service.getServiceAccountClientLink()).thenReturn("another-client");
            case "azp" -> token.issuedFor("another");
            case "emptyList" -> config.clear();
            case "unlisted" -> config.put("cn_app_auth_clients", "bff-suffix");
        }
        if (reason.equals("absent") || reason.equals("invalid")) {
            var response = call(api::status, 401);
            assertEquals(Map.of("error", "token_required"), response.getEntity());
            assertEquals("Bearer", response.getHeaderString("WWW-Authenticate"));
        } else {
            error(api::status, 403, reason.equals("realm") || reason.equals("disabledRealm") ? "realm_unavailable" : "client_forbidden");
        }
    }

    @Test void statusDefaultsAndConfiguredAudience() {
        assertEquals(Map.of("available", true, "registrationEnabled", false, "captchaPolicy", "always"),
                call(api::status, 200).getEntity());
        verify(bearers.constructed().getFirst()).setAudience("cn-app-auth");
        config.put("cn_app_auth_audience", "private-api");
        call(api::status, 200);
        verify(bearers.constructed().getLast()).setAudience("private-api");
    }

    @ParameterizedTest
    @CsvSource({"cn_app_auth_allow_registration,yes", "cn_app_auth_captcha_policy,sometimes",
            "cn_app_auth_captcha_free_sends,-1", "cn_app_auth_captcha_free_sends,21",
            "cn_app_auth_captcha_window_seconds,59", "cn_app_auth_captcha_window_seconds,86401",
            "cn_sms_phone_attribute,username"})
    void invalidConfiguration(String setting, String value) {
        config.put("cn_app_auth_captcha_policy", "risk");
        config.put(setting, value);
        error(api::status, 503, "unavailable");
        error(() -> send(PHONE, "source", null, null), 503, "unavailable");
    }

    @Test void userWritablePhoneProfileFailsClosed() {
        var profile = new UPConfig();
        profile.setUnmanagedAttributePolicy(UPConfig.UnmanagedAttributePolicy.ENABLED);
        when(session.getProvider(UserProfileProvider.class).getConfiguration()).thenReturn(profile);
        error(api::status, 503, "unavailable");
        error(() -> send(PHONE, "source", null, null), 503, "unavailable");
    }

    @Test void directoryOwnerFoundAfterPhoneLockDeniesNewClaimWithNullSubject() {
        config.put("cn_app_auth_allow_registration", "true");
        when(realm.getComponentsStream("realm", UserStorageProvider.class.getName()))
                .thenReturn(Stream.of(new ComponentModel()));
        when(session.users().searchForUserByUserAttributeStream(realm, PhoneAccounts.DEFAULT_ATTRIBUTE, PHONE))
                .thenReturn(Stream.empty()).thenReturn(Stream.of(user));
        install(300);
        error(() -> authenticate(CODE, "s", REF), 409, "phone_unavailable");
        verify(session.getTransactionManager()).setRollbackOnly();
        verify(session.users(), never()).addUser(any(), anyString());
    }

    @Test void disabledSenderFailsClosed() {
        senders.when(() -> SmsSenders.create(any())).thenCallRealMethod();
        error(api::status, 503, "unavailable");
        error(() -> send(PHONE, "source", null, null), 503, "unavailable");
    }

    @Test void validatesInputsBeforeSendingOrConsumingCode() {
        error(() -> api.captcha(null), 400, "source_invalid");
        error(() -> api.send(null), 400, "phone_invalid");
        error(() -> api.authenticate(null), 400, "phone_invalid");
        error(() -> send("123", "source", null, null), 400, "phone_invalid");
        error(() -> authenticate("code", " ".repeat(2), null), 400, "source_invalid");
        error(() -> send(PHONE, "a".repeat(129), null, null), 400, "source_invalid");
        call(() -> api.captcha(new AppAuthResource.CaptchaInput(" " + "x".repeat(128) + " ")), 200);
        for (String ref : new String[]{"12345678", "short", " Signup01", "Signup01 ", "Sign up01", "a".repeat(65)}) {
            error(() -> authenticate(CODE, "source", ref), 400, "registration_ref_invalid");
            error(() -> api.registration(ref), 400, "registration_ref_invalid");
        }
        error(() -> api.registration("A" + "_".repeat(63)), 404, "not_found");
        error(() -> authenticate(CODE, "source", null), 401, "code_expired");
        verifyNoInteractions(sender);
    }

    private Response send(String phone, String source, String id, String answer) {
        return api.send(new AppAuthResource.SendInput(phone, source, id, answer));
    }

    private Response authenticate(String code, String source, String ref) {
        return api.authenticate(new AppAuthResource.AuthInput(PHONE, code, source, ref));
    }

    private PhoneOtp.State install(int ttl) {
        var state = new PhoneOtp(cache).create(Crypto.randomHex(16), PHONE, CODE, ttl, 2);
        cache.put(KEY, ttl, PhoneOtp.encode(state));
        return state;
    }

    @Test void captchaScopeAndReplacementAfterReceipt() throws Exception {
        matches(user);
        String id = "a".repeat(32);
        error(() -> send(PHONE, "one", null, null), 403, "captcha_required");
        String key = LocalCaptchaService.exclusiveKey("app-auth\nrealm\nbff\none");
        cache.put(key, 180, Map.of("id", id, "hash", LocalCaptchaService.digest(id, "ABCDE"), "until", Long.toString(Long.MAX_VALUE)));
        error(() -> send(PHONE, "two", id, "ABCDE"), 403, "captcha_required");
        var previous = install(300);
        assertEquals(Map.of("status", "SENT", "expiresIn", 300, "cooldownSeconds", 60),
                call(() -> send("+86" + PHONE, " one ", id, "ABCDE"), 200).getEntity());
        var message = ArgumentCaptor.forClass(SmsSender.Message.class);
        verify(sender).send(message.capture());
        assertEquals("app-login", message.getValue().scene());
        assertEquals(PHONE, message.getValue().phone());
        assertTrue(message.getValue().code().matches("[0-9]{6}"));
        var otp = new PhoneOtp(cache);
        assertEquals(PhoneOtp.Result.LOCKED, otp.verify(previous, PHONE, CODE));
        assertEquals(PhoneOtp.Result.SUCCESS, otp.verify(PhoneOtp.decode(cache.get(KEY)), PHONE, message.getValue().code()));
        error(() -> send(PHONE, "one", id, "ABCDE"), 403, "captcha_required");
    }

    @Test void rollingFreeSlotsAreIndependentOfPhoneAndExpireIndividually() {
        config.put("cn_app_auth_captcha_policy", "risk");
        config.put("cn_app_auth_captcha_free_sends", "2");
        config.put("cn_app_auth_captcha_window_seconds", "60");
        call(() -> send(PHONE, "one", null, null), 200);
        clock.advance(30);
        call(() -> send("13900001801", "one", null, null), 200);
        error(() -> send("13900001802", "one", null, null), 403, "captcha_required");
        call(() -> send("13900001802", "two", null, null), 200);
        clock.advance(30);
        call(() -> send(PHONE, "one", null, null), 200);
        error(() -> send("13900001803", "one", null, null), 403, "captcha_required");
        config.put("cn_app_auth_captcha_free_sends", "0");
        error(() -> send(PHONE, "fresh", null, null), 403, "captcha_required");
    }

    @ParameterizedTest @ValueSource(strings = {"risk", "never"})
    void optionalCaptchaMustPassWhenEitherFieldIsPresent(String policy) {
        config.put("cn_app_auth_captcha_policy", policy);
        error(() -> send(PHONE, "source", "invalid", null), 403, "captcha_required");
        error(() -> send(PHONE, "source", null, "wrong"), 403, "captcha_required");
        call(() -> send(PHONE, "source", " ", null), 200);
    }

    @Test void sourceAndPhoneLimitsAndGatewayFailure() throws Exception {
        matches(user);
        config.put("cn_app_auth_captcha_policy", "never");
        config.put("cn_sms_max_sends_per_ip", "1");
        var previous = install(300);
        doThrow(new IOException()).when(sender).send(any());
        assertEquals(Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"),
                call(() -> send(PHONE, "one", null, null), 503).getEntity());
        assertEquals(PhoneOtp.encode(previous), cache.get(KEY));
        assertEquals(PhoneOtp.Result.SUCCESS, new PhoneOtp(cache).verify(previous, PHONE, CODE, false));
        @SuppressWarnings("unchecked")
        var phoneLimited = (Map<String, Object>) call(() -> send(PHONE, "two", null, null), 429).getEntity();
        assertEquals("rate_limited", phoneLimited.get("error"));
        assertEquals("phone_cooldown", phoneLimited.get("limitScope"));
        @SuppressWarnings("unchecked")
        var sourceLimited = (Map<String, Object>) call(() -> send("13900001801", "one", null, null), 429).getEntity();
        assertEquals("rate_limited", sourceLimited.get("error"));
        assertEquals("source_window", sourceLimited.get("limitScope"));
    }

    @Test void notSentFailureReleasesQuotaWhileUnknownRetainsQuota() throws Exception {
        matches(user);
        config.put("cn_app_auth_captcha_policy", "never");
        config.put("cn_sms_max_sends_per_ip", "1");
        doThrow(new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT, "gateway rejected"))
                .doNothing()
                .when(sender).send(any());
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                call(() -> send(PHONE, "campus-nat", null, null), 503).getEntity());
        call(() -> send(PHONE, "campus-nat", null, null), 200);
    }

    @Test void invalidEndpointUriReturnsNotSentWithoutConsumingQuota() {
        config.put("cn_app_auth_captcha_policy", "never");
        config.put("cn_sms_max_sends_per_ip", "1");
        senders.when(() -> SmsSenders.create(any()))
                .thenThrow(new HttpTransport.InvalidEndpointException("Expected a secure HTTP endpoint"));
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                call(() -> send(PHONE, "campus-nat", null, null), 503).getEntity());
        senders.when(() -> SmsSenders.create(any())).thenReturn(sender);
        call(() -> send(PHONE, "campus-nat", null, null), 200);
    }

    @Test void notSentExhaustedCasRefundsAsynchronouslyViaProductionCaller() throws Exception {
        config.put("cn_app_auth_allow_registration", "true");
        config.put("cn_app_auth_captcha_policy", "never");
        config.put("cn_sms_send_cooldown_seconds", "1");
        config.put("cn_sms_max_sends_per_ip", "2");
        var forcedReplaceFailures = new AtomicInteger(0);
        class FlakyStore implements SingleUseObjectProvider, PhoneOtp.QuotaStore {
            @Override public java.time.Clock clock() { return clock; }
            @Override public void put(String k, long s, Map<String, String> v) { cache.put(k, s, v); }
            @Override public Map<String, String> get(String k) { return cache.get(k); }
            @Override public Map<String, String> remove(String k) { return cache.remove(k); }
            @Override public boolean replace(String k, Map<String, String> v) { return cache.replace(k, v); }
            @Override public boolean putIfAbsent(String k, long s) { return cache.putIfAbsent(k, s); }
            @Override public boolean contains(String k) { return cache.contains(k); }
            @Override public void close() {}
            @Override public boolean putIfAbsent(String k, Map<String, String> v, long ttl) { return cache.putIfAbsent(k, v, ttl); }
            @Override public boolean replace(String k, Map<String, String> expected, Map<String, String> next, long ttl) {
                if (forcedReplaceFailures.get() > 0 && forcedReplaceFailures.decrementAndGet() >= 0) return false;
                return cache.replace(k, expected, next, ttl);
            }
            @Override public boolean remove(String k, Map<String, String> expected) { return cache.remove(k, expected); }
        }
        when(session.singleUseObjects()).thenReturn(new FlakyStore());

        // Fill slot 1/2 so releasing slot 2/2 requires CAS replace on the shared source key.
        call(() -> send("13900001801", "campus-async", null, null), 200);
        doAnswer(inv -> {
            forcedReplaceFailures.set(500);
            throw new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT, "gateway rejected");
        }).when(sender).send(any());
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                call(() -> send("13900001802", "campus-async", null, null), 503).getEntity());

        // Clear contention and restore sender without any manual release call; async retry must reclaim slot 2/2!
        forcedReplaceFailures.set(0);
        doNothing().when(sender).send(any());
        int status = 429;
        long deadline = System.currentTimeMillis() + 3000L;
        while (System.currentTimeMillis() < deadline) {
            status = send("13900001803", "campus-async", null, null).getStatus();
            if (status == 200) break;
            Thread.sleep(25);
        }
        assertEquals(200, status);
    }

    @Test void phoneHourAndDayLimitsDoNotConsumeSharedSourceSlots() throws Exception {
        config.put("cn_app_auth_captcha_policy", "never");
        config.put("cn_sms_send_cooldown_seconds", "1");
        config.put("cn_sms_max_sends_per_phone_hour", "2");
        config.put("cn_sms_max_sends_per_phone_day", "3");
        config.put("cn_sms_max_sends_per_ip", "3");
        call(() -> send(PHONE, "campus-nat", null, null), 200);
        clock.advance(2);
        call(() -> send(PHONE, "campus-nat", null, null), 200);
        clock.advance(2);
        @SuppressWarnings("unchecked")
        var hourly = (Map<String, Object>) call(() -> send(PHONE, "campus-nat", null, null), 429).getEntity();
        assertEquals("rate_limited", hourly.get("error"));
        assertEquals("phone_hour", hourly.get("limitScope"));
        // Different phone behind same campus NAT IP must still succeed!
        call(() -> send("13900001802", "campus-nat", null, null), 200);
        clock.advance(3601);
        call(() -> send(PHONE, "campus-nat", null, null), 200);
        clock.advance(2);
        @SuppressWarnings("unchecked")
        var daily = (Map<String, Object>) call(() -> send(PHONE, "campus-nat", null, null), 429).getEntity();
        assertEquals("rate_limited", daily.get("error"));
        assertEquals("phone_day", daily.get("limitScope"));
    }

    @Test void otpFailuresAndRegistrationDisabled() {
        install(-1);
        error(() -> authenticate(CODE, "s", null), 401, "code_expired");
        install(300);
        error(() -> authenticate("bad", "s", REF), 401, "code_invalid");
        error(() -> authenticate("bad", "s", null), 429, "code_limited");
        error(() -> authenticate(CODE, "s", null), 429, "code_limited");
        install(300);
        error(() -> authenticate(CODE, "s", REF), 403, "registration_disabled");
        assertNull(cache.get(KEY));
    }

    private void matches(UserModel... users) {
        when(session.users().searchForUserByUserAttributeStream(realm, PhoneAccounts.DEFAULT_ATTRIBUTE, PHONE))
                .thenAnswer(call -> Stream.of(users));
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "unverified", "locked", "localMismatch", "ambiguous", "ref"})
    void existingAccountDenials(String reason) {
        matches(user);
        switch (reason) {
            case "disabled" -> when(user.isEnabled()).thenReturn(false);
            case "unverified" -> when(user.getAttributeStream(PhoneAccounts.VERIFIED)).thenReturn(Stream.of("false"));
            case "locked" -> {
                when(realm.isBruteForceProtected()).thenReturn(true);
                var protector = mock(BruteForceProtector.class);
                doReturn(protector).when(session).getProvider(BruteForceProtector.class);
                when(protector.isTemporarilyDisabled(session, realm, user)).thenReturn(true);
            }
            case "localMismatch" -> localOwner = false;
            case "ambiguous" -> matches(user, user);
        }
        install(300);
        if (reason.equals("ambiguous")) {
            // Wrong code must NOT reveal ambiguity before valid OTP proof
            error(() -> authenticate("000000", "s", null), 401, "code_invalid");
            error(() -> authenticate(CODE, "s", null), 403, "account_unavailable");
            assertFalse(cache.contains(KEY));
        } else if (reason.equals("ref")) {
            error(() -> authenticate(CODE, "s", REF), 409, "phone_unavailable");
            assertFalse(cache.contains(KEY));
        } else {
            error(() -> authenticate(CODE, "s", null), 403, "account_unavailable");
            assertFalse(cache.contains(KEY));
        }
        assertTrue(events.constructed().isEmpty());
    }

    private void assertAuthenticated(Response response, EventType type) {
        var payload = (Map<?, ?>) response.getEntity();
        assertEquals("AUTHENTICATED", payload.get("status"));
        assertEquals("subject", payload.get("subject"));
        assertTrue(Math.abs(Instant.now().getEpochSecond() - (long) payload.get("authTime")) <= 5);
        var event = events.constructed().getLast();
        verify(event).event(type);
        verify(event).client(client);
        verify(event).user(user);
        verify(event).detail("cn_channel", "app-auth");
        verify(event).success();
        assertNull(cache.get(KEY));
    }

    @Test void verifiedLoginConsumesAndAudits() {
        matches(user);
        install(300);
        assertAuthenticated(call(() -> authenticate(CODE, "s", " "), 200), EventType.LOGIN);
        verify(stores.constructed().getLast()).verifiedLoginOwner("subject", PHONE);
        error(() -> authenticate(CODE, "s", null), 401, "code_expired");
    }

    @Test void registrationPrecheckPreservesCodeAndFinalClaimFlushesAndAudits() {
        config.put("cn_app_auth_allow_registration", "true");
        install(300);
        for (int i = 0; i < 3; i++) {
            assertEquals(Map.of("status", "SIGNUP_REQUIRED"), call(() -> authenticate(CODE, "s", " "), 200).getEntity());
        }
        verify(session.users(), never()).addUser(any(), anyString());
        assertAuthenticated(call(() -> authenticate(CODE, "s", REF), 200), EventType.REGISTER);
        var store = stores.constructed().getLast();
        var order = inOrder(store, session.users(), user);
        order.verify(store).lockNumber(PHONE);
        order.verify(store).occupiedByOther(PHONE, null);
        order.verify(store).lockRegistrationRef(REF);
        order.verify(session.users()).getUserByUsername(realm, REF);
        order.verify(session.users()).addUser(realm, REF);
        order.verify(user).setEnabled(true);
        order.verify(user).setSingleAttribute(PhoneAccounts.DEFAULT_ATTRIBUTE, PHONE);
        order.verify(user).setSingleAttribute(PhoneAccounts.VERIFIED, "true");
        order.verify(store).flush();
        when(session.users().getUserByUsername(realm, REF)).thenReturn(user);
        assertEquals(Map.of("subject", "subject"), call(() -> api.registration(REF), 200).getEntity());
    }

    @ParameterizedTest @ValueSource(strings = {"phone", "ref", "flush"})
    void registrationConflictsAndWriteFailure(String reason) {
        config.put("cn_app_auth_allow_registration", "true");
        install(300);
        switch (reason) {
            case "phone" -> {
                occupied = true;
                error(() -> authenticate(CODE, "s", REF), 409, "phone_unavailable");
                verify(session.getTransactionManager()).setRollbackOnly();
            }
            case "ref" -> {
                when(session.users().getUserByUsername(realm, REF)).thenReturn(user);
                error(() -> authenticate(CODE, "s", REF), 409, "registration_ref_in_use");
            }
            case "flush" -> {
                flushError = true;
                assertThrows(IllegalStateException.class, () -> authenticate(CODE, "s", REF));
                verify(session.getTransactionManager()).setRollbackOnly();
            }
        }
        if (!reason.equals("flush")) verify(session.users(), never()).addUser(any(), anyString());
        assertTrue(events.constructed().isEmpty());
        error(() -> authenticate(CODE, "s", REF), 429, "code_limited");
    }

    @Test void silentSuppressionHidesAccountExistenceAndRejectsVerification() throws Exception {
        config.put("cn_app_auth_captcha_policy", "never");
        config.put("cn_sms_send_cooldown_seconds", "1");
        config.put("cn_sms_max_sends_per_phone_hour", "10");

        // 1. Unregistered with registration disabled -> 200 SENT, zero SMS sent, authenticate returns 401 code_invalid
        var sentUnreg = call(() -> send(PHONE, "sup-1", null, null), 200).getEntity();
        assertEquals(Map.of("status", "SENT", "expiresIn", 300, "cooldownSeconds", 1), sentUnreg);
        verifyNoInteractions(sender);
        assertEquals("true", cache.get(KEY).get("suppressed"));
        error(() -> authenticate("000000", "sup-1", null), 401, "code_invalid");

        // 2. Disabled, unverified, brute-force locked, local mismatch, and ambiguous accounts all suppress silently
        clock.advance(2);
        matches(user);
        when(user.isEnabled()).thenReturn(false);
        call(() -> send(PHONE, "sup-2", null, null), 200);
        when(user.isEnabled()).thenReturn(true);

        clock.advance(2);
        when(user.getAttributeStream(PhoneAccounts.VERIFIED)).thenAnswer(c -> Stream.of("false"));
        call(() -> send(PHONE, "sup-3", null, null), 200);
        when(user.getAttributeStream(PhoneAccounts.VERIFIED)).thenAnswer(c -> Stream.of("true"));

        clock.advance(2);
        localOwner = false;
        call(() -> send(PHONE, "sup-4", null, null), 200);
        localOwner = true;

        clock.advance(2);
        matches(user, user);
        call(() -> send(PHONE, "sup-5", null, null), 200);
        verifyNoInteractions(sender);
        assertEquals("true", cache.get(KEY).get("suppressed"));

        // Even guessing the exact suppressed OTP code must return 401 code_invalid and clear cache
        var suppressedState = new PhoneOtp(cache).create(Crypto.randomHex(16), PHONE, CODE, 300, 3);
        var suppressedData = new HashMap<>(PhoneOtp.encode(suppressedState));
        suppressedData.put("suppressed", "true");
        cache.put(KEY, 300, suppressedData);
        error(() -> authenticate(CODE, "sup-5", null), 401, "code_invalid");
        assertFalse(cache.contains(KEY));
    }

    @Test void captchaRateLimitAndPreviousChallengeEviction() {
        config.put("cn_app_auth_captcha_max_per_source", "3");
        config.put("cn_app_auth_captcha_rate_window_seconds", "60");
        String activeKey = LocalCaptchaService.exclusiveKey("app-auth\nrealm\nbff\nsrc-cap");
        var first = (LocalCaptchaService.Challenge) call(() -> api.captcha(new AppAuthResource.CaptchaInput("src-cap")), 200).getEntity();
        assertEquals(first.challengeId(), cache.get(activeKey).get("id"));

        var second = (LocalCaptchaService.Challenge) call(() -> api.captcha(new AppAuthResource.CaptchaInput("src-cap")), 200).getEntity();
        // Exclusive single-active key atomically replaces the previous challenge so first.challengeId() is immediately unusable
        assertEquals(second.challengeId(), cache.get(activeKey).get("id"));
        assertFalse(new LocalCaptchaService(cache, clock).consumeExclusive(cache, "app-auth\nrealm\nbff\nsrc-cap", first.challengeId(), "ABCDE"));

        call(() -> api.captcha(new AppAuthResource.CaptchaInput("src-cap")), 200);
        @SuppressWarnings("unchecked")
        var limited = (Map<String, Object>) call(() -> api.captcha(new AppAuthResource.CaptchaInput("src-cap")), 429).getEntity();
        assertEquals("rate_limited", limited.get("error"));
        assertEquals("captcha_source", limited.get("limitScope"));
    }

    @Test void serviceAccountTargetIsSuppressedOnSendAndRejectedOnAuthenticate() throws Exception {
        config.put("cn_app_auth_captcha_policy", "never");
        var saTarget = mock(UserModel.class);
        when(saTarget.getId()).thenReturn("sa-target");
        when(saTarget.isEnabled()).thenReturn(true);
        when(saTarget.isServiceAccount()).thenReturn(true);
        when(saTarget.getAttributeStream(PhoneAccounts.DEFAULT_ATTRIBUTE)).thenAnswer(c -> Stream.of(PHONE));
        when(saTarget.getAttributeStream(PhoneAccounts.VERIFIED)).thenAnswer(c -> Stream.of("true"));
        matches(saTarget);

        // Send silently suppresses service account target (zero SMS dispatched)
        call(() -> send(PHONE, "sa-src", null, null), 200);
        verifyNoInteractions(sender);
        assertEquals("true", cache.get(KEY).get("suppressed"));

        // Even with a pre-installed non-suppressed OTP, authenticate refuses to authenticate a service account
        install(300);
        error(() -> authenticate(CODE, "sa-src", null), 403, "account_unavailable");
        assertTrue(events.constructed().isEmpty());
    }

    @Test void riskFreeSlotNotConsumedOnRateLimitAndRefundedOnNotSent() throws Exception {
        matches(user);
        config.put("cn_app_auth_captcha_policy", "risk");
        config.put("cn_app_auth_captcha_free_sends", "1");
        config.put("cn_sms_max_sends_per_ip", "1");

        // NOT_SENT must refund BOTH quota AND risk free slot
        doThrow(new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT, "rejected"))
                .doNothing()
                .when(sender).send(any());
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                call(() -> send(PHONE, "risk-src", null, null), 503).getEntity());
        // Still succeeds without CAPTCHA because free slot was refunded!
        call(() -> send(PHONE, "risk-src", null, null), 200);

        // New source hitting shared phone cooldown gets 429 WITHOUT consuming its free slot!
        @SuppressWarnings("unchecked")
        var cd = (Map<String, Object>) call(() -> send(PHONE, "fresh-risk-src", null, null), 429).getEntity();
        assertEquals("phone_cooldown", cd.get("limitScope"));
        clock.advance(61);
        // Free slot on fresh-risk-src was preserved and succeeds without CAPTCHA!
        call(() -> send(PHONE, "fresh-risk-src", null, null), 200);
    }

    @Test void registrationRejectsServiceAccountAndContendedQuotaReturns503() {
        when(session.users().getUserByUsername(realm, REF)).thenReturn(service);
        error(() -> api.registration(REF), 404, "not_found");

        config.put("cn_app_auth_captcha_policy", "never");
        PhoneOtp.QuotaStore alwaysFailReplace = new PhoneOtp.QuotaStore() {
            @Override public java.time.Clock clock() { return clock; }
            @Override public Map<String, String> get(String key) { return cache.get(key); }
            @Override public boolean putIfAbsent(String key, Map<String, String> value, long ttl) {
                if (key.startsWith("cn:otp:ph:")) return false;
                return cache.putIfAbsent(key, value, ttl);
            }
            @Override public boolean replace(String key, Map<String, String> expected, Map<String, String> next, long ttl) { return false; }
            @Override public boolean remove(String key, Map<String, String> expected) { return cache.remove(key, expected); }
        };
        class ContendedProvider implements SingleUseObjectProvider, PhoneOtp.QuotaStore {
            @Override public java.time.Clock clock() { return clock; }
            @Override public void put(String k, long s, Map<String, String> v) { cache.put(k, s, v); }
            @Override public Map<String, String> get(String k) { return cache.get(k); }
            @Override public Map<String, String> remove(String k) { return cache.remove(k); }
            @Override public boolean replace(String k, Map<String, String> v) { return cache.replace(k, v); }
            @Override public boolean putIfAbsent(String k, long s) { return cache.putIfAbsent(k, s); }
            @Override public boolean contains(String k) { return cache.contains(k); }
            @Override public void close() {}
            @Override public boolean putIfAbsent(String k, Map<String, String> v, long ttl) { return alwaysFailReplace.putIfAbsent(k, v, ttl); }
            @Override public boolean replace(String k, Map<String, String> e, Map<String, String> n, long ttl) { return alwaysFailReplace.replace(k, e, n, ttl); }
            @Override public boolean remove(String k, Map<String, String> e) { return alwaysFailReplace.remove(k, e); }
        }
        when(session.singleUseObjects()).thenReturn(new ContendedProvider());
        assertEquals(Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"),
                call(() -> send(PHONE, "contend-src", null, null), 503).getEntity());
    }

    @Test void concurrentResendDuringAuthenticatePreservesNewOtpAndRejectsSupersededCode() throws Exception {
        matches(user);
        config.put("cn_app_auth_captcha_policy", "never");
        var sentCodes = new java.util.ArrayList<String>();
        doAnswer(inv -> {
            sentCodes.add(inv.getArgument(0, SmsSender.Message.class).code());
            return null;
        }).when(sender).send(any());

        class ResendHookStore implements SingleUseObjectProvider, PhoneOtp.QuotaStore {
            Runnable beforeRemoveKey;
            @Override public java.time.Clock clock() { return clock; }
            @Override public void put(String k, long s, Map<String, String> v) { cache.put(k, s, v); }
            @Override public Map<String, String> get(String k) { return cache.get(k); }
            @Override public Map<String, String> remove(String k) { return cache.remove(k); }
            @Override public boolean replace(String k, Map<String, String> v) { return cache.replace(k, v); }
            @Override public boolean putIfAbsent(String k, long s) { return cache.putIfAbsent(k, s); }
            @Override public boolean contains(String k) { return cache.contains(k); }
            @Override public void close() {}
            @Override public boolean putIfAbsent(String k, Map<String, String> v, long ttl) { return cache.putIfAbsent(k, v, ttl); }
            @Override public boolean replace(String k, Map<String, String> e, Map<String, String> n, long ttl) { return cache.replace(k, e, n, ttl); }
            @Override public boolean remove(String k, Map<String, String> e) {
                if (KEY.equals(k) && beforeRemoveKey != null) {
                    var hook = beforeRemoveKey;
                    beforeRemoveKey = null;
                    hook.run();
                }
                return cache.remove(k, e);
            }
        }
        var hookStore = new ResendHookStore();
        when(session.singleUseObjects()).thenReturn(hookStore);

        call(() -> send(PHONE, "race-src", null, null), 200);
        String code1 = sentCodes.getLast();

        // Simulate a concurrent resend publishing code2 right after authenticate(code1) passes verify() and before cleanup
        hookStore.beforeRemoveKey = () -> {
            clock.advance(61);
            call(() -> send(PHONE, "race-src", null, null), 200);
        };
        error(() -> authenticate(code1, "race-src", null), 401, "code_expired");
        assertTrue(events.constructed().isEmpty());

        // The newly sent code2 MUST still exist in cache and authenticate cleanly!
        String code2 = sentCodes.getLast();
        assertNotEquals(code1, code2);
        assertNotNull(cache.get(KEY));
        @SuppressWarnings("unchecked")
        var authed = (Map<String, Object>) call(() -> authenticate(code2, "race-src", null), 200).getEntity();
        assertEquals("AUTHENTICATED", authed.get("status"));
        assertEquals(user.getId(), authed.get("subject"));
        assertNull(cache.get(KEY));
    }
}
