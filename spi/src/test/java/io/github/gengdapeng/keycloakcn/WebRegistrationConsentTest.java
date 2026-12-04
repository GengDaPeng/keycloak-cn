package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.keycloak.userprofile.UserProfileProvider;
import org.keycloak.util.JsonSerialization;
import org.mockito.MockedConstruction;

class WebRegistrationConsentTest {
    private static final String PHONE = "13900009999";
    private static final String SECRET = "consent-hmac-secret-test";
    private static final String CODE = "654321";

    private final TestState cache = new TestState();
    private final AuthenticationFlowContext context = mock(RETURNS_DEEP_STUBS);
    private final LoginFormsProvider form = mock(RETURNS_SELF);
    private final Response formResponse = mock();
    private final MultivaluedHashMap<String, String> post = new MultivaluedHashMap<>();
    private final Map<String, String> notes = new HashMap<>();
    private final Map<String, String> realmAttrs = new HashMap<>();
    private final Map<String, String> execConfig = new HashMap<>();
    private final Map<String, Object> renderedAttrs = new HashMap<>();
    private final List<KeycloakTransaction> afterCommit = new ArrayList<>();
    private final List<String> linkedBodies = new CopyOnWriteArrayList<>();

    private KeycloakSession session;
    private RealmModel realm;
    private MockedConstruction<PhoneNumberStore> stores;
    private TestHttpServer server;
    private final AtomicInteger policiesStatus = new AtomicInteger(200);
    private final AtomicInteger acceptStatus = new AtomicInteger(200);
    private final AtomicInteger acceptCalls = new AtomicInteger();

    @BeforeEach void setup() throws Exception {
        session = context.getSession();
        realm = context.getRealm();
        when(context.getUser()).thenReturn(null);
        var authConfig = mock(AuthenticatorConfigModel.class);
        when(authConfig.getConfig()).thenReturn(execConfig);
        when(context.getAuthenticatorConfig()).thenReturn(authConfig);
        when(context.form()).thenReturn(form);
        when(context.getHttpRequest().getDecodedFormParameters()).thenReturn(post);
        when(session.singleUseObjects()).thenReturn(cache);
        doReturn(null).when(session).getProvider(InfinispanConnectionProvider.class);
        when(session.users()).thenReturn(mock(UserProvider.class));
        when(realm.getId()).thenReturn("realm-1");
        when(realm.getName()).thenReturn("jwxt");
        when(realm.getAttribute(anyString())).thenAnswer(call -> realmAttrs.get(call.getArgument(0)));

        var profile = mock(UserProfileProvider.class);
        doReturn(profile).when(session).getProvider(UserProfileProvider.class);
        when(profile.getConfiguration()).thenReturn(new UPConfig());

        var executors = mock(ExecutorsProvider.class);
        var direct = mock(ExecutorService.class);
        doAnswer(call -> { ((Runnable) call.getArgument(0)).run(); return null; }).when(direct).execute(any(Runnable.class));
        when(executors.getExecutor("cn-login-sms")).thenReturn(direct);
        doReturn(executors).when(session).getProvider(ExecutorsProvider.class);

        var txManager = session.getTransactionManager();
        doAnswer(call -> { afterCommit.add(call.getArgument(0)); return null; })
                .when(txManager).enlistAfterCompletion(any(KeycloakTransaction.class));

        var auth = context.getAuthenticationSession();
        when(auth.getAuthNote(anyString())).thenAnswer(call -> notes.get(call.getArgument(0)));
        doAnswer(call -> notes.put(call.getArgument(0), call.getArgument(1))).when(auth).setAuthNote(anyString(), anyString());
        doAnswer(call -> notes.remove(call.getArgument(0))).when(auth).removeAuthNote(anyString());

        when(form.setAttribute(anyString(), any())).thenAnswer(call -> {
            renderedAttrs.put(call.getArgument(0), call.getArgument(1));
            return form;
        });
        when(form.createForm(anyString())).thenReturn(formResponse);

        stores = mockConstruction(PhoneNumberStore.class, (store, unused) -> {
            when(store.occupiedByOther(PHONE, null)).thenReturn(false);
        });

        server = new TestHttpServer(exchange -> {
            var headers = exchange.getRequestHeaders();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String ts = headers.getFirst("X-Keycloak-CN-Timestamp");
            String reqId = headers.getFirst("X-Keycloak-CN-Request-Id");
            String sig = headers.getFirst("X-Keycloak-CN-Signature");
            assertEquals(WebRegistrationConsentClient.signature(SECRET, ts, reqId, body), sig);

            String path = exchange.getRequestURI().getPath();
            if (path.endsWith("/policies")) {
                if (policiesStatus.get() != 200) {
                    TestHttpServer.json(exchange, policiesStatus.get(), "{\"error\":\"down\"}");
                    return;
                }
                TestHttpServer.json(exchange, 200, """
                        {
                          "terms": {"version": "terms-v2", "title": "用户服务协议", "text": "条款全文"},
                          "privacy": {"version": "privacy-v3", "title": "隐私政策", "text": "隐私全文"}
                        }""");
            } else if (path.endsWith("/accept")) {
                acceptCalls.incrementAndGet();
                if (acceptStatus.get() != 200) {
                    TestHttpServer.json(exchange, acceptStatus.get(), "{\"error\":\"db_down\"}");
                    return;
                }
                var json = JsonSerialization.mapper.readTree(body);
                assertEquals("WEB", json.get("channel").textValue());
                assertEquals(PHONE, json.get("phone").textValue());
                TestHttpServer.json(exchange, 200, "{\"status\":\"ACCEPTED\",\"registrationRef\":\""
                        + json.get("registrationRef").textValue() + "\"}");
            } else if (path.endsWith("/linked")) {
                linkedBodies.add(body);
                TestHttpServer.json(exchange, 200, "{\"status\":\"LINKED\"}");
            } else {
                TestHttpServer.json(exchange, 404, "{}");
            }
        });
        realmAttrs.put("cn_sms_allow_registration", "true");
        realmAttrs.put("cn_sms_consent_endpoint", server.uri("/consent").toString());
        execConfig.put("consentSecret", SECRET);
    }

    @AfterEach void teardown() {
        server.close();
        stores.close();
    }

    private void seedDeliveredOtp(String owner) {
        var otp = new PhoneOtp(cache);
        var state = otp.create("otp-id-01", PHONE, CODE, 300, 5);
        notes.put("cn.otp", String.join(":", state.id(), state.phone(), state.salt(), state.hash(),
                Long.toString(state.expiresAt()), Integer.toString(state.maxAttempts()), owner));
        cache.putIfAbsent("cn:otp:delivered:" + state.id(), 300);
    }

    @Test void fullConsentFlowCreatesAccountOnlyAfterAcceptAndSchedulesLinked() throws Exception {
        seedDeliveredOtp("");
        when(session.users().searchForUserByUserAttributeStream(realm, PhoneAccounts.DEFAULT_ATTRIBUTE, PHONE))
                .thenAnswer(call -> Stream.empty());
        var created = mock(UserModel.class);
        when(created.getId()).thenReturn("new-kc-subject-1");
        when(session.users().addUser(eq(realm), startsWith("reg_"))).thenReturn(created);

        // Step 1: verify OTP -> challenges consent form, creates NO user yet
        post.putSingle("phone", PHONE);
        post.putSingle("otp", CODE);
        new PhoneOtpAuthenticator().action(context);
        verify(form).createForm("cn-phone-consent.ftl");
        verify(session.users(), never()).addUser(any(), anyString());
        String regRef = (String) renderedAttrs.get("cnRegistrationRef");
        assertNotNull(regRef);
        assertTrue(regRef.matches("reg_[a-f0-9]{32}"));
        assertEquals("139****9999", renderedAttrs.get("cnConsentPhoneMasked"));
        assertEquals("terms-v2", renderedAttrs.get("cnTermsVersion"));
        assertEquals("privacy-v3", renderedAttrs.get("cnPrivacyVersion"));

        // Step 2: submit without checking box -> re-challenges consent form, zero /accept call
        post.clear();
        post.putSingle("intent", "consent_accept");
        post.putSingle("registrationRef", regRef);
        post.putSingle("termsVersion", "terms-v2");
        post.putSingle("privacyVersion", "privacy-v3");
        new PhoneOtpAuthenticator().action(context);
        assertEquals(0, acceptCalls.get());
        verify(session.users(), never()).addUser(any(), anyString());

        // Step 3: /accept fails -> fails closed, zero user created
        acceptStatus.set(503);
        post.putSingle("consentAgreed", "true");
        new PhoneOtpAuthenticator().action(context);
        assertEquals(1, acceptCalls.get());
        verify(form).setError("cnConsentUnavailable");
        verify(session.users(), never()).addUser(any(), anyString());

        // Step 4: /accept succeeds -> user created with username = registrationRef, linked sent after commit!
        acceptStatus.set(200);
        new PhoneOtpAuthenticator().action(context);
        assertEquals(2, acceptCalls.get());
        verify(session.users()).addUser(realm, regRef);
        verify(created).setSingleAttribute(PhoneAccounts.DEFAULT_ATTRIBUTE, PHONE);
        verify(created).setSingleAttribute(PhoneAccounts.VERIFIED, "true");
        verify(context).setUser(created);
        verify(context).success();
        assertEquals("sms", notes.get(CnLoginAuthenticator.FRESH_AUTH_METHOD));
        assertTrue(linkedBodies.isEmpty());

        for (var tx : afterCommit) {
            tx.begin();
            tx.commit();
        }
        assertEquals(1, linkedBodies.size());
        var linked = JsonSerialization.mapper.readTree(linkedBodies.getFirst());
        assertEquals(regRef, linked.get("registrationRef").textValue());
        assertEquals("new-kc-subject-1", linked.get("subject").textValue());
        assertEquals("WEB", linked.get("channel").textValue());
    }

    @Test void declineAndPoliciesFailureCreateZeroUsers() {
        seedDeliveredOtp("");
        policiesStatus.set(503);
        post.putSingle("phone", PHONE);
        post.putSingle("otp", CODE);
        new PhoneOtpAuthenticator().action(context);
        verify(form).setError("cnConsentUnavailable");
        verify(session.users(), never()).addUser(any(), anyString());

        // Now policies succeeds -> user clicks decline
        policiesStatus.set(200);
        new PhoneOtpAuthenticator().action(context);
        verify(form).createForm("cn-phone-consent.ftl");

        post.clear();
        post.putSingle("intent", "consent_decline");
        new PhoneOtpAuthenticator().action(context);
        verify(form).setError("cnRegistrationDeclined");
        assertEquals(0, acceptCalls.get());
        verify(session.users(), never()).addUser(any(), anyString());
        assertNull(notes.get("cn.otp"));
    }

    @Test void existingUserSkipsConsentCompletely() {
        var existing = mock(UserModel.class);
        when(existing.getId()).thenReturn("existing-sub");
        when(existing.isEnabled()).thenReturn(true);
        when(existing.getAttributeStream(PhoneAccounts.DEFAULT_ATTRIBUTE)).thenAnswer(call -> Stream.of(PHONE));
        when(existing.getAttributeStream(PhoneAccounts.VERIFIED)).thenAnswer(call -> Stream.of("true"));
        when(session.users().searchForUserByUserAttributeStream(realm, PhoneAccounts.DEFAULT_ATTRIBUTE, PHONE))
                .thenAnswer(call -> Stream.of(existing));
        stores.close();
        stores = mockConstruction(PhoneNumberStore.class, (store, unused) ->
                when(store.verifiedLoginOwner("existing-sub", PHONE)).thenReturn(true));

        seedDeliveredOtp("existing-sub");
        post.putSingle("phone", PHONE);
        post.putSingle("otp", CODE);
        new PhoneOtpAuthenticator().action(context);
        verify(context).setUser(existing);
        verify(context).success();
        verify(form, never()).createForm("cn-phone-consent.ftl");
        assertEquals(0, acceptCalls.get());
    }

    @Test void requireConsentFailsClosedWhenEndpointIsMissing() {
        realmAttrs.remove("cn_sms_consent_endpoint");
        realmAttrs.put("cn_sms_require_consent", "true");
        seedDeliveredOtp("");
        post.putSingle("phone", PHONE);
        post.putSingle("otp", CODE);
        post.putSingle("confirmRegistration", "true");
        new PhoneOtpAuthenticator().action(context);
        verify(form).setError("cnConsentUnavailable");
        verify(session.users(), never()).addUser(any(), anyString());
    }

    @Test void realmAttributeConsentSecretIsIgnoredAndFailsClosed() {
        execConfig.clear();
        realmAttrs.put("cn_sms_consent_secret", SECRET);
        seedDeliveredOtp("");
        post.putSingle("phone", PHONE);
        post.putSingle("otp", CODE);
        new PhoneOtpAuthenticator().action(context);
        verify(form).setError("cnConsentUnavailable");
        verify(session.users(), never()).addUser(any(), anyString());
    }

    @Test void clientRejectsInvalidResponses() {
        var client = new WebRegistrationConsentClient(server.uri("/consent").toString(), SECRET);
        policiesStatus.set(500);
        assertThrows(IOException.class, client::fetchPolicies);
        acceptStatus.set(400);
        assertThrows(IOException.class, () -> client.accept("reg_" + "a".repeat(32), PHONE, "jwxt",
                "v1", "v1", Instant.now().toEpochMilli() + 60_000));
    }
}
