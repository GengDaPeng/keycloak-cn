package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.connections.infinispan.InfinispanConnectionProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.userprofile.config.UPAttribute;
import org.keycloak.representations.userprofile.config.UPAttributePermissions;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.keycloak.services.managers.AppAuthManager.BearerTokenAuthenticator;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import org.keycloak.userprofile.UserProfileProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

class AccountSecurityResourceTest {
    private static final String SUBJECT = "user-subject-1";
    private static final String OLD_PHONE = "13900001111";
    private static final String NEW_PHONE = "13900002222";
    private static final String LOGIN_REF = "login_sess_123456";
    private static final String OP_ID = "op_phone_change_01";

    private final TestState.Time clock = new TestState.Time();
    private final TestState cache = new TestState(clock);
    private final KeycloakSession session = mock(RETURNS_DEEP_STUBS);
    private final RealmModel realm = mock();
    private final ClientModel client = mock();
    private final ClientModel browserClient = mock();
    private final UserModel service = mock();
    private final UserModel user = mock(RETURNS_DEEP_STUBS);
    private final SmsSender sender = mock();
    private final AccessToken token = new AccessToken();
    private final Map<String, String> config = new HashMap<>();
    private final Map<String, PhoneNumberStore.OperationReceipt> committedOps = new HashMap<>();
    private final Map<String, PhoneNumberStore.OperationReceipt> pendingOps = new HashMap<>();
    private final Map<String, PhoneNumberStore.PasswordOperationReceipt> passwordOps = new HashMap<>();
    private final AccountSecurityResource api = new AccountSecurityResource(session);

    private AuthResult auth;
    private boolean tokenError;
    private boolean hasPassword = true;
    private boolean phoneVerified = true;
    private boolean newPhoneOccupied;
    private boolean flushError;
    private String dbPhone = OLD_PHONE;
    private String dbRev = "rev-initial-01";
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
        config.put("cn_account_security_clients", "bff");
        config.put("cn_account_security_target_clients", "jwxt-web");

        when(client.getId()).thenReturn("internal-bff");
        when(client.getClientId()).thenReturn("bff");
        when(client.isEnabled()).thenReturn(true);
        when(client.isServiceAccountsEnabled()).thenReturn(true);

        when(browserClient.getClientId()).thenReturn("jwxt-web");
        when(browserClient.isEnabled()).thenReturn(true);
        when(browserClient.isPublicClient()).thenReturn(false);
        when(browserClient.isStandardFlowEnabled()).thenReturn(true);
        when(realm.getClientByClientId("jwxt-web")).thenReturn(browserClient);

        when(service.isServiceAccount()).thenReturn(true);
        when(service.getServiceAccountClientLink()).thenReturn("internal-bff");
        token.issuedFor("bff");
        auth = new AuthResult(service, null, token, client);

        var profile = mock(UserProfileProvider.class);
        doReturn(profile).when(session).getProvider(UserProfileProvider.class);
        when(profile.getConfiguration()).thenReturn(new UPConfig());

        when(user.getId()).thenReturn(SUBJECT);
        when(user.isEnabled()).thenReturn(true);
        when(user.isServiceAccount()).thenReturn(false);
        when(user.getFederationLink()).thenReturn(null);
        when(user.credentialManager().isConfiguredFor(PasswordCredentialModel.TYPE)).thenAnswer(call -> hasPassword);
        when(user.getAttributeStream(PhoneAccounts.DEFAULT_ATTRIBUTE)).thenAnswer(call -> Stream.of(dbPhone));
        when(user.getAttributeStream(PhoneAccounts.VERIFIED)).thenAnswer(call -> phoneVerified ? Stream.of("true") : Stream.empty());
        when(session.users().getUserById(realm, SUBJECT)).thenReturn(user);

        bearers = mockConstruction(BearerTokenAuthenticator.class, withSettings().defaultAnswer(RETURNS_SELF),
                (bearer, unused) -> when(bearer.authenticate()).thenAnswer(call -> {
                    if (tokenError) throw new WebApplicationException(401);
                    return auth;
                }));
        stores = mockConstruction(PhoneNumberStore.class, (store, unused) -> {
            when(store.readForSend(SUBJECT)).thenAnswer(call -> new PhoneNumberStore.Snapshot(dbPhone, dbRev));
            when(store.lockForConfirm(eq(SUBJECT), anyString())).thenAnswer(call -> new PhoneNumberStore.Snapshot(dbPhone, dbRev));
            when(store.occupiedByOther(anyString(), eq(SUBJECT))).thenAnswer(call -> {
                String targetPhone = call.getArgument(0);
                return newPhoneOccupied && (NEW_PHONE.equals(targetPhone) || targetPhone.startsWith("139000077"));
            });
            when(store.readPasswordOperation(anyString(), anyString(), any())).thenAnswer(call -> {
                String k = call.getArgument(0) + "|" + call.getArgument(1);
                var rec = passwordOps.get(k);
                String optSub = call.getArgument(2);
                if (rec == null) return null;
                if (optSub != null && !optSub.equals(rec.subject())) return null;
                return rec;
            });
            when(store.readOperation(anyString(), anyString(), anyString())).thenAnswer(call ->
                    committedOps.get(call.getArgument(0) + "|" + call.getArgument(1) + "|" + call.getArgument(2)));
            when(store.recordOperation(any(), anyString(), anyString(), anyString(), anyString(), anyLong())).thenAnswer(call -> {
                String k = call.getArgument(1) + "|" + call.getArgument(2) + "|" + call.getArgument(3);
                if (committedOps.containsKey(k)) return false;
                pendingOps.put(k, new PhoneNumberStore.OperationReceipt(
                        call.getArgument(1), call.getArgument(3), call.getArgument(4), call.getArgument(5)));
                return true;
            });
            doAnswer(call -> {
                if (flushError) {
                    pendingOps.clear();
                    throw new IllegalStateException("db flush failed");
                }
                committedOps.putAll(pendingOps);
                pendingOps.clear();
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

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(Supplier<Response> request, int status) {
        return (Map<String, Object>) call(request, status).getEntity();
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
            case "foreignService" -> when(service.getServiceAccountClientLink()).thenReturn("other-client");
            case "azp" -> token.issuedFor("other");
            case "emptyList" -> config.clear();
            case "unlisted" -> config.put("cn_account_security_clients", "other-bff");
        }
        if (reason.equals("absent") || reason.equals("invalid")) {
            var response = call(api::status, 401);
            assertEquals("Bearer", response.getHeaderString("WWW-Authenticate"));
            assertEquals(Map.of("error", "token_required"), response.getEntity());
        } else {
            assertEquals(Map.of("error", reason.equals("realm") || reason.equals("disabledRealm")
                    ? "realm_unavailable" : "client_forbidden"), body(api::status, 403));
        }
    }

    @Test void statusAudienceAndProtectedRevisionGuard() {
        assertEquals(Map.of("available", true), body(api::status, 200));
        verify(bearers.constructed().getFirst()).setAudience("cn-account-security");
        config.put("cn_account_security_audience", "custom-sec-api");
        assertEquals(Map.of("available", true), body(api::status, 200));
        verify(bearers.constructed().getLast()).setAudience("custom-sec-api");

        var profile = new UPConfig();
        var revAttr = new UPAttribute(PhoneNumberStore.REVISION);
        revAttr.setPermissions(new UPAttributePermissions(java.util.Set.of("admin", "user"), java.util.Set.of("admin", "user")));
        profile.addOrReplaceAttribute(revAttr);
        when(session.getProvider(UserProfileProvider.class).getConfiguration()).thenReturn(profile);
        assertEquals(Map.of("error", "unavailable"), body(api::status, 503));
    }

    @Test void twoStepSmsPhoneChangeFullSuccessAndIdempotentReceipt() throws Exception {
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        assertEquals(Map.of("status", "SENT", "expiresIn", 300, "cooldownSeconds", 60),
                body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "APP", LOGIN_REF, OP_ID, "10.0.0.1")), 200));
        verify(sender).send(sent.capture());
        assertEquals("phone-change-old", sent.getValue().scene());
        assertEquals(OLD_PHONE, sent.getValue().phone());
        String oldCode = sent.getValue().code();

        // Wrong old code fails without issuing proof
        assertEquals(Map.of("error", "code_invalid"),
                body(() -> api.verifyOld(new AccountSecurityResource.OldVerifyInput(SUBJECT, "APP", LOGIN_REF, OP_ID, "000000")), 401));

        // Correct old code issues bound proof
        var verified = body(() -> api.verifyOld(new AccountSecurityResource.OldVerifyInput(SUBJECT, "APP", LOGIN_REF, OP_ID, oldCode)), 200);
        assertEquals("VERIFIED", verified.get("status"));
        String proofToken = (String) verified.get("proofToken");
        assertNotNull(proofToken);

        // Old code cannot be replayed
        assertEquals(Map.of("error", "code_expired"),
                body(() -> api.verifyOld(new AccountSecurityResource.OldVerifyInput(SUBJECT, "APP", LOGIN_REF, OP_ID, oldCode)), 401));

        // Same phone rejected
        assertEquals(Map.of("error", "phone_unchanged"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, OLD_PHONE, "10.0.0.1")), 400));

        // Confirm without new/send rejected
        assertEquals(Map.of("error", "code_expired"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, oldCode)), 401));

        // Step 2: send new phone OTP and lock boundNewPhone
        assertEquals(Map.of("status", "SENT", "expiresIn", 300, "cooldownSeconds", 60),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, "10.0.0.1")), 200));
        verify(sender, times(2)).send(sent.capture());
        assertEquals("phone-change-new", sent.getValue().scene());
        assertEquals(NEW_PHONE, sent.getValue().phone());
        String newCode = sent.getValue().code();

        // Cannot switch target phone on same proof
        assertEquals(Map.of("error", "phone_mismatch"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, "13900003333", "10.0.0.1")), 409));
        assertEquals(Map.of("error", "phone_mismatch"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, "13900003333", newCode)), 409));

        // Wrong channel / loginRef / opId rejects proof
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, newCode)), 403));
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", "other_login_ref", OP_ID, proofToken, NEW_PHONE, newCode)), 403));
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, "other_op_id_01", proofToken, NEW_PHONE, newCode)), 403));

        // Wrong new code leaves phone unchanged, emits no event, keeps proof usable!
        assertEquals(Map.of("error", "code_invalid"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, "000000")), 401));
        verify(user, never()).setSingleAttribute(eq(PhoneAccounts.DEFAULT_ATTRIBUTE), anyString());
        assertEquals(0, events.constructed().size());

        // Cross-purpose: old OTP cannot confirm new phone
        assertEquals(Map.of("error", "code_invalid"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, oldCode)), 401));

        // Confirm with valid new OTP succeeds atomically
        var confirmed = body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, newCode)), 200);
        assertEquals("COMPLETED", confirmed.get("status"));
        assertEquals(SUBJECT, confirmed.get("subject"));
        String newRev = (String) confirmed.get("phoneRev");
        assertNotNull(newRev);
        assertNotEquals(dbRev, newRev);
        verify(user).setSingleAttribute(PhoneAccounts.DEFAULT_ATTRIBUTE, NEW_PHONE);
        verify(user).setSingleAttribute(PhoneAccounts.VERIFIED, "true");
        verify(user).setSingleAttribute(PhoneNumberStore.REVISION, newRev);
        verify(events.constructed().getFirst()).event(EventType.UPDATE_PROFILE);
        verify(events.constructed().getFirst()).detail("cn_action", "phone_change");
        verify(events.constructed().getFirst()).detail("cn_verification_method", "OLD_PHONE_SMS");
        verify(events.constructed().getFirst()).success();

        // Durable receipt is immediately readable from committed DB record and survives cache clears!
        cache.remove("any");
        var status = body(() -> api.operationStatus(OP_ID, SUBJECT), 200);
        assertEquals("COMPLETED", status.get("status"));
        assertEquals(newRev, status.get("phoneRev"));

        // Duplicate operationId is rejected consistently on both old/send AND direct retry of new/confirm!
        assertEquals(Map.of("error", "operation_already_completed"),
                body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "APP", LOGIN_REF, OP_ID, "10.0.0.1")), 409));
        assertEquals(Map.of("error", "operation_already_completed"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, newCode)), 409));

        // Replay of consumed proof under a different operationId is rejected with 403 proof_invalid
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "APP", LOGIN_REF, "op_other_replay", proofToken, NEW_PHONE, newCode)), 403));
    }

    @Test void step2BindsTargetBeforeDispatchRetainsOnUnknownAndClearsOnNotSent() throws Exception {
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bind_01", "10.0.0.4")), 200);
        verify(sender).send(sent.capture());
        String proofToken = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_bind_01", sent.getValue().code())), 200).get("proofToken");

        // NOT_SENT releases boundNewPhone and quota
        doThrow(new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT, "rejected")).when(sender).send(any());
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bind_01", proofToken, NEW_PHONE, "10.0.0.4")), 503));

        // UNKNOWN keeps boundNewPhone locked so switching to another number returns 409 phone_mismatch!
        doThrow(new IOException("timeout")).when(sender).send(any());
        assertEquals(Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bind_01", proofToken, NEW_PHONE, "10.0.0.4")), 503));
        assertEquals(Map.of("error", "phone_mismatch"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bind_01", proofToken, "13900003333", "10.0.0.4")), 409));
    }

    @Test void phoneStateChangedAndFlushRollbackAreFailClosed() throws Exception {
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, "10.0.0.2")), 200);
        verify(sender).send(sent.capture());
        String proofToken = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, sent.getValue().code())), 200).get("proofToken");

        // Occupied new phone fails
        newPhoneOccupied = true;
        assertEquals(Map.of("error", "phone_unavailable"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, "10.0.0.2")), 409));
        newPhoneOccupied = false;

        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, "10.0.0.2")), 200);
        verify(sender, times(2)).send(sent.capture());
        String newCode = sent.getValue().code();

        // Concurrent phone revision change blocks confirm
        dbRev = "rev-changed-concurrently";
        assertEquals(Map.of("error", "phone_state_changed"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, newCode)), 409));

        // Restore revision, simulate DB flush failure -> rollback & zero receipt
        dbRev = "rev-initial-01";
        flushError = true;
        assertThrows(IllegalStateException.class, () -> api.confirmNew(
                new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, newCode)));
        verify(session.getTransactionManager()).setRollbackOnly();
        assertEquals(Map.of("error", "not_found"), body(() -> api.operationStatus(OP_ID, SUBJECT), 404));
    }

    @Test void oldPhoneUnavailableFreshPasswordReauthAndExchange() throws Exception {
        // Passwordless user rejected with 409 password_not_configured
        hasPassword = false;
        assertEquals(Map.of("error", "password_not_configured"),
                body(() -> api.preparePasswordReauth(new AccountSecurityResource.PasswordReauthPrepareInput(
                        SUBJECT, "jwxt-web", "WEB", LOGIN_REF, OP_ID)), 409));

        // Public, unlisted, or non-standard-flow target client rejected
        hasPassword = true;
        when(browserClient.isPublicClient()).thenReturn(true);
        assertEquals(Map.of("error", "target_client_forbidden"),
                body(() -> api.preparePasswordReauth(new AccountSecurityResource.PasswordReauthPrepareInput(
                        SUBJECT, "jwxt-web", "WEB", LOGIN_REF, OP_ID)), 403));
        when(browserClient.isPublicClient()).thenReturn(false);
        config.remove("cn_account_security_target_clients");
        when(client.isStandardFlowEnabled()).thenReturn(true);
        when(realm.getClientByClientId("bff")).thenReturn(client);
        assertEquals(Map.of("error", "target_client_forbidden"),
                body(() -> api.preparePasswordReauth(new AccountSecurityResource.PasswordReauthPrepareInput(
                        SUBJECT, "bff", "WEB", LOGIN_REF, OP_ID)), 403));
        config.put("cn_account_security_target_clients", "other-browser");
        assertEquals(Map.of("error", "target_client_forbidden"),
                body(() -> api.preparePasswordReauth(new AccountSecurityResource.PasswordReauthPrepareInput(
                        SUBJECT, "jwxt-web", "WEB", LOGIN_REF, OP_ID)), 403));
        config.put("cn_account_security_target_clients", "jwxt-web");
        when(browserClient.isStandardFlowEnabled()).thenReturn(false);
        assertEquals(Map.of("error", "target_client_forbidden"),
                body(() -> api.preparePasswordReauth(new AccountSecurityResource.PasswordReauthPrepareInput(
                        SUBJECT, "jwxt-web", "WEB", LOGIN_REF, OP_ID)), 403));
        when(browserClient.isStandardFlowEnabled()).thenReturn(true);

        var prepared = body(() -> api.preparePasswordReauth(new AccountSecurityResource.PasswordReauthPrepareInput(
                SUBJECT, "jwxt-web", "WEB", LOGIN_REF, OP_ID)), 200);
        String ticketId = (String) prepared.get("ticketId");
        assertEquals("cn-phone-change-reauth:" + ticketId, prepared.get("action"));

        // Exchange before verification fails
        assertEquals(Map.of("error", "ticket_invalid"),
                body(() -> api.exchangePasswordReauth(new AccountSecurityResource.PasswordReauthExchangeInput(
                        SUBJECT, "WEB", LOGIN_REF, OP_ID, ticketId)), 403));

        // Simulate CnPhoneChangeReauthAction committing VERIFIED result
        var ticketStore = new ActionTicketStore(cache);
        var ticket = ticketStore.loadActive(ticketId);
        assertNotNull(ticket);
        ticketStore.consume(ticketId);
        ticketStore.saveResult(ticket, "VERIFIED", false, "");

        // Wrong operationId fails
        assertEquals(Map.of("error", "ticket_invalid"),
                body(() -> api.exchangePasswordReauth(new AccountSecurityResource.PasswordReauthExchangeInput(
                        SUBJECT, "WEB", LOGIN_REF, "wrong_op_id_01", ticketId)), 403));

        // Valid exchange yields proofToken once
        var exchanged = body(() -> api.exchangePasswordReauth(new AccountSecurityResource.PasswordReauthExchangeInput(
                SUBJECT, "WEB", LOGIN_REF, OP_ID, ticketId)), 200);
        String proofToken = (String) exchanged.get("proofToken");
        assertNotNull(proofToken);

        // Single-use exchange rejects replay
        assertEquals(Map.of("error", "ticket_invalid"),
                body(() -> api.exchangePasswordReauth(new AccountSecurityResource.PasswordReauthExchangeInput(
                        SUBJECT, "WEB", LOGIN_REF, OP_ID, ticketId)), 403));

        // Proof STILL requires Step 2 new phone SMS verification!
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, "10.0.0.3")), 200);
        verify(sender).send(sent.capture());
        var confirmed = body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(
                SUBJECT, "WEB", LOGIN_REF, OP_ID, proofToken, NEW_PHONE, sent.getValue().code())), 200);
        assertEquals("COMPLETED", confirmed.get("status"));
        verify(events.constructed().getFirst()).detail("cn_verification_method", "FRESH_PASSWORD");
    }

    @Test void passwordActionPrepareStatusAndRegistrationReadback() {
        // Passworded user
        var pwd = body(() -> api.preparePasswordAction(new AccountSecurityResource.PasswordActionPrepareInput(
                SUBJECT, "jwxt-web", "WEB", LOGIN_REF, OP_ID)), 200);
        String ticketId = (String) pwd.get("ticketId");
        assertEquals("UPDATE_PASSWORD:" + ticketId, pwd.get("action"));
        assertEquals(true, pwd.get("hasPassword"));
        assertEquals("PENDING", body(() -> api.passwordActionStatus(ticketId), 200).get("status"));

        // Passwordless user with verified phone allowed
        hasPassword = false;
        var setPwd = body(() -> api.preparePasswordAction(new AccountSecurityResource.PasswordActionPrepareInput(
                SUBJECT, "jwxt-web", "APP", LOGIN_REF, "op_set_pwd_01")), 200);
        assertEquals(false, setPwd.get("hasPassword"));

        // Passwordless user without verified phone rejected
        phoneVerified = false;
        assertEquals(Map.of("error", "auth_factor_unavailable"),
                body(() -> api.preparePasswordAction(new AccountSecurityResource.PasswordActionPrepareInput(
                        SUBJECT, "jwxt-web", "APP", LOGIN_REF, "op_set_pwd_02")), 409));

        // Ticket completion readback
        var ticketStore = new ActionTicketStore(cache);
        var ticket = ticketStore.loadActive(ticketId);
        ticketStore.consume(ticketId);
        ticketStore.saveResult(ticket, "COMPLETED", true, "");
        var status = body(() -> api.passwordActionStatus(ticketId), 200);
        assertEquals("COMPLETED", status.get("status"));
        assertEquals(true, status.get("logoutOtherSessions"));
        assertEquals(SUBJECT, status.get("subject"));

        // Registration reference readback
        String regRef = "reg_" + "a".repeat(32);
        when(session.users().getUserByUsername(realm, regRef)).thenReturn(user);
        assertEquals(Map.of("subject", SUBJECT), body(() -> api.registration(regRef), 200));
        assertEquals(Map.of("error", "not_found"), body(() -> api.registration("reg_" + "b".repeat(32)), 404));
        assertEquals(Map.of("error", "registration_ref_invalid"), body(() -> api.registration("bad"), 400));
    }

    @Test void phoneHourLimitIsEnforcedAcrossOwnPhoneAndAccountSecurityEndpoints() throws Exception {
        config.put("cn_sms_send_cooldown_seconds", "1");
        config.put("cn_sms_max_sends_per_phone_hour", "2");
        config.put("cn_own_phone_clients", "jwxt-web");

        // Send #1 via AccountSecurityResource (to OLD_PHONE)
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_cross_1", "10.0.0.1")), 200);
        clock.advance(2);

        // Send #2 via OwnPhoneResource for the same phone (uses remoteAddr as source)
        var ownApi = new OwnPhoneResource(session);
        when(session.getContext().getConnection().getRemoteAddr()).thenReturn("10.0.0.2");
        var humanToken = new AccessToken();
        humanToken.subject(SUBJECT);
        humanToken.issuedFor("jwxt-web");
        auth = new AuthResult(user, null, humanToken, browserClient);
        var cap = (LocalCaptchaService.Challenge) call(() -> ownApi.captcha(
                new OwnPhoneResource.Input(OLD_PHONE, null, null, null, null)), 200).getEntity();
        // Directly seed known captcha answer for OwnPhoneResource
        String challengeId = cap.challengeId();
        String capKey = LocalCaptchaService.exclusiveKey("own-phone\nrealm\n" + SUBJECT + "\n" + OLD_PHONE);
        cache.put(capKey, 180, Map.of("id", challengeId, "hash", LocalCaptchaService.digest(challengeId, "ABCDE"),
                "until", Long.toString(Long.MAX_VALUE)));
        body(() -> ownApi.send(new OwnPhoneResource.Input(OLD_PHONE, challengeId, "ABCDE", null, null)), 200);
        clock.advance(2);

        // Send #3 back on AccountSecurityResource hits realm-wide phone_hour limit!
        auth = new AuthResult(service, null, token, client);
        var limited = body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_cross_2", "10.0.0.3")), 429);
        assertEquals("rate_limited", limited.get("error"));
        assertEquals("phone_hour", limited.get("limitScope"));
    }

    @Test void quotaNotSentReleasesAndUnknownRetainsOnPhoneChangeSend() throws Exception {
        config.put("cn_sms_max_sends_per_ip", "1");
        doThrow(new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT, "refused"))
                .doThrow(new IOException("timeout"))
                .when(sender).send(any());
        // NOT_SENT releases quota
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, "10.0.0.9")), 503));
        // Next request is admitted because NOT_SENT released quota, then UNKNOWN retains quota
        assertEquals(Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"),
                body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, "10.0.0.9")), 503));
        // Third request is rate-limited
        var limited = body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, OP_ID, "10.0.0.9")), 429);
        assertEquals("rate_limited", limited.get("error"));
        assertEquals("phone_cooldown", limited.get("limitScope"));
    }

    @Test void invalidEndpointUriReturnsNotSentWithoutConsumingQuotaAcrossSendEndpoints() throws Exception {
        config.put("cn_sms_max_sends_per_ip", "1");
        config.put("cn_own_phone_clients", "jwxt-web");
        senders.when(() -> SmsSenders.create(any()))
                .thenThrow(new HttpTransport.InvalidEndpointException("Expected a secure HTTP endpoint"));

        // AccountSecurityResource.sendOld returns 503 NOT_SENT without consuming quota
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bad_ep", "10.0.0.88")), 503));

        // OwnPhoneResource.send returns 503 NOT_SENT without consuming quota
        var ownApi = new OwnPhoneResource(session);
        when(session.getContext().getConnection().getRemoteAddr()).thenReturn("10.0.0.88");
        var humanToken = new AccessToken();
        humanToken.subject(SUBJECT);
        humanToken.issuedFor("jwxt-web");
        auth = new AuthResult(user, null, humanToken, browserClient);
        var cap = (LocalCaptchaService.Challenge) call(() -> ownApi.captcha(
                new OwnPhoneResource.Input(OLD_PHONE, null, null, null, null)), 200).getEntity();
        String cid = cap.challengeId();
        cache.put(LocalCaptchaService.exclusiveKey("own-phone\nrealm\n" + SUBJECT + "\n" + OLD_PHONE), 180,
                Map.of("id", cid, "hash", LocalCaptchaService.digest(cid, "ABCDE"), "until", Long.toString(Long.MAX_VALUE)));
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                body(() -> ownApi.send(new OwnPhoneResource.Input(OLD_PHONE, cid, "ABCDE", null, null)), 503));

        // Restore valid sender and verify quota was NOT consumed by either pre-send endpoint failure
        auth = new AuthResult(service, null, token, client);
        senders.when(() -> SmsSenders.create(any())).thenReturn(sender);
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bad_ep", "10.0.0.88")), 200);
        verify(sender).send(sent.capture());
        String proofToken = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_bad_ep", sent.getValue().code())), 200).get("proofToken");

        // AccountSecurityResource.sendNew with invalid endpoint returns 503 NOT_SENT without binding target phone
        senders.when(() -> SmsSenders.create(any()))
                .thenThrow(new HttpTransport.InvalidEndpointException("Expected a secure HTTP endpoint"));
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bad_ep", proofToken, NEW_PHONE, "10.0.0.89")), 503));
        // Proof remains unbound so a different new phone succeeds once sender endpoint is fixed
        senders.when(() -> SmsSenders.create(any())).thenReturn(sender);
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_bad_ep", proofToken, "13900001997", "10.0.0.89")), 200);
    }

    @Test void sendNewCapsDistinctPhoneProbesAndRateLimitsSubjectProbes() throws Exception {
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_01", "10.0.0.10")), 200);
        verify(sender).send(sent.capture());
        String proofToken = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_01", sent.getValue().code())), 200).get("proofToken");

        newPhoneOccupied = true;
        // Probe #1 -> 409 phone_unavailable
        assertEquals(Map.of("error", "phone_unavailable"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_01", proofToken, "13900007701", "10.0.0.10")), 409));
        // Duplicate probe of the same number does not double-count probeCount
        assertEquals(Map.of("error", "phone_unavailable"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_01", proofToken, "13900007701", "10.0.0.10")), 409));
        // Probe #2 -> 409 phone_unavailable
        assertEquals(Map.of("error", "phone_unavailable"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_01", proofToken, "13900007702", "10.0.0.10")), 409));
        // Probe #3 reaches maxPhoneProbes=3 -> invalidates proofToken immediately and returns 403 proof_invalid!
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_01", proofToken, "13900007703", "10.0.0.10")), 403));

        // Even a free phone is now rejected because proofToken was revoked
        newPhoneOccupied = false;
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_01", proofToken, "13900008888", "10.0.0.10")), 403));

        // Subject-level probe rate limit (phoneProbeMaxPerMinute=2)
        config.put("cn_account_security_phone_probe_max_per_minute", "2");
        clock.advance(61);
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_02", "10.0.0.11")), 200);
        verify(sender, times(2)).send(sent.capture());
        String proof2 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_02", sent.getValue().code())), 200).get("proofToken");
        newPhoneOccupied = true;
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_02", proof2, "13900007711", "10.0.0.11")), 409);
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_02", proof2, "13900007712", "10.0.0.11")), 409);
        var limited = body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_02", proof2, "13900007713", "10.0.0.11")), 429);
        assertEquals("rate_limited", limited.get("error"));
        assertEquals("phone_probe", limited.get("limitScope"));

        // maxPhoneProbes hard upper bound is 3 (4 fails closed with 503 unavailable)
        config.put("cn_account_security_max_phone_probes", "4");
        assertEquals(Map.of("error", "unavailable"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_02", proof2, "13900007714", "10.0.0.11")), 503));
        config.remove("cn_account_security_max_phone_probes");
        config.remove("cn_account_security_phone_probe_max_per_minute");

        // Available numbers encountering NOT_SENT still consume the per-proof 3-distinct-phone probe budget!
        clock.advance(61);
        newPhoneOccupied = false;
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_03", "10.0.0.12")), 200);
        verify(sender, times(3)).send(sent.capture());
        String proof3 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_03", sent.getValue().code())), 200).get("proofToken");
        doThrow(new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT, "rejected")).when(sender).send(any());
        // 3 distinct available phones all return 503 NOT_SENT (refunding SMS quota, keeping probe history)
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_03", proof3, "13900008801", "10.0.0.12")), 503);
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_03", proof3, "13900008802", "10.0.0.12")), 503);
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_03", proof3, "13900008803", "10.0.0.12")), 503);
        // 4th distinct phone is blocked BEFORE DB occupancy check and revokes the proof!
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_probe_03", proof3, "13900008804", "10.0.0.12")), 403));
    }

    @Test void sendNewLeaseLossAndConcurrentConfirmPreventStaleOtpPublication() throws Exception {
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_lease_01", "10.0.0.21")), 200);
        verify(sender).send(sent.capture());
        String proofToken = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_lease_01", sent.getValue().code())), 200).get("proofToken");
        String proofKey = "cn:phone-change:proof:" + Crypto.sha256(proofToken);

        // Case A: Lease expires during slow SMS and another holder claims embedded proof lease -> stale caller must NOT publish or clear newer lease
        doAnswer(inv -> {
            clock.advance(31);
            var mutated = new HashMap<>(cache.get(proofKey));
            mutated.put("version", "99");
            mutated.put("sendLeaseOwner", "newer-holder");
            mutated.put("sendLeaseUntil", Long.toString(clock.instant().getEpochSecond() + 30L));
            cache.put(proofKey, 600, mutated);
            return null;
        }).when(sender).send(any());
        assertEquals(Map.of("error", "proof_busy"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_lease_01", proofToken, NEW_PHONE, "10.0.0.21")), 409));
        assertEquals("", cache.get(proofKey).get("activeOtpId"));
        assertEquals("newer-holder", cache.get(proofKey).get("sendLeaseOwner"));

        // Case B: confirmNew consumes proof while a resend is in-flight -> resend must return 403 proof_invalid and NOT publish OTP
        doAnswer(inv -> {
            cache.put(proofKey + ":used", 600, Map.of("used", "1"));
            cache.remove(proofKey);
            return null;
        }).when(sender).send(any());
        clock.advance(61);
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_lease_01", proofToken, NEW_PHONE, "10.0.0.21")), 403));
        assertNull(cache.get(proofKey));
    }

    @Test void sendNewConfirmNewAndSendOldVerifyOldPreventInterleavingRaces() throws Exception {
        class InterceptingStore implements SingleUseObjectProvider, PhoneOtp.QuotaStore {
            Runnable beforeProofConsume;
            Runnable beforeProofClaim;
            Runnable beforeRemove;
            int failUsedReplaceCount;
            @Override public java.time.Clock clock() { return clock; }
            @Override public void put(String k, long s, Map<String, String> v) { cache.put(k, s, v); }
            @Override public Map<String, String> get(String k) { return cache.get(k); }
            @Override public Map<String, String> remove(String k) { return cache.remove(k); }
            @Override public boolean replace(String k, Map<String, String> v) { return cache.replace(k, v); }
            @Override public boolean putIfAbsent(String k, long s) { return cache.putIfAbsent(k, s); }
            @Override public boolean contains(String k) { return cache.contains(k); }
            @Override public void close() {}
            @Override public boolean putIfAbsent(String k, Map<String, String> v, long ttl) { return cache.putIfAbsent(k, v, ttl); }
            @Override public boolean replace(String k, Map<String, String> e, Map<String, String> n, long ttl) {
                if ("USED".equals(n.get("status"))) {
                    if (failUsedReplaceCount > 0) {
                        failUsedReplaceCount--;
                        var bumped = new HashMap<>(cache.get(k));
                        bumped.put("version", Long.toString(Long.parseLong(bumped.get("version")) + 1L));
                        cache.put(k, ttl, bumped);
                        return false;
                    }
                    if (beforeProofConsume != null) {
                        var hook = beforeProofConsume;
                        beforeProofConsume = null;
                        hook.run();
                    }
                } else if (beforeProofClaim != null && !n.getOrDefault("sendLeaseOwner", "").isBlank()) {
                    var hook = beforeProofClaim;
                    beforeProofClaim = null;
                    hook.run();
                }
                return cache.replace(k, e, n, ttl);
            }
            @Override public boolean remove(String k, Map<String, String> e) {
                if (beforeRemove != null) {
                    var hook = beforeRemove;
                    beforeRemove = null;
                    hook.run();
                }
                return cache.remove(k, e);
            }
        }
        var hookStore = new InterceptingStore();
        when(session.singleUseObjects()).thenReturn(hookStore);

        // Case 1: Resend publishes code2 right before confirmNew(code1) commits proof CAS -> confirmNew(code1) fails 401, code2 succeeds!
        var codes = new ArrayList<String>();
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            return null;
        }).when(sender).send(any());

        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_01", "10.0.0.31")), 200);
        String proof1 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_01", codes.getLast())), 200).get("proofToken");
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_01", proof1, NEW_PHONE, "10.0.0.31")), 200);
        String code1 = codes.getLast();

        hookStore.beforeProofConsume = () -> {
            clock.advance(61);
            body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_01", proof1, NEW_PHONE, "10.0.0.31")), 200);
        };
        assertEquals(Map.of("error", "code_expired"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, "op_race_01", proof1, NEW_PHONE, code1)), 401));
        assertNull(committedOps.get(SUBJECT + "|bff|op_race_01"));
        String code2 = codes.getLast();
        assertNotEquals(code1, code2);
        body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, "op_race_01", proof1, NEW_PHONE, code2)), 200);
        assertNotNull(committedOps.get(SUBJECT + "|bff|op_race_01"));

        // Case 2: confirmNew(code1) wins while a resend is in-flight over HTTP -> resend fails 403 proof_invalid, NOT 200 SENT
        clock.advance(61);
        dbPhone = OLD_PHONE;
        dbRev = "rev-race-02";
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_02", "10.0.0.32")), 200);
        String proof2 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_02", codes.getLast())), 200).get("proofToken");
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_02", proof2, NEW_PHONE, "10.0.0.32")), 200);
        String race2Code1 = codes.getLast();
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, "op_race_02", proof2, NEW_PHONE, race2Code1)), 200);
            return null;
        }).when(sender).send(any());
        clock.advance(61);
        assertEquals(Map.of("error", "proof_invalid"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_02", proof2, NEW_PHONE, "10.0.0.32")), 403));
        assertEquals("USED", cache.get("cn:phone-change:proof:" + Crypto.sha256(proof2)).get("status"));

        // Case 3: Stalled sendNew #1 whose embedded 30s lease expired cannot overwrite sendNew #2's active OTP
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            return null;
        }).when(sender).send(any());
        clock.advance(3601);
        dbPhone = OLD_PHONE;
        dbRev = "rev-race-03";
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_03", "10.0.0.33")), 200);
        String proof3 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_03", codes.getLast())), 200).get("proofToken");
        boolean[] triggeredSecond = { false };
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            if (!triggeredSecond[0]) {
                triggeredSecond[0] = true;
                clock.advance(61); // Expires #1's 30s embedded lease and cooldown cleanly
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_03", proof3, NEW_PHONE, "10.0.0.33")), 200);
            }
            return null;
        }).when(sender).send(any());
        assertEquals(Map.of("error", "proof_busy"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_03", proof3, NEW_PHONE, "10.0.0.33")), 409));
        String newestCode = codes.getLast();
        body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, "op_race_03", proof3, NEW_PHONE, newestCode)), 200);

        // Case 4: sendOld resend during verifyOld(old1) does not allow verifyOld(old1) to delete old2
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            return null;
        }).when(sender).send(any());
        clock.advance(61);
        dbPhone = OLD_PHONE;
        dbRev = "rev-race-04";
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_04", "10.0.0.34")), 200);
        String oldCode1 = codes.getLast();
        hookStore.beforeRemove = () -> {
            clock.advance(61);
            body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_04", "10.0.0.34")), 200);
        };
        assertEquals(Map.of("error", "code_expired"),
                body(() -> api.verifyOld(new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_04", oldCode1)), 401));
        String oldCode2 = codes.getLast();
        assertNotEquals(oldCode1, oldCode2);
        assertNotNull(body(() -> api.verifyOld(new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_04", oldCode2)), 200).get("proofToken"));

        // Case 5: Lease takeover while new resend #2 is STILL mid-HTTP -> stalled resend #1 cannot publish over #2!
        class MidHttpPause extends RuntimeException {}
        clock.advance(3601);
        dbPhone = OLD_PHONE;
        dbRev = "rev-race-05";
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_05", "10.0.0.35")), 200);
        String proof5 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_05", codes.getLast())), 200).get("proofToken");
        String proofKey5 = "cn:phone-change:proof:" + Crypto.sha256(proof5);
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_05", proof5, NEW_PHONE, "10.0.0.35")), 200);
        String initialOtpId5 = cache.get(proofKey5).get("activeOtpId");
        var sendCall5 = new java.util.concurrent.atomic.AtomicInteger();
        var owner2MidHttpProof5 = new java.util.concurrent.atomic.AtomicReference<Map<String, String>>();
        doAnswer(inv -> {
            if (sendCall5.incrementAndGet() == 1) {
                clock.advance(61); // Expire #1's embedded 30s lease
                assertThrows(MidHttpPause.class, () -> api.sendNew(
                        new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_05", proof5, NEW_PHONE, "10.0.0.35")));
                // Restore #2's mid-HTTP proof snapshot (as if #2 is still blocked inside HTTP)
                cache.put(proofKey5, 600, owner2MidHttpProof5.get());
                return null;
            }
            owner2MidHttpProof5.set(Map.copyOf(cache.get(proofKey5)));
            throw new MidHttpPause();
        }).when(sender).send(any());
        clock.advance(61);
        assertEquals(Map.of("error", "proof_busy"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_05", proof5, NEW_PHONE, "10.0.0.35")), 409));
        assertEquals(owner2MidHttpProof5.get(), cache.get(proofKey5));
        assertEquals(initialOtpId5, cache.get(proofKey5).get("activeOtpId"));

        // Case 6: First-bind NOT_SENT after lease takeover while #2 is mid-HTTP cannot clear boundNewPhone!
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            return null;
        }).when(sender).send(any());
        clock.advance(86401);
        dbPhone = OLD_PHONE;
        dbRev = "rev-race-06";
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_06", "10.0.0.36")), 200);
        String proof6 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_06", codes.getLast())), 200).get("proofToken");
        String proofKey6 = "cn:phone-change:proof:" + Crypto.sha256(proof6);
        var sendCall6 = new java.util.concurrent.atomic.AtomicInteger();
        var owner2MidHttpProof6 = new java.util.concurrent.atomic.AtomicReference<Map<String, String>>();
        doAnswer(inv -> {
            if (sendCall6.incrementAndGet() == 1) {
                clock.advance(61);
                assertThrows(MidHttpPause.class, () -> api.sendNew(
                        new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_06", proof6, NEW_PHONE, "10.0.0.36")));
                cache.put(proofKey6, 600, owner2MidHttpProof6.get());
                throw new SmsDeliveryException(SmsDeliveryException.Outcome.NOT_SENT, "late reject");
            }
            owner2MidHttpProof6.set(Map.copyOf(cache.get(proofKey6)));
            throw new MidHttpPause();
        }).when(sender).send(any());
        assertEquals(Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_06", proof6, NEW_PHONE, "10.0.0.36")), 503));
        assertEquals(NEW_PHONE, cache.get(proofKey6).get("boundNewPhone"));
        assertEquals(owner2MidHttpProof6.get(), cache.get(proofKey6));

        // Case 7: Caller A pauses BEFORE claiming proof lease while B claims lease and stays mid-HTTP -> A fails 409 and cannot overwrite B!
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            return null;
        }).when(sender).send(any());
        clock.advance(86401);
        dbPhone = OLD_PHONE;
        dbRev = "rev-race-07";
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_07", "10.0.0.37")), 200);
        String proof7 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_07", codes.getLast())), 200).get("proofToken");
        String proofKey7 = "cn:phone-change:proof:" + Crypto.sha256(proof7);
        var ownerBMidHttpProof7 = new java.util.concurrent.atomic.AtomicReference<Map<String, String>>();
        doAnswer(inv -> {
            ownerBMidHttpProof7.set(Map.copyOf(cache.get(proofKey7)));
            throw new MidHttpPause();
        }).when(sender).send(any());
        hookStore.beforeProofClaim = () -> {
            // While A holds its pre-claim proof snapshot, B runs, claims sendLeaseOwner, and pauses mid-HTTP
            assertThrows(MidHttpPause.class, () -> api.sendNew(
                    new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_07", proof7, NEW_PHONE, "10.0.0.37")));
            cache.put(proofKey7, 600, ownerBMidHttpProof7.get());
        };
        assertEquals(Map.of("error", "proof_busy"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_07", proof7, NEW_PHONE, "10.0.0.37")), 409));
        // B's proof snapshot (owner + version + boundNewPhone) MUST be 100% intact!
        assertEquals(ownerBMidHttpProof7.get(), cache.get(proofKey7));

        // Case 8: confirmNew exhausting 8 CAS retries returns 409 proof_busy WITHOUT burning the valid OTP -> retry with SAME code succeeds!
        doAnswer(inv -> {
            codes.add(inv.getArgument(0, SmsSender.Message.class).code());
            return null;
        }).when(sender).send(any());
        clock.advance(86401);
        dbPhone = OLD_PHONE;
        dbRev = "rev-race-08";
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_08", "10.0.0.38")), 200);
        String proof8 = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_race_08", codes.getLast())), 200).get("proofToken");
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_race_08", proof8, NEW_PHONE, "10.0.0.38")), 200);
        String code8 = codes.getLast();
        hookStore.failUsedReplaceCount = 8;
        assertEquals(Map.of("error", "proof_busy"),
                body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, "op_race_08", proof8, NEW_PHONE, code8)), 409));
        assertNull(committedOps.get(SUBJECT + "|bff|op_race_08"));
        // Same valid code MUST still confirm cleanly (not 429 code_limited)!
        body(() -> api.confirmNew(new AccountSecurityResource.NewConfirmInput(SUBJECT, "WEB", LOGIN_REF, "op_race_08", proof8, NEW_PHONE, code8)), 200);
        assertNotNull(committedOps.get(SUBJECT + "|bff|op_race_08"));
    }

    @Test void sendNewUsesInfinispanInflightMutexWithoutPgLock() throws Exception {
        var sent = ArgumentCaptor.forClass(SmsSender.Message.class);
        body(() -> api.sendOld(new AccountSecurityResource.OldSendInput(SUBJECT, "WEB", LOGIN_REF, "op_mutex_01", "10.0.0.20")), 200);
        verify(sender).send(sent.capture());
        String proofToken = (String) body(() -> api.verifyOld(
                new AccountSecurityResource.OldVerifyInput(SUBJECT, "WEB", LOGIN_REF, "op_mutex_01", sent.getValue().code())), 200).get("proofToken");

        // Simulate concurrent in-flight sendNew holding the embedded proof lease
        String proofKey = "cn:phone-change:proof:" + Crypto.sha256(proofToken);
        var held = new HashMap<>(cache.get(proofKey));
        held.put("sendLeaseOwner", "other-req");
        held.put("sendLeaseUntil", Long.toString(clock.instant().getEpochSecond() + 20L));
        cache.put(proofKey, 600, held);
        assertEquals(Map.of("error", "proof_busy"),
                body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_mutex_01", proofToken, NEW_PHONE, "10.0.0.20")), 409));

        // Once lease expires/clears, sendNew succeeds, clears embedded lease, and never invokes store.lockAppOtp across HTTP!
        clock.advance(21);
        int storeCountBefore = stores.constructed().size();
        body(() -> api.sendNew(new AccountSecurityResource.NewSendInput(SUBJECT, "WEB", LOGIN_REF, "op_mutex_01", proofToken, NEW_PHONE, "10.0.0.20")), 200);
        for (int i = storeCountBefore; i < stores.constructed().size(); i++) {
            verify(stores.constructed().get(i), never()).lockAppOtp(anyString(), anyString());
        }
        assertEquals("", cache.get(proofKey).get("sendLeaseOwner"));
    }

    @Test void revokeOtherSessionsAndRevokeAllSessionsContract() {
        var otherUser = mock(UserModel.class);
        when(otherUser.getId()).thenReturn("other-user");
        var keepSess = mock(UserSessionModel.class);
        when(keepSess.getId()).thenReturn("sess-keep");
        when(keepSess.getUser()).thenReturn(user);
        var otherSess = mock(UserSessionModel.class);
        when(otherSess.getId()).thenReturn("sess-other");
        when(otherSess.getUser()).thenReturn(user);
        var foreignSess = mock(UserSessionModel.class);
        when(foreignSess.getId()).thenReturn("sess-foreign");
        when(foreignSess.getUser()).thenReturn(otherUser);
        var offlineSess = mock(UserSessionModel.class);
        when(offlineSess.getId()).thenReturn("sess-offline");
        when(offlineSess.getUser()).thenReturn(user);
        var linkedOfflineSess = mock(UserSessionModel.class);
        when(linkedOfflineSess.getId()).thenReturn("sess-keep");
        when(linkedOfflineSess.getUser()).thenReturn(user);
        var foreignOfflineSess = mock(UserSessionModel.class);
        when(foreignOfflineSess.getId()).thenReturn("sess-offline-foreign");
        when(foreignOfflineSess.getUser()).thenReturn(otherUser);

        when(session.sessions().getUserSession(realm, "sess-keep")).thenReturn(keepSess);
        when(session.sessions().getUserSession(realm, "sess-other")).thenReturn(otherSess);
        when(session.sessions().getUserSession(realm, "sess-foreign")).thenReturn(foreignSess);
        when(session.sessions().getUserSession(realm, "sess-offline")).thenReturn(null);
        when(session.sessions().getUserSession(realm, "sess-offline-foreign")).thenReturn(null);
        when(session.sessions().getOfflineUserSession(realm, "sess-other")).thenReturn(null);
        when(session.sessions().getOfflineUserSession(realm, "sess-foreign")).thenReturn(null);
        when(session.sessions().getOfflineUserSession(realm, "sess-offline")).thenReturn(offlineSess);
        when(session.sessions().getOfflineUserSession(realm, "sess-offline-foreign")).thenReturn(foreignOfflineSess);
        when(session.sessions().getUserSessionsStream(realm, user)).thenAnswer(c -> Stream.of(keepSess, otherSess));
        when(session.sessions().getOfflineUserSessionsStream(realm, user)).thenAnswer(c -> Stream.of(offlineSess, linkedOfflineSess));

        try (var authMgr = mockStatic(AuthenticationManager.class)) {
            // 1. revoke-others with valid keepIdpSessionId keeps only sess-keep, backchannel-logouts other online + unlinked offline,
            // and removes linked offline without tearing down the kept online session
            var resKeep = body(() -> api.revokeOtherSessions(new AccountSecurityResource.RevokeSessionsInput(
                    SUBJECT, "WEB", LOGIN_REF, "op_rev_01", "sess-keep", null)), 200);
            assertEquals("COMPLETED", resKeep.get("status"));
            assertEquals(1, resKeep.get("revokedOnlineSessions"));
            assertEquals(2, resKeep.get("revokedOfflineSessions"));
            assertEquals("sess-keep", resKeep.get("keptIdpSessionId"));
            authMgr.verify(() -> AuthenticationManager.backchannelLogout(eq(session), eq(realm), eq(otherSess), any(), any(), any(), eq(true), eq(false)));
            authMgr.verify(() -> AuthenticationManager.backchannelLogout(eq(session), eq(realm), eq(offlineSess), any(), any(), any(), eq(true), eq(true)));
            authMgr.verify(() -> AuthenticationManager.backchannelLogout(eq(session), eq(realm), eq(keepSess), any(), any(), any(), anyBoolean(), anyBoolean()), never());
            authMgr.verify(() -> AuthenticationManager.backchannelLogout(eq(session), eq(realm), eq(linkedOfflineSess), any(), any(), any(), anyBoolean(), anyBoolean()), never());
            verify(session.sessions()).removeOfflineUserSession(realm, linkedOfflineSess);

            // 2. Foreign or missing keepIdpSessionId returns 403 session_mismatch
            assertEquals(Map.of("error", "session_mismatch"), body(() -> api.revokeOtherSessions(
                    new AccountSecurityResource.RevokeSessionsInput(SUBJECT, "WEB", LOGIN_REF, "op_rev_02", "sess-foreign", null)), 403));
            assertEquals(Map.of("error", "session_mismatch"), body(() -> api.revokeOtherSessions(
                    new AccountSecurityResource.RevokeSessionsInput(SUBJECT, "WEB", LOGIN_REF, "op_rev_03", "sess-missing", null)), 403));

            // 3. revoke-all with null onlyIdpSessionId revokes ALL online + offline sessions via offline-aware backchannelLogout (even for disabled user!)
            when(user.isEnabled()).thenReturn(false);
            var resAll = body(() -> api.revokeAllSessions(new AccountSecurityResource.RevokeSessionsInput(
                    SUBJECT, "APP", LOGIN_REF, "op_rev_04", null, null)), 200);
            assertEquals(2, resAll.get("revokedOnlineSessions"));
            assertEquals(2, resAll.get("revokedOfflineSessions"));
            assertNull(resAll.get("keptIdpSessionId"));
            authMgr.verify(() -> AuthenticationManager.backchannelLogout(eq(session), eq(realm), eq(linkedOfflineSess), any(), any(), any(), eq(true), eq(true)));

            // 4. revoke-all with onlyIdpSessionId revokes online, offline-only, or both, and rejects foreign online/offline owner
            var resOnly = body(() -> api.revokeAllSessions(new AccountSecurityResource.RevokeSessionsInput(
                    SUBJECT, "APP", LOGIN_REF, "op_rev_05", null, "sess-other")), 200);
            assertEquals(1, resOnly.get("revokedOnlineSessions"));
            assertEquals(0, resOnly.get("revokedOfflineSessions"));

            var resOfflineOnly = body(() -> api.revokeAllSessions(new AccountSecurityResource.RevokeSessionsInput(
                    SUBJECT, "APP", LOGIN_REF, "op_rev_05b", null, "sess-offline")), 200);
            assertEquals(0, resOfflineOnly.get("revokedOnlineSessions"));
            assertEquals(1, resOfflineOnly.get("revokedOfflineSessions"));

            assertEquals(Map.of("error", "session_mismatch"), body(() -> api.revokeAllSessions(
                    new AccountSecurityResource.RevokeSessionsInput(SUBJECT, "APP", LOGIN_REF, "op_rev_06", null, "sess-foreign")), 403));
            assertEquals(Map.of("error", "session_mismatch"), body(() -> api.revokeAllSessions(
                    new AccountSecurityResource.RevokeSessionsInput(SUBJECT, "APP", LOGIN_REF, "op_rev_06b", null, "sess-offline-foreign")), 403));

            // 5. Service account cannot be targeted
            when(session.users().getUserById(realm, "sa-user")).thenReturn(service);
            assertEquals(Map.of("error", "account_unavailable"), body(() -> api.revokeAllSessions(
                    new AccountSecurityResource.RevokeSessionsInput("sa-user", "WEB", LOGIN_REF, "op_rev_07", null, null)), 403));
        }
    }

    @Test void passwordActionStatusFallsBackToPgReceiptAndRegistrationRejectsServiceAccount() {
        String ticketId = "b".repeat(32);
        passwordOps.put("bff|" + ticketId, new PhoneNumberStore.PasswordOperationReceipt(SUBJECT, ticketId, "op_pwd_durable", 1750000123L, true));

        // Cache is completely empty (simulating container restart / Infinispan eviction) -> PG fallback succeeds!
        var status = body(() -> api.passwordActionStatus(ticketId, SUBJECT), 200);
        assertEquals("COMPLETED", status.get("status"));
        assertEquals(SUBJECT, status.get("subject"));
        assertEquals("op_pwd_durable", status.get("operationId"));
        assertEquals(1750000123L, status.get("completedAt"));
        assertEquals(true, status.get("logoutOtherSessions"));

        // Optional subject omitted also falls back cleanly
        var statusNoSub = body(() -> api.passwordActionStatus(ticketId, null), 200);
        assertEquals("COMPLETED", statusNoSub.get("status"));

        // Wrong subject query parameter returns 404
        assertEquals(Map.of("error", "not_found"), body(() -> api.passwordActionStatus(ticketId, "other-sub"), 404));

        // registration() rejects service account
        when(session.users().getUserByUsername(realm, "ServiceRef01")).thenReturn(service);
        assertEquals(Map.of("error", "not_found"), body(() -> api.registration("ServiceRef01"), 404));
    }

    @Test void ownPhoneCaptchaRateLimitSharesAcrossTargetPhonesAndReplacesAtomically() {
        config.put("cn_own_phone_clients", "jwxt-web");
        config.put("cn_own_phone_captcha_max_per_source", "2");
        config.put("cn_own_phone_captcha_rate_window_seconds", "60");
        var ownApi = new OwnPhoneResource(session);
        var humanToken = new AccessToken();
        humanToken.subject(SUBJECT);
        humanToken.issuedFor("jwxt-web");
        auth = new AuthResult(user, null, humanToken, browserClient);

        String activeKey = LocalCaptchaService.exclusiveKey("own-phone\nrealm\n" + SUBJECT + "\n" + OLD_PHONE);
        var c1 = (LocalCaptchaService.Challenge) call(() -> ownApi.captcha(
                new OwnPhoneResource.Input(OLD_PHONE, null, null, null, null)), 200).getEntity();
        assertEquals(c1.challengeId(), cache.get(activeKey).get("id"));

        var c2 = (LocalCaptchaService.Challenge) call(() -> ownApi.captcha(
                new OwnPhoneResource.Input(OLD_PHONE, null, null, null, null)), 200).getEntity();
        assertEquals(c2.challengeId(), cache.get(activeKey).get("id"));
        assertFalse(new LocalCaptchaService(cache, clock).consumeExclusive(
                cache, "own-phone\nrealm\n" + SUBJECT + "\n" + OLD_PHONE, c1.challengeId(), "ABCDE"));

        // Switching to a DIFFERENT target phone MUST still hit the same subject-scoped CAPTCHA rate limit!
        var limited = body(() -> ownApi.captcha(new OwnPhoneResource.Input(NEW_PHONE, null, null, null, null)), 429);
        assertEquals("rate_limited", limited.get("error"));
        assertEquals("captcha_source", limited.get("limitScope"));
    }

    @Test void securityEventDeliveryInspectionReplayAndAuthorizationRevoked() {
        var prevCfg = SecurityEventListenerProvider.sharedConfig();
        var prevStore = SecurityEventListenerProvider.sharedStore();
        var mockCfg = mock(SecurityEventConfig.class);
        var mockStore = mock(SecurityEventStore.class);
        SecurityEventListenerProvider.setSharedForTest(mockCfg, mockStore);
        try {
            String deliveryId = "dlv_0123456789abcdef01234567";
            var snap = new SecurityEventModels.DeliverySnapshot(
                    deliveryId, "evt_0123456789abcdef01234567", "realm", "kc-central-main", SUBJECT,
                    "org_0123456789abcdef01234567", "https://school-a.test/api/v1/auth/security-events",
                    "https://school-a.test", SecurityEventModels.EventType.ACCOUNT_DISABLED,
                    SecurityEventModels.AccountStatus.DISABLED, 2L, 1L, 1_797_000_000L, 1_797_000_000L,
                    SecurityEventModels.DeliveryStatus.QUARANTINED, 1, null, 409,
                    "AUTH.SECURITY_EVENT_VERSION_CONFLICT", null, null, null, 1_797_000_000L);
            when(mockStore.findDelivery(session, "realm", deliveryId)).thenReturn(snap);
            var inspected = body(() -> api.securityEventDelivery(deliveryId), 200);
            assertEquals("QUARANTINED", inspected.get("status"));
            assertEquals("AUTH.SECURITY_EVENT_VERSION_CONFLICT", inspected.get("lastErrorCode"));
            assertEquals("2", inspected.get("stateVersion"));
            assertEquals(Map.of("error", "not_found"), body(() -> api.securityEventDelivery("dlv_ffffffffffffffffffffffff"), 404));
            assertEquals(Map.of("error", "delivery_id_invalid"), body(() -> api.securityEventDelivery("bad"), 400));

            when(mockStore.replayDelivery(session, realm, mockCfg, deliveryId)).thenReturn(SecurityEventStore.ReplayOutcome.REPLAYED);
            assertEquals(Map.of("status", "REPLAY_SCHEDULED", "deliveryId", deliveryId),
                    body(() -> api.replaySecurityEventDelivery(deliveryId), 200));
            when(mockStore.replayDelivery(session, realm, mockCfg, deliveryId)).thenReturn(SecurityEventStore.ReplayOutcome.ALREADY_DELIVERED);
            assertEquals(Map.of("error", "already_delivered"), body(() -> api.replaySecurityEventDelivery(deliveryId), 409));
            when(mockStore.replayDelivery(session, realm, mockCfg, deliveryId)).thenReturn(SecurityEventStore.ReplayOutcome.TARGET_NOT_CONFIGURED);
            assertEquals(Map.of("error", "target_not_configured"), body(() -> api.replaySecurityEventDelivery(deliveryId), 409));

            // Authorization revoked requires configured realm and handles RECORDED, IDEMPOTENT_REPLAY, OPERATION_CONFLICT, ACCOUNT_DELETED, ACCOUNT_UNAVAILABLE
            when(mockCfg.forRealm(realm)).thenReturn(null);
            assertEquals(Map.of("error", "unavailable"), body(() -> api.recordAuthorizationRevoked(
                    new AccountSecurityResource.AuthorizationRevokedInput(SUBJECT, "op_auth_rev_01")), 503));

            var realmCfg = new SecurityEventConfig.RealmConfig("realm", "kc-central-main", "https://idp.test/realms/r",
                    List.of(new SecurityEventConfig.Target("PLATFORM", "https://p.test/e", "https://p.test")));
            when(mockCfg.forRealm(realm)).thenReturn(realmCfg);
            var recordedEv = new SecurityEventModels.RecordedEvent("evt_authrev0000000000000001", "realm", "kc-central-main",
                    SUBJECT, SecurityEventModels.EventType.AUTHORIZATION_REVOKED,
                    SecurityEventModels.AccountStatus.ENABLED, 1L, 1L, 1_797_000_000L, 1_797_000_000L, 1, false);
            when(mockStore.recordAuthorizationRevoked(session, realm, realmCfg, "bff", SUBJECT, "op_auth_rev_02", Boolean.TRUE))
                    .thenReturn(new SecurityEventStore.AuthorizationRevokedResult(
                            SecurityEventStore.AuthorizationRevokedStatus.RECORDED, recordedEv));
            var recorded = body(() -> api.recordAuthorizationRevoked(
                    new AccountSecurityResource.AuthorizationRevokedInput(SUBJECT, "op_auth_rev_02")), 200);
            assertEquals("RECORDED", recorded.get("status"));
            assertEquals("AUTHORIZATION_REVOKED", recorded.get("eventType"));
            assertEquals("1", recorded.get("stateVersion"));
            assertEquals("1", recorded.get("revocationVersion"));
            assertEquals(false, recorded.get("idempotentReplay"));

            // Operation conflict -> 409 operation_id_conflict
            when(mockStore.recordAuthorizationRevoked(session, realm, realmCfg, "bff", SUBJECT, "op_auth_rev_dup", Boolean.TRUE))
                    .thenReturn(new SecurityEventStore.AuthorizationRevokedResult(
                            SecurityEventStore.AuthorizationRevokedStatus.OPERATION_CONFLICT, null));
            assertEquals(Map.of("error", "operation_id_conflict"), body(() -> api.recordAuthorizationRevoked(
                    new AccountSecurityResource.AuthorizationRevokedInput(SUBJECT, "op_auth_rev_dup")), 409));

            // Deleted user (no UserModel row, DELETED tombstone in store) -> 409 account_deleted (RR-013)
            when(session.users().getUserById(realm, "deleted-sub")).thenReturn(null);
            when(mockStore.recordAuthorizationRevoked(session, realm, realmCfg, "bff", "deleted-sub", "op_auth_rev_del", null))
                    .thenReturn(new SecurityEventStore.AuthorizationRevokedResult(
                            SecurityEventStore.AuthorizationRevokedStatus.ACCOUNT_DELETED, null));
            assertEquals(Map.of("error", "account_deleted"), body(() -> api.recordAuthorizationRevoked(
                    new AccountSecurityResource.AuthorizationRevokedInput("deleted-sub", "op_auth_rev_del")), 409));

            // Unknown user (no UserModel row, no tombstone) -> 403 account_unavailable
            when(mockStore.recordAuthorizationRevoked(session, realm, realmCfg, "bff", "missing-sub", "op_auth_rev_miss", null))
                    .thenReturn(new SecurityEventStore.AuthorizationRevokedResult(
                            SecurityEventStore.AuthorizationRevokedStatus.ACCOUNT_UNAVAILABLE, null));
            assertEquals(Map.of("error", "account_unavailable"), body(() -> api.recordAuthorizationRevoked(
                    new AccountSecurityResource.AuthorizationRevokedInput("missing-sub", "op_auth_rev_miss")), 403));

            // revoke-others and revoke-all must NEVER invoke SecurityEventStore
            when(session.sessions().getUserSessionsStream(realm, user)).thenAnswer(inv -> Stream.empty());
            when(session.sessions().getOfflineUserSessionsStream(realm, user)).thenAnswer(inv -> Stream.empty());
            body(() -> api.revokeOtherSessions(new AccountSecurityResource.RevokeSessionsInput(
                    SUBJECT, "APP", LOGIN_REF, "op_rev_noevt_1", null, null)), 200);
            body(() -> api.revokeAllSessions(new AccountSecurityResource.RevokeSessionsInput(
                    SUBJECT, "APP", LOGIN_REF, "op_rev_noevt_2", null, null)), 200);
            verify(mockStore, never()).recordSessionsRevoked(any(), any(), any(), any(), anyBoolean(), anyBoolean());
            verify(mockStore, never()).recordAccountStatusFlip(any(), any(), any(), any(), anyBoolean());
            verify(mockStore, never()).recordAccountDeleted(any(), any(), any(), any());
        } finally {
            SecurityEventListenerProvider.setSharedForTest(prevCfg, prevStore);
        }
    }
}
