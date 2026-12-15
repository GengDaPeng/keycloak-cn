package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.Response;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.common.Profile;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.credential.CredentialInput;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

class ActionRequiredActionsTest {
    private static final String SUBJECT_A = "user-a";
    private static final String SUBJECT_B = "user-b";

    private final TestState cache = new TestState();
    private final ActionTicketStore store = new ActionTicketStore(cache);
    private final RequiredActionContext context = mock(RETURNS_DEEP_STUBS);
    private final KeycloakSession session = mock(RETURNS_DEEP_STUBS);
    private final RealmModel realm = mock(RETURNS_DEEP_STUBS);
    private final ClientModel client = mock();
    private final AuthenticationSessionModel auth = mock(RETURNS_DEEP_STUBS);
    private final UserModel userA = mock(RETURNS_DEEP_STUBS);
    private final UserModel userB = mock(RETURNS_DEEP_STUBS);
    private final LoginFormsProvider form = mock(RETURNS_SELF);
    private final MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
    private final Map<String, String> authNotes = new HashMap<>();
    private final Map<String, String> clientNotes = new HashMap<>();
    private final Map<String, String> realmAttrs = new HashMap<>();
    private final List<KeycloakTransaction> afterCommit = new ArrayList<>();
    private RequiredActionContext.Status status = RequiredActionContext.Status.CHALLENGE;
    private boolean userAHasPassword = true;

    @BeforeAll static void enableDefaultFeatures() { Profile.configure(); }
    @AfterAll static void clearFeatures() { Profile.reset(); }

    @BeforeEach void setup() {
        when(context.getSession()).thenReturn(session);
        when(context.getRealm()).thenReturn(realm);
        when(context.getAuthenticationSession()).thenReturn(auth);
        when(context.getUser()).thenReturn(userA);
        when(context.form()).thenReturn(form);
        when(context.getHttpRequest().getDecodedFormParameters()).thenReturn(formData);
        when(context.getStatus()).thenAnswer(call -> status);
        doAnswer(call -> { status = RequiredActionContext.Status.SUCCESS; return null; }).when(context).success();
        doAnswer(call -> { status = RequiredActionContext.Status.FAILURE; return null; }).when(context).failure(anyString());
        doAnswer(call -> { status = RequiredActionContext.Status.CHALLENGE; return null; }).when(context).challenge(any(Response.class));
        doAnswer(call -> { status = RequiredActionContext.Status.CANCELLED; return null; }).when(context).cancel();

        when(session.singleUseObjects()).thenReturn(cache);
        when(session.getKeycloakSessionFactory()).thenReturn(null);
        doReturn(null).when(session).getProvider(JpaConnectionProvider.class);
        when(session.sessions().getUserSessionsStream(eq(realm), any(UserModel.class))).thenAnswer(call -> Stream.empty());
        when(session.sessions().getOfflineUserSessionsStream(eq(realm), any(UserModel.class))).thenAnswer(call -> Stream.empty());
        when(session.getContext().getRealm()).thenReturn(realm);
        when(session.getContext().getAuthenticationSession()).thenReturn(auth);
        when(realm.getId()).thenReturn("realm");
        when(realm.getAttribute(anyString())).thenAnswer(call -> realmAttrs.get(call.getArgument(0)));
        when(client.getClientId()).thenReturn("jwxt-web");
        when(auth.getClient()).thenReturn(client);
        when(auth.getAuthenticatedUser()).thenAnswer(call -> context.getUser());
        when(auth.getAuthNote(anyString())).thenAnswer(call -> authNotes.get(call.getArgument(0)));
        doAnswer(call -> authNotes.put(call.getArgument(0), call.getArgument(1))).when(auth).setAuthNote(anyString(), anyString());
        when(auth.getClientNote(anyString())).thenAnswer(call -> clientNotes.get(call.getArgument(0)));
        when(form.createResponse(any())).thenReturn(mock(Response.class));

        when(userA.getId()).thenReturn(SUBJECT_A);
        when(userA.getUsername()).thenReturn("alice");
        when(userA.credentialManager().isConfiguredFor(PasswordCredentialModel.TYPE)).thenAnswer(call -> userAHasPassword);
        when(userA.credentialManager().updateCredential(any(CredentialInput.class))).thenReturn(true);

        when(userB.getId()).thenReturn(SUBJECT_B);
        when(userB.getUsername()).thenReturn("bob");
        when(userB.credentialManager().isConfiguredFor(PasswordCredentialModel.TYPE)).thenReturn(true);

        var txManager = session.getTransactionManager();
        doAnswer(call -> {
            afterCommit.add(call.getArgument(0));
            return null;
        }).when(txManager).enlistAfterCompletion(any(KeycloakTransaction.class));
    }

    private void commitTransactions() {
        for (var tx : afterCommit) {
            tx.begin();
            tx.commit();
        }
        afterCommit.clear();
    }

    private ActionTicketStore.Ticket issuePasswordTicket(boolean hasPassword) {
        var ticket = store.issue(ActionTicketStore.Kind.PASSWORD_ACTION, "realm", "bff", "jwxt-web",
                SUBJECT_A, "WEB", "login-ref-1", "op-pwd-01", "", "", hasPassword, 300);
        clientNotes.put(Constants.KC_ACTION, UserModel.RequiredAction.UPDATE_PASSWORD.name());
        clientNotes.put(Constants.KC_ACTION_PARAMETER, ticket.ticketId());
        return ticket;
    }

    @Test void updatePasswordNonAiaPassesThroughAndSetsModeForPasswordlessAndValidationErrors() {
        var action = new CnUpdatePasswordAction();
        assertEquals(10, action.order());
        assertInstanceOf(CnUpdatePasswordAction.class, action.create(session));
        assertNotEquals(-1, action.getMaxAuthAge(session));
        userAHasPassword = false;
        action.requiredActionChallenge(context);
        verify(form).setAttribute("cnPasswordMode", "set");
        verify(context).challenge(any());
        verify(context, never()).failure(anyString());

        // Validation failure on POST (mismatched confirm) must preserve set mode and user's logout-sessions choice
        formData.putSingle("password-new", "StrongPass!123");
        formData.putSingle("password-confirm", "Different!123");
        action.processAction(context);
        verify(form, times(2)).setAttribute("cnPasswordMode", "set");
        verify(form).setAttribute("cnLogoutOtherSessions", false);
    }

    @Test void updatePasswordPasswordedRequiresFreshPasswordAndCommitsReceipt() {
        var rejectedTicket = issuePasswordTicket(true);
        var action = new CnUpdatePasswordAction();
        assertEquals(-1, action.getMaxAuthAge(session));

        // SMS-only auth rejected and consumes ticket cleanly to terminal FAILED
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_SUBJECT, SUBJECT_A);
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_METHOD, "sms");
        action.requiredActionChallenge(context);
        verify(context).failure("cnActionExpired");
        assertNull(store.loadActive(rejectedTicket.ticketId()));
        assertEquals("FAILED", store.loadResult(rejectedTicket.ticketId()).status());
        assertEquals("reauth_required", store.loadResult(rejectedTicket.ticketId()).reason());

        // Fresh password with a fresh ticket succeeds
        var ticket = issuePasswordTicket(true);
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_METHOD, "password");
        authNotes.put(AuthenticationManager.PASSWORD_VALIDATED, "true");
        action.requiredActionChallenge(context);
        verify(form).setAttribute("cnPasswordMode", "update");

        // Mismatched confirm keeps ticket active!
        formData.putSingle("password-new", "StrongPass!123");
        formData.putSingle("password-confirm", "Different!123");
        action.processAction(context);
        assertEquals(RequiredActionContext.Status.CHALLENGE, status);
        assertNotNull(store.loadActive(ticket.ticketId()));

        // Valid confirm updates password, acquires subject lock even for hasPassword=true, and commits COMPLETED
        formData.putSingle("password-confirm", "StrongPass!123");
        formData.putSingle("logout-sessions", "on");
        try (var pns = mockStatic(PhoneNumberStore.class)) {
            action.processAction(context);
            assertEquals(RequiredActionContext.Status.SUCCESS, status);
            verify(userA.credentialManager()).updateCredential(any(CredentialInput.class));
            pns.verify(() -> PhoneNumberStore.lockPasswordActionAndHasPassword(session, realm, SUBJECT_A));
            pns.verify(() -> PhoneNumberStore.recordPasswordOperation(
                    eq(session), eq(realm), eq(userA), eq(SUBJECT_A), eq("bff"),
                    eq(ticket.ticketId()), eq("op-pwd-01"), anyLong(), eq(true)));
            pns.verify(() -> PhoneNumberStore.flushJpa(session));
        }
        assertNull(store.loadActive(ticket.ticketId()));
        commitTransactions();
        var result = store.loadResult(ticket.ticketId());
        assertEquals("COMPLETED", result.status());
        assertTrue(result.logoutOtherSessions());

        // Single-winner guarantee: concurrent subject_mismatch cannot overwrite COMPLETED!
        assertFalse(store.fail(session, ticket, "subject_mismatch"));
        assertEquals("COMPLETED", store.loadResult(ticket.ticketId()).status());
    }

    @Test void updatePasswordInitiatedActionCanceledMarksTicketCancelledAndNeverBypassesGuard() {
        var ticket = issuePasswordTicket(true);
        var action = new CnUpdatePasswordAction();
        action.initiatedActionCanceled(session, auth);
        assertNull(store.loadActive(ticket.ticketId()));
        assertEquals("CANCELLED", store.loadResult(ticket.ticketId()).status());

        // Even if cancel-aia=true is posted to processAction during enforced flow, verifyContext STILL runs!
        var ticket2 = issuePasswordTicket(true);
        when(context.getUser()).thenReturn(userB);
        formData.putSingle("cancel-aia", "true");
        action.processAction(context);
        verify(context).failure("cnAccountMismatch");
        verify(userB.credentialManager(), never()).updateCredential(any());
        assertEquals("FAILED", store.loadResult(ticket2.ticketId()).status());
    }

    @Test void updatePasswordPasswordlessAllowsSmsAndBlocksToctouDowngrade() {
        userAHasPassword = false;
        var ticket = issuePasswordTicket(false);
        var action = new CnUpdatePasswordAction();

        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_SUBJECT, SUBJECT_A);
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_METHOD, "sms");
        action.requiredActionChallenge(context);
        verify(form).setAttribute("cnPasswordMode", "set");

        // If user gained a password concurrently, SMS auth is rejected and ticket terminates!
        userAHasPassword = true;
        formData.putSingle("password-new", "FirstPass!123");
        formData.putSingle("password-confirm", "FirstPass!123");
        action.processAction(context);
        verify(context).failure("cnActionExpired");
        verify(userA.credentialManager(), never()).updateCredential(any());
        assertNull(store.loadActive(ticket.ticketId()));

        // Fresh ticket when still passwordless succeeds via SMS
        userAHasPassword = false;
        var ticket2 = issuePasswordTicket(false);
        action.processAction(context);
        assertEquals(RequiredActionContext.Status.SUCCESS, status);
        commitTransactions();
        assertEquals("COMPLETED", store.loadResult(ticket2.ticketId()).status());

        // Even if CachedUserModel still reports hasPassword=false, DB credential check under lock blocks a second SMS ticket!
        var ticket3 = issuePasswordTicket(false);
        try (var mockedStore = mockStatic(PhoneNumberStore.class)) {
            mockedStore.when(() -> PhoneNumberStore.lockPasswordActionAndHasPassword(session, realm, SUBJECT_A))
                    .thenReturn(true);
            action.processAction(context);
            verify(context, times(2)).failure("cnActionExpired");
            assertEquals("FAILED", store.loadResult(ticket3.ticketId()).status());
            assertEquals("reauth_required", store.loadResult(ticket3.ticketId()).reason());
        }
    }

    @Test void updatePasswordSubjectMismatchConsumesTicketAndWritesZeroPassword() {
        var ticket = issuePasswordTicket(true);
        when(context.getUser()).thenReturn(userB);
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_SUBJECT, SUBJECT_B);
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_METHOD, "password");
        authNotes.put(AuthenticationManager.PASSWORD_VALIDATED, "true");

        var action = new CnUpdatePasswordAction();
        action.requiredActionChallenge(context);
        verify(context).failure("cnAccountMismatch");
        verify(userB.credentialManager(), never()).updateCredential(any());
        verify(userA.credentialManager(), never()).updateCredential(any());
        assertNull(store.loadActive(ticket.ticketId()));
        var result = store.loadResult(ticket.ticketId());
        assertEquals("FAILED", result.status());
        assertEquals("subject_mismatch", result.reason());
    }

    @Test void updatePasswordRequireTicketFlagBlocksUnticketedAia() {
        realmAttrs.put("cn_password_action_require_ticket", "true");
        clientNotes.put(Constants.KC_ACTION, UserModel.RequiredAction.UPDATE_PASSWORD.name());
        var action = new CnUpdatePasswordAction();
        assertEquals(-1, action.getMaxAuthAge(session));
        action.requiredActionChallenge(context);
        verify(context).failure("cnActionExpired");
    }

    @Test void phoneChangeReauthRequiresFreshPasswordAndExactSubject() {
        var action = new CnPhoneChangeReauthAction();
        assertEquals(-1, action.getMaxAuthAge(session));

        var ticket = store.issue(ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH, "realm", "bff", "jwxt-web",
                SUBJECT_A, "WEB", "login-ref-2", "op-chg-01", "13900001111", "rev-1", true, 300);
        clientNotes.put(Constants.KC_ACTION, CnPhoneChangeReauthAction.ID);
        clientNotes.put(Constants.KC_ACTION_PARAMETER, ticket.ticketId());

        // SMS login rejected and consumes ticket to terminal FAILED
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_SUBJECT, SUBJECT_A);
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_METHOD, "sms");
        action.requiredActionChallenge(context);
        verify(context).failure("cnActionExpired");
        assertNull(store.loadActive(ticket.ticketId()));
        assertEquals("password_reauth_required", store.loadResult(ticket.ticketId()).reason());

        // Fresh password with matching subject on a fresh ticket succeeds and writes VERIFIED on commit
        var ticketValid = store.issue(ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH, "realm", "bff", "jwxt-web",
                SUBJECT_A, "WEB", "login-ref-2", "op-chg-01b", "13900001111", "rev-1", true, 300);
        clientNotes.put(Constants.KC_ACTION_PARAMETER, ticketValid.ticketId());
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_METHOD, "password");
        authNotes.put(AuthenticationManager.PASSWORD_VALIDATED, "true");
        action.requiredActionChallenge(context);
        verify(context).success();
        assertNull(store.loadActive(ticketValid.ticketId()));
        commitTransactions();
        var result = store.loadResult(ticketValid.ticketId());
        assertEquals("VERIFIED", result.status());
        assertEquals("13900001111", result.oldPhone());
        assertEquals("rev-1", result.oldRev());

        // Subject mismatch on another ticket consumes ticket and fails cnAccountMismatch
        var ticket2 = store.issue(ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH, "realm", "bff", "jwxt-web",
                SUBJECT_A, "WEB", "login-ref-2", "op-chg-02", "13900001111", "rev-1", true, 300);
        clientNotes.put(Constants.KC_ACTION_PARAMETER, ticket2.ticketId());
        when(context.getUser()).thenReturn(userB);
        authNotes.put(CnLoginAuthenticator.FRESH_AUTH_SUBJECT, SUBJECT_B);
        action.requiredActionChallenge(context);
        verify(context).failure("cnAccountMismatch");
        assertNull(store.loadActive(ticket2.ticketId()));
        assertEquals("subject_mismatch", store.loadResult(ticket2.ticketId()).reason());
    }
}
