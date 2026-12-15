package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import java.sql.Connection;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.hibernate.Session;
import org.hibernate.jdbc.ReturningWork;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.jpa.entities.UserAttributeEntity;
import org.keycloak.models.jpa.entities.UserEntity;

class PhoneNumberStoreTest {
    private final UserEntity user = new UserEntity();

    private void add(String name, String value) {
        var row = new UserAttributeEntity();
        row.setName(name);
        row.setValue(value);
        user.getAttributes().add(row);
    }

    @Test
    void missingAttributesUseEmptySnapshotButMissingProofFieldsCannotMatch() {
        var snapshot = PhoneNumberStore.snapshot(user, "mobile");
        assertTrue(snapshot.matches("", ""));
        assertFalse(snapshot.matches(null, ""));
        assertFalse(snapshot.matches("", null));
    }

    @Test
    void bothOriginalPhoneAndRevisionMustMatch() {
        add("mobile", "13900001001");
        add("phone_number", "13900001002");
        add(PhoneNumberStore.REVISION, "rev-2");
        var snapshot = PhoneNumberStore.snapshot(user, "mobile");
        assertTrue(snapshot.matches("13900001001", "rev-2"));
        assertFalse(snapshot.matches("13900001002", "rev-2"));
        assertFalse(snapshot.matches("13900001001", "rev-1"));
    }

    @Test
    void ambiguousPhoneCannotBeBound() {
        add("mobile", "13900001001");
        add("mobile", "13900001002");
        assertNull(PhoneNumberStore.snapshot(user, "mobile"));
    }

    @Test
    void ambiguousRevisionCannotBeBound() {
        add(PhoneNumberStore.REVISION, "rev-1");
        add(PhoneNumberStore.REVISION, "rev-2");
        assertNull(PhoneNumberStore.snapshot(user, "mobile"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void operationReceiptsHandleLongPipeClientIdsAndRetainMoreThan32ActiveReceipts() {
        var session = mock(KeycloakSession.class);
        var realm = mock(RealmModel.class);
        var jpa = mock(JpaConnectionProvider.class);
        var em = mock(EntityManager.class);
        var query = mock(TypedQuery.class, withSettings().defaultAnswer(RETURNS_SELF));
        var target = mock(UserModel.class);
        var stored = new ArrayList<String>();

        when(realm.getId()).thenReturn("realm-1");
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        when(em.createQuery(anyString(), eq(String.class))).thenReturn(query);
        when(query.getResultList()).thenAnswer(call -> List.copyOf(stored));
        doAnswer(call -> {
            stored.clear();
            stored.addAll(call.getArgument(1));
            return null;
        }).when(target).setAttribute(eq(PhoneNumberStore.OPERATION), anyList());

        var store = new PhoneNumberStore(session, realm, "phone_number");
        String longPipeClient = "bff|pipe|" + "x".repeat(260);
        long now = Instant.now().getEpochSecond();
        for (int i = 0; i < 35; i++) {
            assertTrue(store.recordOperation(target, "sub-1", longPipeClient, "op_num_" + i,
                    String.format("%032x", i), now + i));
        }
        // All 35 recent receipts are retained, all under 255 chars, and the 1st receipt is still readable and deduplicated!
        assertEquals(35, stored.size());
        assertTrue(stored.stream().allMatch(v -> v.length() < 255));
        var first = store.readOperation("sub-1", longPipeClient, "op_num_0");
        assertNotNull(first);
        assertEquals(String.format("%032x", 0), first.phoneRev());
        assertFalse(store.recordOperation(target, "sub-1", longPipeClient, "op_num_0", "f".repeat(32), now + 100));
    }

    @Test
    @SuppressWarnings("unchecked")
    void legacyPipeFormatReceiptsSurviveUpgradeAndDeduplicate() {
        var session = mock(KeycloakSession.class);
        var realm = mock(RealmModel.class);
        var jpa = mock(JpaConnectionProvider.class);
        var em = mock(EntityManager.class);
        var query = mock(TypedQuery.class, withSettings().defaultAnswer(RETURNS_SELF));
        var target = mock(UserModel.class);
        long now = Instant.now().getEpochSecond();
        String legacyPipeClient = "bff|pipe|legacy";
        var stored = new ArrayList<String>(List.of(legacyPipeClient + "|op_legacy_01|revlegacy001|" + (now - 10)));

        when(realm.getId()).thenReturn("realm-1");
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        when(em.createQuery(anyString(), eq(String.class))).thenReturn(query);
        when(query.getResultList()).thenAnswer(call -> List.copyOf(stored));
        doAnswer(call -> {
            stored.clear();
            stored.addAll(call.getArgument(1));
            return null;
        }).when(target).setAttribute(eq(PhoneNumberStore.OPERATION), anyList());

        var store = new PhoneNumberStore(session, realm, "phone_number");
        var legacyRead = store.readOperation("sub-1", legacyPipeClient, "op_legacy_01");
        assertNotNull(legacyRead);
        assertEquals("revlegacy001", legacyRead.phoneRev());
        assertFalse(store.recordOperation(target, "sub-1", legacyPipeClient, "op_legacy_01", "revnew", now));

        assertTrue(store.recordOperation(target, "sub-1", legacyPipeClient, "op_new_02", "revnew002", now));
        assertEquals(2, stored.size());
        assertTrue(stored.stream().noneMatch(v -> v.contains("|")));
        assertNotNull(store.readOperation("sub-1", legacyPipeClient, "op_legacy_01"));
        assertNotNull(store.readOperation("sub-1", legacyPipeClient, "op_new_02"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void passwordActionLockRequiresReadCommittedIsolation() {
        var session = mock(KeycloakSession.class);
        var realm = mock(RealmModel.class);
        var jpa = mock(JpaConnectionProvider.class);
        var em = mock(EntityManager.class);
        var hibernate = mock(Session.class);
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        when(em.unwrap(Session.class)).thenReturn(hibernate);
        when(hibernate.doReturningWork(any(ReturningWork.class))).thenReturn(Connection.TRANSACTION_REPEATABLE_READ);
        assertThrows(IllegalArgumentException.class,
                () -> PhoneNumberStore.lockPasswordActionAndHasPassword(session, realm, "sub-1"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void passwordOperationReceiptsPersistReadWithAndWithoutSubjectAndDeduplicate() {
        var session = mock(KeycloakSession.class);
        var realm = mock(RealmModel.class);
        var jpa = mock(JpaConnectionProvider.class);
        var em = mock(EntityManager.class);
        var strQuery = mock(TypedQuery.class, withSettings().defaultAnswer(RETURNS_SELF));
        var objQuery = mock(TypedQuery.class, withSettings().defaultAnswer(RETURNS_SELF));
        var target = mock(UserModel.class);
        var stored = new ArrayList<String>();

        when(realm.getId()).thenReturn("realm-1");
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        when(em.createQuery(anyString(), eq(String.class))).thenReturn(strQuery);
        when(em.createQuery(anyString(), eq(Object[].class))).thenReturn(objQuery);
        when(strQuery.getResultList()).thenAnswer(call -> List.copyOf(stored));
        when(objQuery.getResultList()).thenAnswer(call -> stored.stream().map(v -> new Object[]{"sub-1", v}).toList());
        doAnswer(call -> {
            stored.clear();
            stored.addAll(call.getArgument(1));
            return null;
        }).when(target).setAttribute(eq(PhoneNumberStore.PASSWORD_OPERATION), anyList());

        long now = Instant.now().getEpochSecond();
        String ticketId = "a".repeat(32);
        PhoneNumberStore.recordPasswordOperation(session, realm, target, "sub-1", "bff-client", ticketId, "op_pwd_1", now, true);
        assertEquals(1, stored.size());
        assertTrue(stored.getFirst().length() < 255);

        // Duplicate write for the same ticket is a no-op
        PhoneNumberStore.recordPasswordOperation(session, realm, target, "sub-1", "bff-client", ticketId, "op_pwd_1", now + 5, false);
        assertEquals(1, stored.size());

        var store = new PhoneNumberStore(session, realm, "phone_number");
        var withSubject = store.readPasswordOperation("bff-client", ticketId, "sub-1");
        assertNotNull(withSubject);
        assertEquals("sub-1", withSubject.subject());
        assertEquals("op_pwd_1", withSubject.operationId());
        assertEquals(now, withSubject.completedAt());
        assertTrue(withSubject.logoutOtherSessions());

        var withoutSubject = store.readPasswordOperation("bff-client", ticketId, null);
        assertNotNull(withoutSubject);
        assertEquals("sub-1", withoutSubject.subject());
        assertEquals("op_pwd_1", withoutSubject.operationId());
        assertTrue(withoutSubject.logoutOtherSessions());

        // Different caller client cannot read another client's receipt
        assertNull(store.readPasswordOperation("other-client", ticketId, "sub-1"));
    }
}
