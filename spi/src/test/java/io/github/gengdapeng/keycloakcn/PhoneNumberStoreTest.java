package io.github.gengdapeng.keycloakcn;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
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
}
