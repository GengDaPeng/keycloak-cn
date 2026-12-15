package io.github.gengdapeng.keycloakcn;

import java.util.List;
import java.util.Objects;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.keycloak.userprofile.UserProfileProvider;
import org.keycloak.storage.UserStorageProvider;

final class PhoneAccounts {
    static final String VERIFIED = "phone_number_verified";
    static final String DEFAULT_ATTRIBUTE = "phone_number";
    private final KeycloakSession session;
    private final RealmModel realm;
    private final String attribute;

    PhoneAccounts(KeycloakSession session, RealmModel realm, String attribute) {
        if (!attribute.matches("[a-zA-Z][a-zA-Z0-9_]{0,63}") || List.of(
                VERIFIED, PhoneNumberStore.REVISION, PhoneNumberStore.OPERATION, PhoneNumberStore.PASSWORD_OPERATION,
                "username", "email", "firstName", "lastName", "emailVerified", "enabled").contains(attribute)) {
            throw new IllegalArgumentException("Invalid phone attribute");
        }
        this.session = session;
        this.realm = realm;
        this.attribute = attribute;
        UPConfig profile = session.getProvider(UserProfileProvider.class).getConfiguration();
        requireProtected(profile, attribute);
        requireProtected(profile, VERIFIED);
    }

    static void requireProtected(UPConfig profile, String name) {
        var managed = profile.getAttributes() == null ? null : profile.getAttribute(name);
        boolean internalReadOnly = PhoneNumberStore.REVISION.equals(name)
                || PhoneNumberStore.OPERATION.equals(name)
                || PhoneNumberStore.PASSWORD_OPERATION.equals(name);
        var policy = profile.getUnmanagedAttributePolicy();
        boolean writable = managed == null
                ? policy == UPConfig.UnmanagedAttributePolicy.ENABLED || (internalReadOnly && policy == UPConfig.UnmanagedAttributePolicy.ADMIN_EDIT)
                : managed.getPermissions() != null && managed.getPermissions().getEdit() != null
                        && (managed.getPermissions().getEdit().contains("user") || (internalReadOnly && !managed.getPermissions().getEdit().isEmpty()));
        if (writable) throw new IllegalArgumentException("Phone attributes must be protected from profile edits");
    }

    List<UserModel> lookup(String phone) {
        try (var users = session.users().searchForUserByUserAttributeStream(realm, attribute, phone)) {
            return users.filter(user -> user.getAttributeStream(attribute).anyMatch(phone::equals)).limit(2).toList();
        }
    }

    static boolean verified(UserModel user) {
        return user.getAttributeStream(VERIFIED).limit(2).toList().equals(List.of("true"));
    }

    static String verifiedPhone(UserModel user, String attribute) {
        if (user == null || !verified(user)) return null;
        var values = user.getAttributeStream(attribute).limit(2).toList();
        if (values.size() != 1) return null;
        return PhoneOtp.normalize(values.getFirst());
    }

    static String maskPhone(String phone) {
        String normalized = PhoneOtp.normalize(phone);
        if (normalized == null) return "";
        return normalized.substring(0, 3) + "****" + normalized.substring(7);
    }

    static boolean hasPassword(UserModel user) {
        return user != null && user.credentialManager().isConfiguredFor(PasswordCredentialModel.TYPE);
    }

    static String deliveryDenial(List<UserModel> matches, boolean registration) {
        if (matches.isEmpty()) return registration ? null : "unregistered";
        if (matches.size() > 1) return "ambiguous";
        if (!matches.getFirst().isEnabled()) return "disabled";
        return verified(matches.getFirst()) ? null : "unverified";
    }

    static boolean registrationAllowed(boolean enabled, String expectedOwner, boolean confirmed) {
        return enabled && expectedOwner.isEmpty() && confirmed;
    }

    PhoneNumberStore store() {
        return new PhoneNumberStore(session, realm, attribute);
    }

    boolean unavailableTo(PhoneNumberStore store, String phone, String subject) {
        if (store.occupiedByOther(phone, subject)) return true;
        // Locally persisted rows are authoritative. Also check external directories when configured.
        try (var providers = realm.getComponentsStream(realm.getId(), UserStorageProvider.class.getName())) {
            return providers.findAny().isPresent() && lookup(phone).stream().anyMatch(user -> !Objects.equals(subject, user.getId()));
        }
    }

    void requireProtectedRevision() {
        var profile = session.getProvider(UserProfileProvider.class).getConfiguration();
        requireProtected(profile, PhoneNumberStore.REVISION);
        requireProtected(profile, PhoneNumberStore.OPERATION);
        requireProtected(profile, PhoneNumberStore.PASSWORD_OPERATION);
    }

    UserModel register(String phone) {
        return register(phone, "phone-" + Crypto.randomHex(16));
    }

    UserModel register(String phone, String username) {
        UserModel user = session.users().addUser(realm, username);
        user.setEnabled(true);
        update(user, phone);
        return user;
    }

    void update(UserModel user, String phone) {
        user.setSingleAttribute(attribute, phone);
        user.setSingleAttribute(VERIFIED, "true");
    }
}
