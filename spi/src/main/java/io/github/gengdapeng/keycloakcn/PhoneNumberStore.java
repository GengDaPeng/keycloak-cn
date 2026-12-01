package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.sql.Connection;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import org.hibernate.Session;
import org.hibernate.dialect.PostgreSQLDialect;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.jpa.entities.ClientEntity;
import org.keycloak.models.jpa.entities.RealmEntity;
import org.keycloak.models.jpa.entities.UserEntity;

/** All queries and locks use the EntityManager enlisted in this request's transaction. */
final class PhoneNumberStore {
    static final String REVISION = "cn_phone_rev";
    private final EntityManager em;
    private final String realmId;
    private final String attribute;

    record Snapshot(String phone, String revision) {
        Snapshot {
            phone = Objects.requireNonNullElse(phone, "");
            revision = Objects.requireNonNullElse(revision, "");
        }

        boolean matches(String expectedPhone, String expectedRev) {
            return phone.equals(expectedPhone) && revision.equals(expectedRev);
        }
    }

    PhoneNumberStore(KeycloakSession session, RealmModel realm, String attribute) {
        em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        realmId = realm.getId();
        this.attribute = attribute;
    }

    Snapshot readForSend(String subject) {
        // One scalar projection reads both attributes at one database snapshot without taking locks.
        var rows = em.createQuery("""
                select p.value, r.value from UserEntity u
                left join u.attributes p on p.name = :phoneAttribute
                left join u.attributes r on r.name = :revision
                where u.id = :subject and u.realmId = :realm and u.federationLink is null
                """, Object[].class)
                .setParameter("subject", subject).setParameter("realm", realmId)
                .setParameter("phoneAttribute", attribute).setParameter("revision", REVISION)
                .setMaxResults(2).getResultList();
        if (rows.size() != 1) return null;
        var row = rows.getFirst();
        return new Snapshot((String) row[0], (String) row[1]);
    }

    Snapshot lockForConfirm(String subject, String phone) {
        var user = lockedLocalUser(subject);
        if (user == null) return null;
        lockNumber(phone);
        return snapshot(user, attribute);
    }

    boolean verifiedLoginOwner(String subject, String phone) {
        var user = lockedLocalUser(subject);
        return user != null && user.isEnabled() && values(user, attribute).equals(List.of(phone))
                && values(user, PhoneAccounts.VERIFIED).equals(List.of("true"));
    }

    private UserEntity lockedLocalUser(String subject) {
        var user = em.find(UserEntity.class, subject, LockModeType.PESSIMISTIC_WRITE);
        if (user == null) return null;
        em.refresh(user);
        if (!realmId.equals(user.getRealmId()) || user.getFederationLink() != null) return null;
        // UserEntity cascades REMOVE only. Refresh child entities already managed during bearer authentication.
        for (var item : user.getAttributes()) {
            if (attribute.equals(item.getName()) || REVISION.equals(item.getName()) || PhoneAccounts.VERIFIED.equals(item.getName())) {
                em.refresh(item);
            }
        }
        return user;
    }

    private static List<String> values(UserEntity user, String name) {
        return user.getAttributes().stream().filter(item -> name.equals(item.getName()))
                .map(item -> item.getValue()).limit(2).toList();
    }

    static Snapshot snapshot(UserEntity user, String attribute) {
        var phones = values(user, attribute);
        var revisions = values(user, REVISION);
        if (phones.size() > 1 || revisions.size() > 1) return null;
        return new Snapshot(phones.isEmpty() ? "" : phones.getFirst(), revisions.isEmpty() ? "" : revisions.getFirst());
    }

    void lockNumber(String phone) {
        // A snapshot fixed before waiting on the lock cannot establish uniqueness for a previously unused phone.
        int isolation = em.unwrap(Session.class).doReturningWork(Connection::getTransactionIsolation);
        if (isolation != Connection.TRANSACTION_READ_COMMITTED) throw new IllegalArgumentException("Phone claims require READ COMMITTED");
        lockKey("cn:phone:" + realmId + ":" + phone, RealmEntity.class, realmId);
    }

    void lockRegistrationRef(String ref) {
        lockKey("cn:app-auth:ref:" + realmId + ":" + ref.toLowerCase(Locale.ROOT), RealmEntity.class, realmId);
    }

    void lockAppOtp(String key, String clientInternalId) {
        // Serialize publication and consumption of the replaceable OTP pointer across nodes.
        // The fallback locks the BFF client, keeping the user -> number lock order of own-phone intact.
        lockKey(key, ClientEntity.class, clientInternalId);
    }

    private void lockKey(String key, Class<?> fallbackEntity, String fallbackId) {
        var dialect = em.getEntityManagerFactory().unwrap(SessionFactoryImplementor.class).getJdbcServices().getDialect();
        if (dialect instanceof PostgreSQLDialect) {
            em.createNativeQuery("select 1 from pg_advisory_xact_lock(hashtextextended(:lockKey, 0))", Integer.class)
                    .setParameter("lockKey", key).getSingleResult();
        } else {
            em.find(fallbackEntity, fallbackId, LockModeType.PESSIMISTIC_WRITE);
        }
    }

    boolean occupiedByOther(String phone, String subject) {
        return em.createQuery("""
                select distinct a.user.id from UserAttributeEntity a
                where a.user.realmId = :realm and a.name = :attribute and a.value = :phone
                """, String.class)
                .setParameter("realm", realmId).setParameter("attribute", attribute).setParameter("phone", phone)
                .setMaxResults(2).getResultList().stream().anyMatch(id -> !id.equals(subject));
    }

    void flush() {
        em.flush();
    }
}
