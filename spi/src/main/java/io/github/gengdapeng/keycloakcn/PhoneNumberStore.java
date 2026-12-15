package io.github.gengdapeng.keycloakcn;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.sql.Connection;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Function;
import org.hibernate.Session;
import org.hibernate.dialect.PostgreSQLDialect;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.models.jpa.entities.ClientEntity;
import org.keycloak.models.jpa.entities.RealmEntity;
import org.keycloak.models.jpa.entities.UserEntity;
import org.keycloak.models.utils.KeycloakModelUtils;

/** All queries and locks use the EntityManager enlisted in this request's transaction. */
final class PhoneNumberStore {
    static final String REVISION = "cn_phone_rev";
    static final String OPERATION = "cn_phone_op";
    static final String PASSWORD_OPERATION = "cn_pwd_op";
    private static final long RECEIPT_RETENTION_SECONDS = 30L * 86400L;
    private final EntityManager em;
    private final String realmId;
    private final String attribute;

    record OperationReceipt(String subject, String operationId, String phoneRev, long completedAt) {}
    record PasswordOperationReceipt(String subject, String ticketId, String operationId,
                                    long completedAt, boolean logoutOtherSessions) {}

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

    boolean readVerifiedLoginOwner(String subject, String phone) {
        var enabled = em.createQuery("""
                select u.enabled from UserEntity u
                where u.id = :subject and u.realmId = :realm and u.federationLink is null
                """, Boolean.class)
                .setParameter("subject", subject).setParameter("realm", realmId)
                .setMaxResults(1).getResultList();
        if (enabled.size() != 1 || !Boolean.TRUE.equals(enabled.getFirst())) return false;
        var phones = em.createQuery("""
                select a.value from UserAttributeEntity a
                where a.user.id = :subject and a.user.realmId = :realm and a.name = :name
                """, String.class)
                .setParameter("subject", subject).setParameter("realm", realmId).setParameter("name", attribute)
                .setMaxResults(2).getResultList();
        if (!phones.equals(List.of(phone))) return false;
        var verified = em.createQuery("""
                select a.value from UserAttributeEntity a
                where a.user.id = :subject and a.user.realmId = :realm and a.name = :name
                """, String.class)
                .setParameter("subject", subject).setParameter("realm", realmId).setParameter("name", PhoneAccounts.VERIFIED)
                .setMaxResults(2).getResultList();
        return verified.equals(List.of("true"));
    }

    @SuppressWarnings("unchecked")
    static <T> T readShortTx(KeycloakSession session, String realmId, Function<KeycloakSession, T> action) {
        var factory = session.getKeycloakSessionFactory();
        if (factory == null) return action.apply(session);
        Object[] box = new Object[1];
        KeycloakModelUtils.runJobInTransaction(factory, worker -> {
            var realm = worker.realms().getRealm(realmId);
            worker.getContext().setRealm(realm);
            box[0] = action.apply(worker);
        });
        return (T) box[0];
    }

    /**
     * Commits the outer read-only request transaction (if active) before blocking outbound HTTP I/O
     * so any JDBC connection lazily borrowed by bearer auth or UserProfile lookups is returned to the pool.
     * Post-HTTP writes must use ActionTicketStore.writeImmediate / PhoneOtp.QuotaStore (independent tx / direct cache).
     */
    static void releaseRequestTransaction(KeycloakSession session) {
        if (session == null || session.getKeycloakSessionFactory() == null) return;
        var tx = session.getTransactionManager();
        if (tx != null && tx.isActive() && !tx.getRollbackOnly()) {
            tx.commit();
        }
    }

    private UserEntity lockedLocalUser(String subject) {
        var user = em.find(UserEntity.class, subject, LockModeType.PESSIMISTIC_WRITE);
        if (user == null) return null;
        em.refresh(user);
        if (!realmId.equals(user.getRealmId()) || user.getFederationLink() != null) return null;
        // UserEntity cascades REMOVE only. Refresh child entities already managed during bearer authentication.
        for (var item : user.getAttributes()) {
            if (attribute.equals(item.getName()) || REVISION.equals(item.getName())
                    || OPERATION.equals(item.getName()) || PASSWORD_OPERATION.equals(item.getName())
                    || PhoneAccounts.VERIFIED.equals(item.getName())) {
                em.refresh(item);
            }
        }
        return user;
    }

    OperationReceipt readOperation(String subject, String clientId, String operationId) {
        String prefix = Crypto.sha256(clientId + "\n" + operationId) + ":";
        var values = em.createQuery("""
                select coalesce(a.value, a.longValue) from UserAttributeEntity a
                where a.user.id = :subject and a.user.realmId = :realm and a.name = :name
                """, String.class)
                .setParameter("subject", subject).setParameter("realm", realmId).setParameter("name", OPERATION)
                .getResultList();
        for (String raw : values) {
            var parsed = parseReceipt(raw);
            if (parsed != null && parsed.normalizedRow().startsWith(prefix)) {
                return new OperationReceipt(subject, operationId, parsed.phoneRev(), parsed.completedAt());
            }
        }
        return null;
    }

    boolean recordOperation(UserModel target, String subject, String clientId, String operationId,
                            String phoneRev, long completedAt) {
        String prefix = Crypto.sha256(clientId + "\n" + operationId) + ":";
        var existing = em.createQuery("""
                select coalesce(a.value, a.longValue) from UserAttributeEntity a
                where a.user.id = :subject and a.user.realmId = :realm and a.name = :name
                """, String.class)
                .setParameter("subject", subject).setParameter("realm", realmId).setParameter("name", OPERATION)
                .getResultList();
        long cutoff = completedAt - RECEIPT_RETENTION_SECONDS;
        var retained = new ArrayList<String>(existing.size() + 1);
        for (String raw : existing) {
            var parsed = parseReceipt(raw);
            if (parsed == null) continue;
            if (parsed.normalizedRow().startsWith(prefix)) return false;
            if (parsed.completedAt() >= cutoff) retained.add(parsed.normalizedRow());
        }
        // Fixed 109-char ASCII encoding (<255 bytes): sha256(clientId\nopId):phoneRev:completedAt.
        retained.add(prefix + phoneRev + ":" + completedAt);
        target.setAttribute(OPERATION, retained);
        return true;
    }

    static void recordPasswordOperation(KeycloakSession session, RealmModel realm, UserModel target, String subject,
                                        String callerClientId, String ticketId, String operationId,
                                        long completedAt, boolean logoutOtherSessions) {
        var jpa = session.getProvider(JpaConnectionProvider.class);
        if (jpa == null || jpa.getEntityManager() == null) return;
        recordPasswordOperation(jpa.getEntityManager(), realm.getId(), target, subject,
                callerClientId, ticketId, operationId, completedAt, logoutOtherSessions);
    }

    static void recordPasswordOperation(EntityManager em, String realmId, UserModel target, String subject,
                                        String callerClientId, String ticketId, String operationId,
                                        long completedAt, boolean logoutOtherSessions) {
        String prefix = Crypto.sha256(callerClientId + "\n" + ticketId) + ":";
        var existing = em.createQuery("""
                select coalesce(a.value, a.longValue) from UserAttributeEntity a
                where a.user.id = :subject and a.user.realmId = :realm and a.name = :name
                """, String.class)
                .setParameter("subject", subject).setParameter("realm", realmId).setParameter("name", PASSWORD_OPERATION)
                .getResultList();
        long cutoff = completedAt - RECEIPT_RETENTION_SECONDS;
        var retained = new ArrayList<String>(existing.size() + 1);
        for (String raw : existing) {
            var parsed = parsePasswordReceipt(raw);
            if (parsed == null) continue;
            if (parsed.raw().startsWith(prefix)) return;
            if (parsed.completedAt() >= cutoff) retained.add(parsed.raw());
        }
        // Compact ASCII encoding (<255 bytes): sha256(callerClientId\nticketId):operationId:completedAt:(1|0).
        retained.add(prefix + operationId + ":" + completedAt + ":" + (logoutOtherSessions ? "1" : "0"));
        target.setAttribute(PASSWORD_OPERATION, retained);
    }

    PasswordOperationReceipt readPasswordOperation(String callerClientId, String ticketId, String optionalSubject) {
        String prefix = Crypto.sha256(callerClientId + "\n" + ticketId) + ":";
        if (optionalSubject != null && !optionalSubject.isBlank()) {
            var values = em.createQuery("""
                    select coalesce(a.value, a.longValue) from UserAttributeEntity a
                    where a.user.id = :subject and a.user.realmId = :realm and a.name = :name
                    """, String.class)
                    .setParameter("subject", optionalSubject).setParameter("realm", realmId).setParameter("name", PASSWORD_OPERATION)
                    .getResultList();
            for (String raw : values) {
                var parsed = parsePasswordReceipt(raw);
                if (parsed != null && parsed.raw().startsWith(prefix)) {
                    return new PasswordOperationReceipt(optionalSubject, ticketId, parsed.operationId(),
                            parsed.completedAt(), parsed.logoutOtherSessions());
                }
            }
            return null;
        }
        var rows = em.createQuery("""
                select a.user.id, coalesce(a.value, a.longValue) from UserAttributeEntity a
                where a.user.realmId = :realm and a.name = :name and a.value like :hashPrefix
                """, Object[].class)
                .setParameter("realm", realmId).setParameter("name", PASSWORD_OPERATION)
                .setParameter("hashPrefix", prefix + "%")
                .setMaxResults(2).getResultList();
        for (Object[] row : rows) {
            String userId = (String) row[0];
            String raw = (String) row[1];
            var parsed = parsePasswordReceipt(raw);
            if (parsed != null && parsed.raw().startsWith(prefix)) {
                return new PasswordOperationReceipt(userId, ticketId, parsed.operationId(),
                        parsed.completedAt(), parsed.logoutOtherSessions());
            }
        }
        return null;
    }

    private record ParsedPasswordReceipt(String raw, String operationId, long completedAt, boolean logoutOtherSessions) {}

    private static ParsedPasswordReceipt parsePasswordReceipt(String raw) {
        if (raw == null || raw.isBlank() || raw.indexOf(':') != 64) return null;
        String[] parts = raw.split(":", 4);
        if (parts.length != 4 || parts[1].isBlank()) return null;
        if (!"0".equals(parts[3]) && !"1".equals(parts[3])) return null;
        try {
            return new ParsedPasswordReceipt(raw, parts[1], Long.parseLong(parts[2]), "1".equals(parts[3]));
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private record ParsedReceipt(String normalizedRow, String phoneRev, long completedAt) {}

    private static ParsedReceipt parseReceipt(String raw) {
        if (raw == null || raw.isBlank()) return null;
        if (raw.indexOf(':') == 64) {
            String[] parts = raw.split(":", 3);
            if (parts.length == 3) {
                try {
                    return new ParsedReceipt(raw, parts[1], Long.parseLong(parts[2]));
                } catch (NumberFormatException ignored) {}
            }
        }
        // Backward-compatible upgrade for receipts written by pre-release 02b5add (clientId|opId|phoneRev|completedAt).
        // Parse the last three separators from the right so client IDs containing '|' are preserved losslessly.
        int sep3 = raw.lastIndexOf('|');
        int sep2 = sep3 > 0 ? raw.lastIndexOf('|', sep3 - 1) : -1;
        int sep1 = sep2 > 0 ? raw.lastIndexOf('|', sep2 - 1) : -1;
        if (sep1 > 0 && sep2 > sep1 + 1 && sep3 > sep2 + 1 && sep3 + 1 < raw.length()) {
            try {
                String legacyClient = raw.substring(0, sep1);
                String legacyOp = raw.substring(sep1 + 1, sep2);
                String legacyRev = raw.substring(sep2 + 1, sep3);
                long completedAt = Long.parseLong(raw.substring(sep3 + 1));
                String migrated = Crypto.sha256(legacyClient + "\n" + legacyOp) + ":" + legacyRev + ":" + completedAt;
                return new ParsedReceipt(migrated, legacyRev, completedAt);
            } catch (NumberFormatException ignored) {}
        }
        return null;
    }

    static boolean lockPasswordActionAndHasPassword(KeycloakSession session, RealmModel realm, String subject) {
        var jpa = session.getProvider(JpaConnectionProvider.class);
        if (jpa == null) return false;
        var em = jpa.getEntityManager();
        if (em == null) return false;
        int isolation = em.unwrap(Session.class).doReturningWork(Connection::getTransactionIsolation);
        if (isolation != Connection.TRANSACTION_READ_COMMITTED) {
            throw new IllegalArgumentException("Password actions require READ COMMITTED");
        }
        var dialect = em.getEntityManagerFactory().unwrap(SessionFactoryImplementor.class).getJdbcServices().getDialect();
        if (dialect instanceof PostgreSQLDialect) {
            em.createNativeQuery("select 1 from pg_advisory_xact_lock(hashtextextended(:lockKey, 0))", Integer.class)
                    .setParameter("lockKey", "cn:pwd-action:" + realm.getId() + ":" + subject).getSingleResult();
        } else {
            em.find(UserEntity.class, subject, LockModeType.PESSIMISTIC_WRITE);
        }
        Long count = em.createQuery("""
                select count(c.id) from CredentialEntity c
                where c.user.id = :subject and c.user.realmId = :realm and c.type = :type
                """, Long.class)
                .setParameter("subject", subject)
                .setParameter("realm", realm.getId())
                .setParameter("type", PasswordCredentialModel.TYPE)
                .getSingleResult();
        return count != null && count > 0;
    }

    static void flushJpa(KeycloakSession session) {
        var jpa = session.getProvider(JpaConnectionProvider.class);
        if (jpa != null && jpa.getEntityManager() != null) {
            jpa.getEntityManager().flush();
        }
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
