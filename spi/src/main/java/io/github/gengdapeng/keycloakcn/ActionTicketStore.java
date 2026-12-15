package io.github.gengdapeng.keycloakcn;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.utils.KeycloakModelUtils;

/** Server-side single-use action tickets binding browser AIA flows to an exact initiating subject and operation. */
final class ActionTicketStore {
    static final Pattern TICKET_ID = Pattern.compile("[a-f0-9]{32}");
    static final int DEFAULT_TICKET_TTL = 300;
    static final int RESULT_TTL = 600;

    enum Kind { PASSWORD_ACTION, PHONE_CHANGE_PASSWORD_REAUTH }

    record Ticket(String ticketId, Kind kind, String realmId, String callerClientId, String targetClientId,
                  String subject, String channel, String platformLoginRef, String operationId,
                  String oldPhone, String oldRev, boolean hasPassword, long createdAt) {}

    record Result(String status, Kind kind, String realmId, String callerClientId, String targetClientId,
                  String subject, String channel, String platformLoginRef, String operationId,
                  String oldPhone, String oldRev, long completedAt, boolean logoutOtherSessions, String reason) {}

    private final SingleUseObjectProvider cache;

    ActionTicketStore(SingleUseObjectProvider cache) {
        this.cache = cache;
    }

    Ticket issue(Kind kind, String realmId, String callerClientId, String targetClientId,
                 String subject, String channel, String platformLoginRef, String operationId,
                 String oldPhone, String oldRev, boolean hasPassword, int ttlSeconds) {
        String ticketId = Crypto.randomHex(16);
        long now = Instant.now().getEpochSecond();
        var ticket = new Ticket(ticketId, kind, realmId, callerClientId, targetClientId, subject, channel,
                platformLoginRef, operationId, nonNull(oldPhone), nonNull(oldRev), hasPassword, now);
        var data = new HashMap<String, String>();
        data.put("kind", kind.name());
        data.put("realmId", realmId);
        data.put("callerClientId", callerClientId);
        data.put("targetClientId", targetClientId);
        data.put("subject", subject);
        data.put("channel", channel);
        data.put("platformLoginRef", platformLoginRef);
        data.put("operationId", operationId);
        data.put("oldPhone", ticket.oldPhone());
        data.put("oldRev", ticket.oldRev());
        data.put("hasPassword", Boolean.toString(hasPassword));
        data.put("createdAt", Long.toString(now));
        cache.put(ticketKey(ticketId), ttlSeconds, data);
        return ticket;
    }

    Ticket loadActive(String ticketId) {
        if (!validId(ticketId) || cache.contains(usedKey(ticketId))) return null;
        return decodeTicket(ticketId, cache.get(ticketKey(ticketId)));
    }

    Ticket loadAny(String ticketId) {
        if (!validId(ticketId)) return null;
        return decodeTicket(ticketId, cache.get(ticketKey(ticketId)));
    }

    boolean consume(String ticketId) {
        if (!validId(ticketId)) return false;
        boolean won = cache.putIfAbsent(usedKey(ticketId), RESULT_TTL);
        if (won) cache.remove(ticketKey(ticketId));
        return won;
    }

    void saveResult(Ticket ticket, String status, boolean logoutOtherSessions, String reason) {
        saveResult(ticket, status, logoutOtherSessions, reason, Instant.now().getEpochSecond());
    }

    void saveResult(Ticket ticket, String status, boolean logoutOtherSessions, String reason, long completedAt) {
        var data = new HashMap<String, String>();
        data.put("status", status);
        data.put("kind", ticket.kind().name());
        data.put("realmId", ticket.realmId());
        data.put("callerClientId", ticket.callerClientId());
        data.put("targetClientId", ticket.targetClientId());
        data.put("subject", ticket.subject());
        data.put("channel", ticket.channel());
        data.put("platformLoginRef", ticket.platformLoginRef());
        data.put("operationId", ticket.operationId());
        data.put("oldPhone", ticket.oldPhone());
        data.put("oldRev", ticket.oldRev());
        data.put("completedAt", Long.toString(completedAt));
        data.put("logoutOtherSessions", Boolean.toString(logoutOtherSessions));
        data.put("reason", nonNull(reason));
        cache.put(resultKey(ticket.ticketId()), RESULT_TTL, data);
    }

    Result loadResult(String ticketId) {
        if (!validId(ticketId)) return null;
        var data = cache.get(resultKey(ticketId));
        if (data == null) return null;
        try {
            return new Result(
                    data.get("status"), Kind.valueOf(data.get("kind")),
                    data.get("realmId"), data.get("callerClientId"), data.get("targetClientId"),
                    data.get("subject"), data.get("channel"), data.get("platformLoginRef"), data.get("operationId"),
                    nonNull(data.get("oldPhone")), nonNull(data.get("oldRev")),
                    Long.parseLong(data.get("completedAt")), Boolean.parseBoolean(data.get("logoutOtherSessions")),
                    nonNull(data.get("reason")));
        } catch (RuntimeException e) {
            return null;
        }
    }

    boolean consumeForExchange(String ticketId) {
        if (!validId(ticketId)) return false;
        boolean won = cache.putIfAbsent(exchangedKey(ticketId), RESULT_TTL);
        if (won) cache.remove(resultKey(ticketId));
        return won;
    }

    boolean fail(KeycloakSession session, Ticket ticket, String reason) {
        if (ticket == null || !consume(ticket.ticketId())) return false;
        writeImmediate(session, objects -> new ActionTicketStore(objects).saveResult(ticket, "FAILED", false, reason));
        return true;
    }

    boolean cancel(KeycloakSession session, Ticket ticket) {
        if (ticket == null || !consume(ticket.ticketId())) return false;
        writeImmediate(session, objects -> new ActionTicketStore(objects).saveResult(ticket, "CANCELLED", false, "cancelled"));
        return true;
    }

    static void writeImmediate(KeycloakSession session, Consumer<SingleUseObjectProvider> write) {
        var factory = session.getKeycloakSessionFactory();
        if (factory != null) {
            KeycloakModelUtils.runJobInTransaction(factory, worker -> write.accept(worker.singleUseObjects()));
        } else {
            write.accept(session.singleUseObjects());
        }
    }

    static void afterCommit(KeycloakSession session, Consumer<SingleUseObjectProvider> write) {
        var factory = session.getKeycloakSessionFactory();
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override
            protected void commitImpl() {
                // SingleUseObjectProvider.put() buffers writes in its session transaction, which has already
                // committed before afterCompletion runs. Open a fresh transaction to publish post-commit receipts.
                if (factory != null) {
                    KeycloakModelUtils.runJobInTransaction(factory, worker -> write.accept(worker.singleUseObjects()));
                } else {
                    write.accept(session.singleUseObjects());
                }
            }

            @Override
            protected void rollbackImpl() {}
        });
    }

    static boolean validId(String ticketId) {
        return ticketId != null && TICKET_ID.matcher(ticketId).matches();
    }

    private static Ticket decodeTicket(String ticketId, Map<String, String> data) {
        if (data == null) return null;
        try {
            return new Ticket(ticketId, Kind.valueOf(data.get("kind")),
                    data.get("realmId"), data.get("callerClientId"), data.get("targetClientId"),
                    data.get("subject"), data.get("channel"), data.get("platformLoginRef"), data.get("operationId"),
                    nonNull(data.get("oldPhone")), nonNull(data.get("oldRev")),
                    Boolean.parseBoolean(data.get("hasPassword")), Long.parseLong(data.get("createdAt")));
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String nonNull(String value) { return value == null ? "" : value; }
    private static String ticketKey(String ticketId) { return "cn:action:ticket:" + ticketId; }
    private static String usedKey(String ticketId) { return "cn:action:ticket:" + ticketId + ":used"; }
    private static String resultKey(String ticketId) { return "cn:action:result:" + ticketId; }
    private static String exchangedKey(String ticketId) { return "cn:action:result:" + ticketId + ":exchanged"; }
}
