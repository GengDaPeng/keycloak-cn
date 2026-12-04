package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.cache.CachedUserModel;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.storage.StorageId;

/**
 * Private confidential-client SPI for controlled platform BFF account-security workflows:
 * two-step SMS phone change (with optional fresh-password step-1 fallback), subject-bound password action tickets,
 * and registration reference readback. Must never be exposed on public ingress.
 */
@Provider
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public final class AccountSecurityResource implements RealmResourceProvider {
    private static final Pattern OPERATION_ID = Pattern.compile("[a-zA-Z][a-zA-Z0-9._-]{7,63}");
    private static final Pattern LOGIN_REF = Pattern.compile("[a-zA-Z0-9._:-]{8,128}");
    private static final Pattern PROOF_TOKEN = Pattern.compile("[a-f0-9]{64}");
    private static final Pattern REG_REF = Pattern.compile("[a-zA-Z][a-zA-Z0-9._-]{7,63}");

    private final KeycloakSession session;

    public AccountSecurityResource(KeycloakSession session) { this.session = session; }
    @Override public Object getResource() { return this; }
    @Override public void close() {}

    public record OldSendInput(String subject, String channel, String platformLoginRef, String operationId, String source) {}
    public record OldVerifyInput(String subject, String channel, String platformLoginRef, String operationId, String code) {}
    public record PasswordReauthPrepareInput(String subject, String targetClientId, String channel, String platformLoginRef, String operationId) {}
    public record PasswordReauthExchangeInput(String subject, String channel, String platformLoginRef, String operationId, String ticketId) {}
    public record NewSendInput(String subject, String channel, String platformLoginRef, String operationId, String proofToken, String newPhone, String source) {}
    public record NewConfirmInput(String subject, String channel, String platformLoginRef, String operationId, String proofToken, String newPhone, String code) {}
    public record PasswordActionPrepareInput(String subject, String targetClientId, String channel, String platformLoginRef, String operationId) {}

    private record Caller(RealmModel realm, ClientModel client, CnSettings policy, CnSettings sms, int proofTtl, int ticketTtl) {
        String oldOtpKey(String subject, String channel, String loginRef, String operationId) {
            return "cn:phone-change:old-otp:" + Crypto.sha256(String.join("\n",
                    realm.getId(), client.getClientId(), subject, channel, loginRef, operationId));
        }

        String proofKey(String proofToken) {
            return "cn:phone-change:proof:" + Crypto.sha256(proofToken);
        }

        String newOtpKey(String proofToken, String newPhone) {
            return "cn:phone-change:new-otp:" + Crypto.sha256(proofToken + "\n" + newPhone);
        }
    }

    private Caller authorize() {
        var realm = session.getContext().getRealm();
        if (realm == null || !realm.isEnabled()) throw new WebApplicationException(failure(403, "realm_unavailable"));
        var policy = new CnSettings("account_security", Map.of(), realm);
        AuthResult auth;
        try {
            auth = new AppAuthManager.BearerTokenAuthenticator(session)
                    .setAudience(policy.get("audience", "cn-account-security")).authenticate();
        } catch (WebApplicationException e) {
            throw unauthorized();
        }
        if (auth == null) throw unauthorized();
        var client = auth.client();
        var user = auth.user();
        if (client == null || !client.isEnabled() || client.isPublicClient() || !client.isServiceAccountsEnabled()
                || user == null || !user.isServiceAccount() || !client.getId().equals(user.getServiceAccountClientLink())
                || !client.getClientId().equals(auth.token().getIssuedFor())
                || Arrays.stream(policy.get("clients", "").split(",")).map(String::strip).noneMatch(client.getClientId()::equals)) {
            throw new WebApplicationException(failure(403, "client_forbidden"));
        }
        try {
            int proofTtl = policy.integer("proofTtlSeconds", 600, 60, 1800);
            int ticketTtl = policy.integer("ticketTtlSeconds", ActionTicketStore.DEFAULT_TICKET_TTL, 60, 900);
            return new Caller(realm, client, policy, new CnSettings("sms", Map.of(), realm), proofTtl, ticketTtl);
        } catch (IllegalArgumentException e) {
            throw new WebApplicationException(failure(503, "unavailable"));
        }
    }

    @GET
    @Path("status")
    public Response status() {
        var caller = authorize();
        try {
            accounts(caller);
            SmsSenders.create(caller.sms());
            return response(200, Map.of("available", true));
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
    }

    @POST
    @Path("phone-change/old/send")
    public Response sendOld(OldSendInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());
        String source = source(input.source());

        var accounts = accounts(caller);
        var user = requireEligibleUser(caller, subject);
        if (!PhoneAccounts.verified(user)) return failure(409, "phone_unavailable");
        var store = accounts.store();
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        var snapshot = store.readForSend(subject);
        if (snapshot == null || snapshot.phone().isBlank()) return failure(409, "phone_unavailable");

        var cache = session.singleUseObjects();
        var sms = caller.sms();
        SmsSender sender;
        int ttl;
        int attempts;
        PhoneOtp.QuotaPolicy quota;
        try {
            sender = SmsSenders.create(sms);
            ttl = sms.integer("otpTtlSeconds", 300, 1, 900);
            attempts = sms.integer("maxAttempts", 5, 1, 10);
            quota = PhoneOtp.QuotaPolicy.from(sms);
        } catch (HttpTransport.InvalidEndpointException e) {
            return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
        var otp = PhoneOtp.forSession(session);
        var decision = otp.reserveQuota(caller.realm().getId(), snapshot.phone(), source, quota);
        if (decision instanceof PhoneOtp.QuotaResult.Denied denied) {
            return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        var reservation = ((PhoneOtp.QuotaResult.Admitted) decision).reservation();
        String id = Crypto.randomHex(16);
        String code = PhoneOtp.code();
        var state = otp.create(id, snapshot.phone(), code, ttl, attempts);
        try {
            sender.send(new SmsSender.Message(id, snapshot.phone(), code, "phone-change-old", ttl));
        } catch (SmsDeliveryException e) {
            if (e.outcome() == SmsDeliveryException.Outcome.NOT_SENT) {
                PhoneOtp.releaseWithRetry(session, reservation);
                return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
            }
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
        } catch (IOException e) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
        } catch (IllegalArgumentException e) {
            PhoneOtp.releaseWithRetry(session, reservation);
            return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
        }

        String key = caller.oldOtpKey(subject, channel, loginRef, opId);
        store.lockAppOtp(key, caller.client().getId());
        var previous = cache.get(key);
        if (previous != null) otp.invalidate(PhoneOtp.decode(previous));
        var data = new HashMap<>(PhoneOtp.encode(state));
        data.put("oldPhone", snapshot.phone());
        data.put("oldRev", snapshot.revision());
        data.put("attribute", attribute(caller));
        cache.put(key, ttl, data);
        return response(200, Map.of("status", "SENT", "expiresIn", ttl, "cooldownSeconds", quota.cooldownSeconds()));
    }

    @POST
    @Path("phone-change/old/verify")
    public Response verifyOld(OldVerifyInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());

        var accounts = accounts(caller);
        var user = requireEligibleUser(caller, subject);
        if (!PhoneAccounts.verified(user)) return failure(409, "phone_unavailable");
        String key = caller.oldOtpKey(subject, channel, loginRef, opId);
        var cache = session.singleUseObjects();
        if (cache.get(key) == null) return failure(401, "code_expired");

        var store = accounts.store();
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        store.lockAppOtp(key, caller.client().getId());
        var data = cache.get(key);
        if (data == null) return failure(401, "code_expired");
        if (!attribute(caller).equals(data.get("attribute"))) return failure(409, "phone_state_changed");

        var otp = PhoneOtp.forSession(session);
        var result = otp.verify(PhoneOtp.decode(data), data.get("oldPhone"), input.code(), true);
        switch (result) {
            case EXPIRED -> { return failure(401, "code_expired"); }
            case LOCKED -> { return failure(429, "code_limited"); }
            case INVALID -> { return failure(401, "code_invalid"); }
            case SUCCESS -> {}
        }
        cache.remove(key);

        var current = store.readForSend(subject);
        if (current == null || !current.matches(data.get("oldPhone"), data.get("oldRev"))) {
            return failure(409, "phone_state_changed");
        }
        String proofToken = issueProof(caller, subject, channel, loginRef, opId,
                current.phone(), current.revision(), "OLD_PHONE_SMS");
        return response(200, Map.of("status", "VERIFIED", "proofToken", proofToken, "expiresIn", caller.proofTtl()));
    }

    @POST
    @Path("phone-change/password-reauth/prepare")
    public Response preparePasswordReauth(PasswordReauthPrepareInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String targetClientId = requireBrowserClient(caller, input.targetClientId());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());

        var accounts = accounts(caller);
        var user = requireEligibleUser(caller, subject);
        if (!PhoneAccounts.verified(user)) return failure(409, "phone_unavailable");
        if (!PhoneAccounts.hasPassword(user)) return failure(409, "password_not_configured");
        var store = accounts.store();
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        var snapshot = store.readForSend(subject);
        if (snapshot == null || snapshot.phone().isBlank()) return failure(409, "phone_unavailable");

        var ticket = new ActionTicketStore(session.singleUseObjects()).issue(
                ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH,
                caller.realm().getId(), caller.client().getClientId(), targetClientId,
                subject, channel, loginRef, opId, snapshot.phone(), snapshot.revision(), true, caller.ticketTtl());
        return response(200, Map.of(
                "ticketId", ticket.ticketId(),
                "action", CnPhoneChangeReauthAction.ID + ":" + ticket.ticketId(),
                "expiresIn", caller.ticketTtl()));
    }

    @POST
    @Path("phone-change/password-reauth/exchange")
    public Response exchangePasswordReauth(PasswordReauthExchangeInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());
        if (!ActionTicketStore.validId(input.ticketId())) return failure(403, "ticket_invalid");

        var accounts = accounts(caller);
        var user = requireEligibleUser(caller, subject);
        if (!PhoneAccounts.verified(user)) return failure(409, "phone_unavailable");
        var ticketStore = new ActionTicketStore(session.singleUseObjects());
        var result = ticketStore.loadResult(input.ticketId());
        if (result == null || !"VERIFIED".equals(result.status())
                || result.kind() != ActionTicketStore.Kind.PHONE_CHANGE_PASSWORD_REAUTH
                || !Objects.equals(result.realmId(), caller.realm().getId())
                || !Objects.equals(result.callerClientId(), caller.client().getClientId())
                || !Objects.equals(result.subject(), subject)
                || !Objects.equals(result.channel(), channel)
                || !Objects.equals(result.platformLoginRef(), loginRef)
                || !Objects.equals(result.operationId(), opId)) {
            return failure(403, "ticket_invalid");
        }
        var store = accounts.store();
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        var current = store.readForSend(subject);
        if (current == null || !current.matches(result.oldPhone(), result.oldRev())) {
            return failure(409, "phone_state_changed");
        }
        if (!ticketStore.consumeForExchange(input.ticketId())) return failure(403, "ticket_invalid");
        String proofToken = issueProof(caller, subject, channel, loginRef, opId,
                current.phone(), current.revision(), "FRESH_PASSWORD");
        return response(200, Map.of("status", "VERIFIED", "proofToken", proofToken, "expiresIn", caller.proofTtl()));
    }

    @POST
    @Path("phone-change/new/send")
    public Response sendNew(NewSendInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());
        String proofToken = proofToken(input.proofToken());
        String newPhone = phone(input.newPhone());
        String source = source(input.source());

        var accounts = accounts(caller);
        var user = requireEligibleUser(caller, subject);
        if (!PhoneAccounts.verified(user)) return failure(409, "phone_unavailable");
        var store = accounts.store();
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        String proofKey = caller.proofKey(proofToken);
        store.lockAppOtp(proofKey, caller.client().getId());

        var cache = session.singleUseObjects();
        var proof = loadProof(cache, proofKey, caller, subject, channel, loginRef, opId);
        if (proof == null) return failure(403, "proof_invalid");
        if (newPhone.equals(proof.get("oldPhone"))) return failure(400, "phone_unchanged");
        String bound = proof.getOrDefault("boundNewPhone", "");
        if (!bound.isEmpty() && !bound.equals(newPhone)) return failure(409, "phone_mismatch");
        if (!attribute(caller).equals(proof.get("attribute"))) return failure(409, "phone_state_changed");

        var current = store.readForSend(subject);
        if (current == null || !current.matches(proof.get("oldPhone"), proof.get("oldRev"))) {
            return failure(409, "phone_state_changed");
        }
        if (accounts.unavailableTo(store, newPhone, subject)) return failure(409, "phone_unavailable");

        var sms = caller.sms();
        long remainingProof = Long.parseLong(proof.get("expiresAt")) - Instant.now().getEpochSecond();
        if (remainingProof <= 0) return failure(403, "proof_invalid");
        SmsSender sender;
        int ttl;
        int attempts;
        PhoneOtp.QuotaPolicy quota;
        try {
            sender = SmsSenders.create(sms);
            ttl = sms.integer("otpTtlSeconds", 300, 1, 900);
            attempts = sms.integer("maxAttempts", 5, 1, 10);
            quota = PhoneOtp.QuotaPolicy.from(sms);
        } catch (HttpTransport.InvalidEndpointException e) {
            return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
        var otp = PhoneOtp.forSession(session);
        var decision = otp.reserveQuota(caller.realm().getId(), newPhone, source, quota);
        if (decision instanceof PhoneOtp.QuotaResult.Denied denied) {
            return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        var reservation = ((PhoneOtp.QuotaResult.Admitted) decision).reservation();
        boolean boundByThisCall = false;
        // Persist target phone binding immediately BEFORE SMS dispatch so UNKNOWN timeouts retain the bound number.
        if (bound.isEmpty()) {
            var updatedProof = new HashMap<>(proof);
            updatedProof.put("boundNewPhone", newPhone);
            long bindTtl = remainingProof;
            ActionTicketStore.writeImmediate(session, objects -> objects.put(proofKey, bindTtl, updatedProof));
            boundByThisCall = true;
        }
        String id = Crypto.randomHex(16);
        String code = PhoneOtp.code();
        var state = otp.create(id, newPhone, code, ttl, attempts);
        try {
            sender.send(new SmsSender.Message(id, newPhone, code, "phone-change-new", ttl));
        } catch (SmsDeliveryException e) {
            if (e.outcome() == SmsDeliveryException.Outcome.NOT_SENT) {
                PhoneOtp.releaseWithRetry(session, reservation);
                if (boundByThisCall) {
                    long restoreTtl = Math.max(1, Long.parseLong(proof.get("expiresAt")) - Instant.now().getEpochSecond());
                    ActionTicketStore.writeImmediate(session, objects -> objects.put(proofKey, restoreTtl, new HashMap<>(proof)));
                }
                return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
            }
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
        } catch (IOException e) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
        } catch (IllegalArgumentException e) {
            PhoneOtp.releaseWithRetry(session, reservation);
            if (boundByThisCall) {
                long restoreTtl = Math.max(1, Long.parseLong(proof.get("expiresAt")) - Instant.now().getEpochSecond());
                ActionTicketStore.writeImmediate(session, objects -> objects.put(proofKey, restoreTtl, new HashMap<>(proof)));
            }
            return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
        }
        // Post-dispatch caching runs strictly outside the NOT_SENT refund/unbind handler.
        String newOtpKey = caller.newOtpKey(proofToken, newPhone);
        var previous = cache.get(newOtpKey);
        if (previous != null) otp.invalidate(PhoneOtp.decode(previous));
        var encodedOtp = PhoneOtp.encode(state);
        ActionTicketStore.writeImmediate(session, objects -> objects.put(newOtpKey, ttl, encodedOtp));
        return response(200, Map.of("status", "SENT", "expiresIn", ttl, "cooldownSeconds", quota.cooldownSeconds()));
    }

    @POST
    @Path("phone-change/new/confirm")
    public Response confirmNew(NewConfirmInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());
        String proofToken = proofToken(input.proofToken());
        String newPhone = phone(input.newPhone());

        var accounts = accounts(caller);
        var store = accounts.store();
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        var cache = session.singleUseObjects();
        String proofKey = caller.proofKey(proofToken);
        var preProof = loadProof(cache, proofKey, caller, subject, channel, loginRef, opId);
        if (preProof == null) return failure(403, "proof_invalid");
        String boundPhone = preProof.getOrDefault("boundNewPhone", "");
        if (boundPhone.isEmpty()) return failure(401, "code_expired");
        if (!boundPhone.equals(newPhone)) return failure(409, "phone_mismatch");
        String newOtpKey = caller.newOtpKey(proofToken, newPhone);
        if (cache.get(newOtpKey) == null) return failure(401, "code_expired");

        var current = store.lockForConfirm(subject, newPhone);
        if (current == null) return failure(403, "account_unavailable");
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        var user = requireEligibleUser(caller, subject);
        if (!PhoneAccounts.verified(user)) return failure(409, "phone_unavailable");
        var proof = loadProof(cache, proofKey, caller, subject, channel, loginRef, opId);
        if (proof == null || !newPhone.equals(proof.get("boundNewPhone"))) return failure(403, "proof_invalid");
        if (!attribute(caller).equals(proof.get("attribute"))
                || !current.matches(proof.get("oldPhone"), proof.get("oldRev"))) {
            return failure(409, "phone_state_changed");
        }
        if (accounts.unavailableTo(store, newPhone, subject)) return failure(409, "phone_unavailable");

        var otpData = cache.get(newOtpKey);
        if (otpData == null) return failure(401, "code_expired");
        var otp = PhoneOtp.forSession(session);
        var verifyResult = otp.verify(PhoneOtp.decode(otpData), newPhone, input.code(), true);
        switch (verifyResult) {
            case EXPIRED -> { return failure(401, "code_expired"); }
            case LOCKED -> { return failure(429, "code_limited"); }
            case INVALID -> { return failure(401, "code_invalid"); }
            case SUCCESS -> {}
        }

        if (!cache.putIfAbsent(proofKey + ":used", caller.proofTtl())) {
            return failure(403, "proof_invalid");
        }
        cache.remove(proofKey);
        cache.remove(newOtpKey);

        try {
            var target = user instanceof CachedUserModel cached ? cached.getDelegateForUpdate() : user;
            String newRev = Crypto.randomHex(16);
            long completedAt = Instant.now().getEpochSecond();
            if (!store.recordOperation(target, subject, caller.client().getClientId(), opId, newRev, completedAt)) {
                session.getTransactionManager().setRollbackOnly();
                return failure(409, "operation_already_completed");
            }
            accounts.update(target, newPhone);
            target.setSingleAttribute(PhoneNumberStore.REVISION, newRev);
            store.flush();

            new EventBuilder(caller.realm(), session, session.getContext().getConnection())
                    .event(EventType.UPDATE_PROFILE)
                    .client(caller.client()).user(target)
                    .detail("cn_action", "phone_change")
                    .detail("cn_channel", channel)
                    .detail("cn_operation_id", opId)
                    .detail("cn_verification_method", proof.getOrDefault("verificationMethod", ""))
                    .detail("cn_phone_rev", newRev)
                    .success();

            return response(200, Map.of("status", "COMPLETED", "subject", subject, "phoneRev", newRev));
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            throw e;
        }
    }

    @GET
    @Path("phone-change/operations/{operationId}")
    public Response operationStatus(@PathParam("operationId") String opId, @QueryParam("subject") String subject) {
        var caller = authorize();
        String validOpId = operationId(opId);
        String validSubject = subject(subject);
        var receipt = accounts(caller).store().readOperation(validSubject, caller.client().getClientId(), validOpId);
        if (receipt == null) {
            return failure(404, "not_found");
        }
        return response(200, Map.of(
                "status", "COMPLETED",
                "subject", receipt.subject(),
                "phoneRev", receipt.phoneRev(),
                "completedAt", receipt.completedAt()));
    }

    @POST
    @Path("password-action/prepare")
    public Response preparePasswordAction(PasswordActionPrepareInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String targetClientId = requireBrowserClient(caller, input.targetClientId());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());

        accounts(caller);
        var user = requireEligibleUser(caller, subject);
        boolean hasPassword = PhoneAccounts.hasPassword(user);
        if (!hasPassword && PhoneAccounts.verifiedPhone(user, attribute(caller)) == null) {
            return failure(409, "auth_factor_unavailable");
        }
        var ticket = new ActionTicketStore(session.singleUseObjects()).issue(
                ActionTicketStore.Kind.PASSWORD_ACTION,
                caller.realm().getId(), caller.client().getClientId(), targetClientId,
                subject, channel, loginRef, opId, "", "", hasPassword, caller.ticketTtl());
        return response(200, Map.of(
                "ticketId", ticket.ticketId(),
                "action", UserModel.RequiredAction.UPDATE_PASSWORD.name() + ":" + ticket.ticketId(),
                "hasPassword", hasPassword,
                "expiresIn", caller.ticketTtl()));
    }

    @GET
    @Path("password-action/tickets/{ticketId}")
    public Response passwordActionStatus(@PathParam("ticketId") String ticketId) {
        var caller = authorize();
        if (!ActionTicketStore.validId(ticketId)) return failure(400, "ticket_invalid");
        var store = new ActionTicketStore(session.singleUseObjects());
        var result = store.loadResult(ticketId);
        if (result != null && result.kind() == ActionTicketStore.Kind.PASSWORD_ACTION
                && Objects.equals(result.realmId(), caller.realm().getId())
                && Objects.equals(result.callerClientId(), caller.client().getClientId())) {
            var payload = new LinkedHashMap<String, Object>();
            payload.put("status", result.status());
            payload.put("subject", result.subject());
            payload.put("operationId", result.operationId());
            payload.put("completedAt", result.completedAt());
            payload.put("logoutOtherSessions", result.logoutOtherSessions());
            if (!result.reason().isEmpty()) payload.put("reason", result.reason());
            return response(200, payload);
        }
        var active = store.loadActive(ticketId);
        if (active != null && active.kind() == ActionTicketStore.Kind.PASSWORD_ACTION
                && Objects.equals(active.realmId(), caller.realm().getId())
                && Objects.equals(active.callerClientId(), caller.client().getClientId())) {
            return response(200, Map.of("status", "PENDING", "subject", active.subject(), "operationId", active.operationId()));
        }
        return failure(404, "not_found");
    }

    @GET
    @Path("registrations/{registrationRef}")
    public Response registration(@PathParam("registrationRef") String ref) {
        var caller = authorize();
        if (ref == null || !REG_REF.matcher(ref).matches()) return failure(400, "registration_ref_invalid");
        var user = session.users().getUserByUsername(caller.realm(), ref);
        return user == null ? failure(404, "not_found") : response(200, Map.of("subject", user.getId()));
    }

    private String issueProof(Caller caller, String subject, String channel, String loginRef, String opId,
                              String oldPhone, String oldRev, String verificationMethod) {
        String proofToken = Crypto.randomHex(32);
        long expiresAt = Instant.now().getEpochSecond() + caller.proofTtl();
        var data = new HashMap<String, String>();
        data.put("purpose", "PHONE_CHANGE");
        data.put("realmId", caller.realm().getId());
        data.put("clientId", caller.client().getClientId());
        data.put("subject", subject);
        data.put("channel", channel);
        data.put("platformLoginRef", loginRef);
        data.put("operationId", opId);
        data.put("oldPhone", oldPhone);
        data.put("oldRev", oldRev);
        data.put("attribute", attribute(caller));
        data.put("verificationMethod", verificationMethod);
        data.put("boundNewPhone", "");
        data.put("expiresAt", Long.toString(expiresAt));
        session.singleUseObjects().put(caller.proofKey(proofToken), caller.proofTtl(), data);
        return proofToken;
    }

    private static Map<String, String> loadProof(org.keycloak.models.SingleUseObjectProvider cache, String proofKey,
                                                 Caller caller, String subject, String channel, String loginRef, String opId) {
        if (cache.contains(proofKey + ":used")) return null;
        var data = cache.get(proofKey);
        if (data == null) return null;
        long expiresAt;
        try { expiresAt = Long.parseLong(data.getOrDefault("expiresAt", "0")); } catch (NumberFormatException e) { return null; }
        if (expiresAt <= Instant.now().getEpochSecond()) return null;
        if (!"PHONE_CHANGE".equals(data.get("purpose"))
                || !Objects.equals(caller.realm().getId(), data.get("realmId"))
                || !Objects.equals(caller.client().getClientId(), data.get("clientId"))
                || !Objects.equals(subject, data.get("subject"))
                || !Objects.equals(channel, data.get("channel"))
                || !Objects.equals(loginRef, data.get("platformLoginRef"))
                || !Objects.equals(opId, data.get("operationId"))) {
            return null;
        }
        return data;
    }

    private UserModel requireEligibleUser(Caller caller, String subject) {
        var user = session.users().getUserById(caller.realm(), subject);
        if (user == null || !user.isEnabled() || user.isServiceAccount()
                || !StorageId.isLocalStorage(user.getId()) || user.getFederationLink() != null) {
            throw new WebApplicationException(failure(403, "account_unavailable"));
        }
        if (caller.realm().isBruteForceProtected()
                && session.getProvider(BruteForceProtector.class).isTemporarilyDisabled(session, caller.realm(), user)) {
            throw new WebApplicationException(failure(403, "account_unavailable"));
        }
        return user;
    }

    private String requireBrowserClient(Caller caller, String targetClientId) {
        String id = targetClientId == null ? "" : targetClientId.strip();
        if (id.isEmpty() || id.length() > 128) throw new WebApplicationException(failure(400, "target_client_invalid"));
        var target = caller.realm().getClientByClientId(id);
        if (target == null || !target.isEnabled() || target.isPublicClient() || !target.isStandardFlowEnabled()) {
            throw new WebApplicationException(failure(403, "target_client_forbidden"));
        }
        String allowed = caller.policy().get("targetClients", "");
        if (Arrays.stream(allowed.split(",")).map(String::strip).noneMatch(id::equals)) {
            throw new WebApplicationException(failure(403, "target_client_forbidden"));
        }
        return id;
    }

    private PhoneAccounts accounts(Caller caller) {
        try {
            var accounts = new PhoneAccounts(session, caller.realm(), attribute(caller));
            accounts.requireProtectedRevision();
            return accounts;
        } catch (IllegalArgumentException e) {
            throw new WebApplicationException(failure(503, "unavailable"));
        }
    }

    private String attribute(Caller caller) {
        return caller.sms().get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE);
    }

    private static String subject(String input) {
        String value = input == null ? "" : input.strip();
        if (value.isEmpty() || value.length() > 128) throw new WebApplicationException(failure(400, "subject_invalid"));
        return value;
    }

    private static String channel(String input) {
        if ("WEB".equals(input) || "APP".equals(input)) return input;
        throw new WebApplicationException(failure(400, "channel_invalid"));
    }

    private static String loginRef(String input) {
        if (input == null || !LOGIN_REF.matcher(input).matches()) throw new WebApplicationException(failure(400, "platform_login_ref_invalid"));
        return input;
    }

    private static String operationId(String input) {
        if (input == null || !OPERATION_ID.matcher(input).matches()) throw new WebApplicationException(failure(400, "operation_id_invalid"));
        return input;
    }

    private static String proofToken(String input) {
        if (input == null || !PROOF_TOKEN.matcher(input).matches()) throw new WebApplicationException(failure(403, "proof_invalid"));
        return input;
    }

    private static String phone(String input) {
        String phone = PhoneOtp.normalize(input);
        if (phone == null) throw new WebApplicationException(failure(400, "phone_invalid"));
        return phone;
    }

    private static String source(String input) {
        String value = input == null ? "" : input.strip();
        if (value.isEmpty() || value.length() > 128) throw new WebApplicationException(failure(400, "source_invalid"));
        return value;
    }

    private static WebApplicationException unauthorized() {
        return new WebApplicationException(Response.fromResponse(failure(401, "token_required"))
                .header("WWW-Authenticate", "Bearer").build());
    }

    private static Response response(int status, Object payload) {
        return Response.status(status).entity(payload).type(MediaType.APPLICATION_JSON)
                .header("Cache-Control", "no-store").build();
    }

    private static Response failure(int status, String error) { return response(status, Map.of("error", error)); }

    public static final class Factory extends CnResourceFactory {
        @Override public String getId() { return "cn-account-security"; }
        @Override public RealmResourceProvider create(KeycloakSession session) { return new AccountSecurityResource(session); }
    }
}
