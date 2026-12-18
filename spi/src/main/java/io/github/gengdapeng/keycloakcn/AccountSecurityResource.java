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
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.cache.CachedUserModel;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;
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
    private static final Pattern DELIVERY_ID = Pattern.compile("[a-zA-Z0-9._-]{8,64}");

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
    public record RevokeSessionsInput(String subject, String channel, String platformLoginRef, String operationId,
                                      String keepIdpSessionId, String onlyIdpSessionId) {}
    public record AuthorizationRevokedInput(String subject, String operationId) {}

    private record Caller(RealmModel realm, ClientModel client, CnSettings policy, CnSettings sms, int proofTtl, int ticketTtl) {
        String oldOtpKey(String subject, String channel, String loginRef, String operationId) {
            return "cn:phone-change:old-otp:" + Crypto.sha256(String.join("\n",
                    realm.getId(), client.getClientId(), subject, channel, loginRef, operationId));
        }

        String proofKey(String proofToken) {
            return "cn:phone-change:proof:" + Crypto.sha256(proofToken);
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

        accounts(caller);
        String phoneAttr = attribute(caller);
        String realmId = caller.realm().getId();
        String clientId = caller.client().getClientId();
        var preCheck = PhoneNumberStore.readShortTx(session, realmId, worker -> {
            var workerRealm = worker.getContext().getRealm();
            var user = requireEligibleUser(worker, workerRealm, subject);
            if (!PhoneAccounts.verified(user)) return new OldSendCheck("phone_unavailable", null);
            var workerStore = new PhoneAccounts(worker, workerRealm, phoneAttr).store();
            if (workerStore.readOperation(subject, clientId, opId) != null) {
                return new OldSendCheck("operation_already_completed", null);
            }
            var snap = workerStore.readForSend(subject);
            if (snap == null || snap.phone().isBlank()) return new OldSendCheck("phone_unavailable", null);
            return new OldSendCheck(null, snap);
        });
        if (preCheck.error() != null) return failure(409, preCheck.error());
        var snapshot = preCheck.snapshot();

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
        var decision = otp.reserveQuota(realmId, snapshot.phone(), source, quota);
        if (decision instanceof PhoneOtp.QuotaResult.Denied denied) {
            return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        if (decision instanceof PhoneOtp.QuotaResult.Contended) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }
        var reservation = ((PhoneOtp.QuotaResult.Admitted) decision).reservation();
        String id = Crypto.randomHex(16);
        String code = PhoneOtp.code();
        var state = otp.create(id, snapshot.phone(), code, ttl, attempts);
        String key = caller.oldOtpKey(subject, channel, loginRef, opId);
        String oldPhone = snapshot.phone();
        String oldRev = snapshot.revision();
        int cooldownSeconds = quota.cooldownSeconds();

        // Release any outer request JDBC connection lazily acquired by bearer auth / UserProfile before blocking HTTP.
        PhoneNumberStore.releaseRequestTransaction(session);

        try {
            SyncSmsDispatcher.send(sender, new SmsSender.Message(id, oldPhone, code, "phone-change-old", ttl));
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

        var data = new HashMap<>(PhoneOtp.encode(state));
        data.put("oldPhone", oldPhone);
        data.put("oldRev", oldRev);
        data.put("attribute", phoneAttr);
        var quotaStore = PhoneOtp.quotaStore(session);
        if (!otp.publishLatest(quotaStore, key, data, ttl)) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
        }
        return response(200, Map.of("status", "SENT", "expiresIn", ttl, "cooldownSeconds", cooldownSeconds));
    }

    private record OldSendCheck(String error, PhoneNumberStore.Snapshot snapshot) {}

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
        var quotaStore = PhoneOtp.quotaStore(session);
        if (quotaStore.get(key) == null) return failure(401, "code_expired");

        var store = accounts.store();
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        store.lockAppOtp(key, caller.client().getId());
        var data = quotaStore.get(key);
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
        if (!quotaStore.remove(key, data)) {
            return failure(401, "code_expired");
        }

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

        accounts(caller);
        String phoneAttr = attribute(caller);
        String realmId = caller.realm().getId();
        String clientId = caller.client().getClientId();

        SmsSender sender;
        int ttl;
        int attempts;
        PhoneOtp.QuotaPolicy quota;
        int maxProbes;
        int probePerMinute;
        int probePerHour;
        try {
            var sms = caller.sms();
            sender = SmsSenders.create(sms);
            ttl = sms.integer("otpTtlSeconds", 300, 1, 900);
            attempts = sms.integer("maxAttempts", 5, 1, 10);
            quota = PhoneOtp.QuotaPolicy.from(sms);
            maxProbes = caller.policy().integer("maxPhoneProbes", 3, 1, 3);
            probePerMinute = caller.policy().integer("phoneProbeMaxPerMinute", 10, 1, 100);
            probePerHour = caller.policy().integer("phoneProbeMaxPerHour", 30, 1, 500);
        } catch (HttpTransport.InvalidEndpointException e) {
            return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }

        // Single-key versioned CAS state machine on proofKey (embeds active lease, probes, boundNewPhone, activeOtp, and USED tombstone).
        String proofKey = caller.proofKey(proofToken);
        int cooldownSeconds = quota.cooldownSeconds();
        var quotaStore = PhoneOtp.quotaStore(session);
        long now = quotaStore.clock().instant().getEpochSecond();
        var proof = loadProof(quotaStore, proofKey, caller, subject, channel, loginRef, opId);
        if (proof == null) return failure(403, "proof_invalid");
        if (newPhone.equals(proof.get("oldPhone"))) return failure(400, "phone_unchanged");
        String bound = proof.getOrDefault("boundNewPhone", "");
        if (!bound.isEmpty() && !bound.equals(newPhone)) return failure(409, "phone_mismatch");
        if (!phoneAttr.equals(proof.get("attribute"))) return failure(409, "phone_state_changed");

        long proofExpiresAt = Long.parseLong(proof.get("expiresAt"));
        long remainingProof = proofExpiresAt - now;
        if (remainingProof <= 0) return failure(403, "proof_invalid");
        if (hasActiveLease(proof, now)) return failure(409, "proof_busy");

        var otp = PhoneOtp.forSession(session);
        String probeRateHash = Crypto.sha256(realmId + "\n" + subject);
        var minDecision = otp.reserveRate("cn:phone-change:probe-rate:m:" + probeRateHash, "phone_probe", probePerMinute, 60);
        if (minDecision instanceof PhoneOtp.QuotaResult.Denied denied) {
            return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        if (minDecision instanceof PhoneOtp.QuotaResult.Contended) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }
        var minReservation = ((PhoneOtp.QuotaResult.Admitted) minDecision).reservation();
        var hourDecision = otp.reserveRate("cn:phone-change:probe-rate:h:" + probeRateHash, "phone_probe", probePerHour, 3600);
        if (hourDecision instanceof PhoneOtp.QuotaResult.Denied denied) {
            PhoneOtp.releaseWithRetry(session, minReservation);
            return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        if (hourDecision instanceof PhoneOtp.QuotaResult.Contended) {
            PhoneOtp.releaseWithRetry(session, minReservation);
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }

        // Atomically claim the embedded 30s lease and record distinct target phone probes in ONE proof CAS.
        // Because lease acquisition and version bump are a single CAS on proofKey, a paused caller holding a stale
        // snapshot can never overwrite a newer owner's proof or mark it USED.
        String leaseOwner = Crypto.randomHex(8);
        long leaseUntil = quotaStore.clock().instant().getEpochSecond() + 30L;
        String phoneHash = Crypto.sha256(newPhone).substring(0, 16);
        var probed = parseProbedHashes(proof.get("probedHashes"));
        int probeCount = parseNonNegativeInt(proof.get("probeCount"), probed.size());
        if (!probed.contains(phoneHash) && probeCount >= maxProbes) {
            invalidateProof(quotaStore, proofKey, proof, remainingProof);
            return isProofUsed(quotaStore, proofKey) ? failure(403, "proof_invalid") : failure(409, "proof_busy");
        }
        var claimedProof = nextVersion(proof);
        claimedProof.put("sendLeaseOwner", leaseOwner);
        claimedProof.put("sendLeaseUntil", Long.toString(leaseUntil));
        if (!probed.contains(phoneHash)) {
            probed.add(phoneHash);
            probeCount++;
            claimedProof.put("probeCount", Integer.toString(probeCount));
            claimedProof.put("probedHashes", String.join(",", probed));
        }
        if (!quotaStore.replace(proofKey, proof, claimedProof, remainingProof)) {
            return isProofUsed(quotaStore, proofKey)
                    ? failure(403, "proof_invalid") : failure(409, "proof_busy");
        }
        proof = claimedProof;

        try {
            // Perform all pre-send DB reads in a short read-only transaction to release JDBC connections before HTTP I/O.
            String expectedOldPhone = proof.get("oldPhone");
            String expectedOldRev = proof.get("oldRev");
            String dbFailure = PhoneNumberStore.readShortTx(session, realmId, worker -> {
                var workerRealm = worker.getContext().getRealm();
                var user = requireEligibleUser(worker, workerRealm, subject);
                if (!PhoneAccounts.verified(user)) return "phone_unavailable_user";
                var workerAccounts = new PhoneAccounts(worker, workerRealm, phoneAttr);
                var workerStore = workerAccounts.store();
                if (workerStore.readOperation(subject, clientId, opId) != null) return "operation_already_completed";
                var current = workerStore.readForSend(subject);
                if (current == null || !current.matches(expectedOldPhone, expectedOldRev)) {
                    return "phone_state_changed";
                }
                if (workerAccounts.unavailableTo(workerStore, newPhone, subject)) return "target_phone_unavailable";
                return null;
            });
            if ("phone_unavailable_user".equals(dbFailure)) return failure(409, "phone_unavailable");
            if ("operation_already_completed".equals(dbFailure)) return failure(409, "operation_already_completed");
            if ("phone_state_changed".equals(dbFailure)) return failure(409, "phone_state_changed");
            if ("target_phone_unavailable".equals(dbFailure)) {
                if (probeCount >= maxProbes) {
                    long ttlLeft = Math.max(1, proofExpiresAt - quotaStore.clock().instant().getEpochSecond());
                    invalidateProof(quotaStore, proofKey, proof, ttlLeft);
                    return isProofUsed(quotaStore, proofKey) ? failure(403, "proof_invalid") : failure(409, "proof_busy");
                }
                return failure(409, "phone_unavailable");
            }

            var decision = otp.reserveQuota(realmId, newPhone, source, quota);
            if (decision instanceof PhoneOtp.QuotaResult.Denied denied) {
                return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                        "retryAfterSeconds", denied.retryAfterSeconds()));
            }
            if (decision instanceof PhoneOtp.QuotaResult.Contended) {
                return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
            }
            var reservation = ((PhoneOtp.QuotaResult.Admitted) decision).reservation();

            // Verify lease is still unexpired and commit boundNewPhone via versioned CAS BEFORE SMS dispatch so UNKNOWN retains binding.
            long bindNow = quotaStore.clock().instant().getEpochSecond();
            if (bindNow >= leaseUntil || isProofUsed(quotaStore, proofKey)) {
                PhoneOtp.releaseWithRetry(session, reservation);
                return isProofUsed(quotaStore, proofKey)
                        ? failure(403, "proof_invalid") : failure(409, "proof_busy");
            }
            boolean boundByThisCall = false;
            if (bound.isEmpty()) {
                long bindTtl = proofExpiresAt - bindNow;
                if (bindTtl <= 0) {
                    PhoneOtp.releaseWithRetry(session, reservation);
                    return failure(403, "proof_invalid");
                }
                var boundProof = nextVersion(proof);
                boundProof.put("boundNewPhone", newPhone);
                if (!quotaStore.replace(proofKey, proof, boundProof, bindTtl)) {
                    PhoneOtp.releaseWithRetry(session, reservation);
                    return isProofUsed(quotaStore, proofKey)
                            ? failure(403, "proof_invalid") : failure(409, "proof_busy");
                }
                proof = boundProof;
                boundByThisCall = true;
            }

            String id = Crypto.randomHex(16);
            String code = PhoneOtp.code();
            var state = otp.create(id, newPhone, code, ttl, attempts);

            // Release any outer request JDBC connection lazily acquired by bearer auth / UserProfile before blocking HTTP.
            PhoneNumberStore.releaseRequestTransaction(session);

            // Final pre-dispatch lease & version check.
            long preNow = quotaStore.clock().instant().getEpochSecond();
            if (preNow >= leaseUntil || !proof.equals(quotaStore.get(proofKey)) || isProofUsed(quotaStore, proofKey)) {
                PhoneOtp.releaseWithRetry(session, reservation);
                if (boundByThisCall) unbindIfStillExpected(quotaStore, proofKey, proof, proofExpiresAt);
                return isProofUsed(quotaStore, proofKey)
                        ? failure(403, "proof_invalid") : failure(409, "proof_busy");
            }

            try {
                SyncSmsDispatcher.send(sender, new SmsSender.Message(id, newPhone, code, "phone-change-new", ttl));
            } catch (SmsDeliveryException e) {
                if (e.outcome() == SmsDeliveryException.Outcome.NOT_SENT) {
                    PhoneOtp.releaseWithRetry(session, reservation);
                    if (boundByThisCall) unbindIfStillExpected(quotaStore, proofKey, proof, proofExpiresAt);
                    return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
                }
                return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
            } catch (IOException e) {
                return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
            } catch (IllegalArgumentException e) {
                PhoneOtp.releaseWithRetry(session, reservation);
                if (boundByThisCall) unbindIfStillExpected(quotaStore, proofKey, proof, proofExpiresAt);
                return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
            }

            // Atomically publish activeOtp and release sendLeaseOwner in ONE CAS on proofKey.
            long postNow = quotaStore.clock().instant().getEpochSecond();
            long postTtl = proofExpiresAt - postNow;
            if (postTtl <= 0 || postNow >= leaseUntil || isProofUsed(quotaStore, proofKey)) {
                return isProofUsed(quotaStore, proofKey) || postTtl <= 0
                        ? failure(403, "proof_invalid") : failure(409, "proof_busy");
            }
            var previousOtp = decodeActiveOtp(proof);
            var publishedProof = nextVersion(proof);
            attachActiveOtp(publishedProof, state);
            clearLease(publishedProof);
            if (!quotaStore.replace(proofKey, proof, publishedProof, postTtl)) {
                return isProofUsed(quotaStore, proofKey)
                        ? failure(403, "proof_invalid") : failure(409, "proof_busy");
            }
            proof = publishedProof;
            if (previousOtp != null) {
                otp.invalidateImmediate(quotaStore, previousOtp);
            }
            return response(200, Map.of("status", "SENT", "expiresIn", ttl, "cooldownSeconds", cooldownSeconds));
        } finally {
            releaseLeaseIfOwned(quotaStore, proofKey, proof, leaseOwner, proofExpiresAt);
        }
    }

    private static boolean hasActiveLease(Map<String, String> proof, long now) {
        String owner = proof.getOrDefault("sendLeaseOwner", "");
        if (owner.isBlank()) return false;
        long until = 0L;
        try { until = Long.parseLong(proof.getOrDefault("sendLeaseUntil", "0")); } catch (NumberFormatException ignored) {}
        return now < until;
    }

    private static void clearLease(Map<String, String> proof) {
        proof.put("sendLeaseOwner", "");
        proof.put("sendLeaseUntil", "0");
    }

    private static void releaseLeaseIfOwned(PhoneOtp.QuotaStore store, String proofKey,
                                            Map<String, String> expectedProof, String leaseOwner, long proofExpiresAt) {
        if (!leaseOwner.equals(expectedProof.get("sendLeaseOwner"))) return;
        long ttl = Math.max(1L, proofExpiresAt - store.clock().instant().getEpochSecond());
        var released = nextVersion(expectedProof);
        clearLease(released);
        store.replace(proofKey, expectedProof, released, ttl);
    }

    private static boolean isProofUsed(PhoneOtp.QuotaStore store, String proofKey) {
        if (store.get(proofKey + ":used") != null) return true;
        var current = store.get(proofKey);
        return current == null || "USED".equals(current.get("status"));
    }

    private static void invalidateProof(PhoneOtp.QuotaStore store, String proofKey, Map<String, String> expected, long ttlSeconds) {
        long ttl = Math.max(1L, ttlSeconds);
        var used = nextVersion(expected);
        used.put("status", "USED");
        store.replace(proofKey, expected, used, ttl);
    }

    private static void attachActiveOtp(Map<String, String> proof, PhoneOtp.State state) {
        proof.put("activeOtpId", state.id());
        proof.put("activeOtpPhone", state.phone());
        proof.put("activeOtpSalt", state.salt());
        proof.put("activeOtpHash", state.hash());
        proof.put("activeOtpExpiresAt", Long.toString(state.expiresAt()));
        proof.put("activeOtpMaxAttempts", Integer.toString(state.maxAttempts()));
    }

    private static PhoneOtp.State decodeActiveOtp(Map<String, String> proof) {
        String id = proof.get("activeOtpId");
        if (id == null || id.isBlank()) return null;
        String phone = proof.get("activeOtpPhone");
        String salt = proof.get("activeOtpSalt");
        String hash = proof.get("activeOtpHash");
        String expiresAt = proof.get("activeOtpExpiresAt");
        String maxAttempts = proof.get("activeOtpMaxAttempts");
        if (phone == null || salt == null || hash == null || expiresAt == null || maxAttempts == null) return null;
        try {
            return new PhoneOtp.State(id, phone, salt, hash, Long.parseLong(expiresAt), Integer.parseInt(maxAttempts));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static void unbindIfStillExpected(PhoneOtp.QuotaStore store, String proofKey,
                                              Map<String, String> expectedBoundProof, long proofExpiresAt) {
        long restoreTtl = Math.max(1L, proofExpiresAt - store.clock().instant().getEpochSecond());
        // Preserve probeCount and probedHashes while clearing boundNewPhone and lease only if proof version has not changed.
        var unbound = nextVersion(expectedBoundProof);
        unbound.put("boundNewPhone", "");
        clearLease(unbound);
        store.replace(proofKey, expectedBoundProof, unbound, restoreTtl);
    }

    private static Map<String, String> nextVersion(Map<String, String> proof) {
        var next = new HashMap<>(proof);
        long ver = 1L;
        try { ver = Long.parseLong(proof.getOrDefault("version", "1")); } catch (NumberFormatException ignored) {}
        next.put("version", Long.toString(ver + 1L));
        return next;
    }

    private static LinkedHashSet<String> parseProbedHashes(String rawHashes) {
        var probed = new LinkedHashSet<String>();
        if (rawHashes != null && !rawHashes.isBlank()) {
            for (String item : rawHashes.split(",")) {
                if (!item.isBlank()) probed.add(item);
            }
        }
        return probed;
    }

    private static int parseNonNegativeInt(String value, int fallback) {
        if (value == null || value.isBlank()) return fallback;
        try {
            int parsed = Integer.parseInt(value);
            return parsed >= 0 ? parsed : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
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
        var quotaStore = PhoneOtp.quotaStore(session);
        String proofKey = caller.proofKey(proofToken);
        var preProof = loadProof(quotaStore, proofKey, caller, subject, channel, loginRef, opId);
        if (preProof == null) return failure(403, "proof_invalid");
        String boundPhone = preProof.getOrDefault("boundNewPhone", "");
        if (boundPhone.isEmpty()) return failure(401, "code_expired");
        if (!boundPhone.equals(newPhone)) return failure(409, "phone_mismatch");
        if (decodeActiveOtp(preProof) == null) return failure(401, "code_expired");

        var current = store.lockForConfirm(subject, newPhone);
        if (current == null) return failure(403, "account_unavailable");
        if (store.readOperation(subject, caller.client().getClientId(), opId) != null) {
            return failure(409, "operation_already_completed");
        }
        var user = requireEligibleUser(caller, subject);
        if (!PhoneAccounts.verified(user)) return failure(409, "phone_unavailable");
        var proof = loadProof(quotaStore, proofKey, caller, subject, channel, loginRef, opId);
        if (proof == null || !newPhone.equals(proof.get("boundNewPhone"))) return failure(403, "proof_invalid");
        if (!attribute(caller).equals(proof.get("attribute"))
                || !current.matches(proof.get("oldPhone"), proof.get("oldRev"))) {
            return failure(409, "phone_state_changed");
        }
        if (accounts.unavailableTo(store, newPhone, subject)) return failure(409, "phone_unavailable");

        var activeOtp = decodeActiveOtp(proof);
        if (activeOtp == null) return failure(401, "code_expired");
        var otp = PhoneOtp.forSession(session);
        // Verify code with consumeSuccess=false so brute-force failure counts are enforced while proof USED CAS
        // remains the sole atomic consumption point (preventing CAS-contention retries from burning a still-valid OTP).
        var verifyResult = otp.verify(activeOtp, newPhone, input.code(), false);
        switch (verifyResult) {
            case EXPIRED -> { return failure(401, "code_expired"); }
            case LOCKED -> { return failure(429, "code_limited"); }
            case INVALID -> { return failure(401, "code_invalid"); }
            case SUCCESS -> {}
        }

        // Atomically consume the proof only while the verified activeOtpId is still current.
        // Retries if a concurrent resend merely claimed/released sendLeaseOwner without publishing a new OTP yet.
        long proofExpiresAt = Long.parseLong(proof.get("expiresAt"));
        var candidate = proof;
        boolean consumed = false;
        for (int attempt = 0; attempt < 8; attempt++) {
            long consumeTtl = Math.max(1L, proofExpiresAt - quotaStore.clock().instant().getEpochSecond());
            var consumedProof = nextVersion(candidate);
            consumedProof.put("status", "USED");
            clearLease(consumedProof);
            if (quotaStore.replace(proofKey, candidate, consumedProof, consumeTtl)) {
                consumed = true;
                break;
            }
            if (quotaStore.get(proofKey + ":used") != null) return failure(403, "proof_invalid");
            var latest = quotaStore.get(proofKey);
            if (latest == null || "USED".equals(latest.get("status"))) return failure(403, "proof_invalid");
            if (!Objects.equals(activeOtp.id(), latest.get("activeOtpId"))) return failure(401, "code_expired");
            candidate = latest;
        }
        if (!consumed) return failure(409, "proof_busy");
        otp.invalidateImmediate(quotaStore, activeOtp);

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

    Response passwordActionStatus(String ticketId) {
        return passwordActionStatus(ticketId, null);
    }

    @GET
    @Path("password-action/tickets/{ticketId}")
    public Response passwordActionStatus(@PathParam("ticketId") String ticketId, @QueryParam("subject") String subject) {
        var caller = authorize();
        if (!ActionTicketStore.validId(ticketId)) return failure(400, "ticket_invalid");
        String optionalSubject = (subject == null || subject.isBlank()) ? null : subject(subject);
        var store = new ActionTicketStore(session.singleUseObjects());
        var result = store.loadResult(ticketId);
        if (result != null && result.kind() == ActionTicketStore.Kind.PASSWORD_ACTION
                && Objects.equals(result.realmId(), caller.realm().getId())
                && Objects.equals(result.callerClientId(), caller.client().getClientId())
                && (optionalSubject == null || Objects.equals(result.subject(), optionalSubject))) {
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
                && Objects.equals(active.callerClientId(), caller.client().getClientId())
                && (optionalSubject == null || Objects.equals(active.subject(), optionalSubject))) {
            return response(200, Map.of("status", "PENDING", "subject", active.subject(), "operationId", active.operationId()));
        }
        var receipt = accounts(caller).store().readPasswordOperation(caller.client().getClientId(), ticketId, optionalSubject);
        if (receipt != null) {
            var payload = new LinkedHashMap<String, Object>();
            payload.put("status", "COMPLETED");
            payload.put("subject", receipt.subject());
            payload.put("operationId", receipt.operationId());
            payload.put("completedAt", receipt.completedAt());
            payload.put("logoutOtherSessions", receipt.logoutOtherSessions());
            return response(200, payload);
        }
        return failure(404, "not_found");
    }

    @POST
    @Path("sessions/revoke-others")
    public Response revokeOtherSessions(RevokeSessionsInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());
        String keepIdpSessionId = optionalSessionId(input.keepIdpSessionId());
        return revokeSessionsInternal(caller, subject, channel, loginRef, opId,
                keepIdpSessionId, null, "revoke_other_sessions");
    }

    @POST
    @Path("sessions/revoke-all")
    public Response revokeAllSessions(RevokeSessionsInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String channel = channel(input.channel());
        String loginRef = loginRef(input.platformLoginRef());
        String opId = operationId(input.operationId());
        String onlyIdpSessionId = optionalSessionId(input.onlyIdpSessionId());
        return revokeSessionsInternal(caller, subject, channel, loginRef, opId,
                null, onlyIdpSessionId, "revoke_all_sessions");
    }

    private Response revokeSessionsInternal(Caller caller, String subject, String channel, String loginRef,
                                            String opId, String keepIdpSessionId, String onlyIdpSessionId,
                                            String actionName) {
        var user = session.users().getUserById(caller.realm(), subject);
        if (user == null || user.isServiceAccount()) {
            return failure(403, "account_unavailable");
        }
        int revokedOnline = 0;
        int revokedOffline = 0;
        var sessions = session.sessions();
        if (keepIdpSessionId != null) {
            UserSessionModel kept = sessions.getUserSession(caller.realm(), keepIdpSessionId);
            if (kept == null || kept.getUser() == null || !subject.equals(kept.getUser().getId())) {
                return failure(403, "session_mismatch");
            }
            var onlineList = sessions.getUserSessionsStream(caller.realm(), user).toList();
            for (var us : onlineList) {
                if (keepIdpSessionId.equals(us.getId())) continue;
                backchannelLogout(caller.realm(), us, false);
                revokedOnline++;
            }
            var offlineList = sessions.getOfflineUserSessionsStream(caller.realm(), user).toList();
            for (var offline : offlineList) {
                boolean linkedToKept = keepIdpSessionId.equals(offline.getId())
                        || keepIdpSessionId.equals(offline.getNote("correspondingSessionId"));
                if (linkedToKept) {
                    // Remove only the offline record without tearing down the kept online Web SSO session.
                    sessions.removeOfflineUserSession(caller.realm(), offline);
                } else {
                    backchannelLogout(caller.realm(), offline, true);
                }
                revokedOffline++;
            }
        } else if (onlyIdpSessionId != null) {
            UserSessionModel online = sessions.getUserSession(caller.realm(), onlyIdpSessionId);
            UserSessionModel offline = sessions.getOfflineUserSession(caller.realm(), onlyIdpSessionId);
            if (online != null && (online.getUser() == null || !subject.equals(online.getUser().getId()))) {
                return failure(403, "session_mismatch");
            }
            if (offline != null && (offline.getUser() == null || !subject.equals(offline.getUser().getId()))) {
                return failure(403, "session_mismatch");
            }
            if (online != null) {
                backchannelLogout(caller.realm(), online, false);
                revokedOnline = 1;
            }
            if (offline != null) {
                backchannelLogout(caller.realm(), offline, true);
                revokedOffline = 1;
            }
        } else {
            var onlineList = sessions.getUserSessionsStream(caller.realm(), user).toList();
            for (var us : onlineList) {
                backchannelLogout(caller.realm(), us, false);
                revokedOnline++;
            }
            var offlineList = sessions.getOfflineUserSessionsStream(caller.realm(), user).toList();
            for (var offline : offlineList) {
                backchannelLogout(caller.realm(), offline, true);
                revokedOffline++;
            }
        }

        new EventBuilder(caller.realm(), session, session.getContext().getConnection())
                .event(EventType.LOGOUT)
                .client(caller.client()).user(user)
                .detail("cn_action", actionName)
                .detail("cn_channel", channel)
                .detail("cn_platform_login_ref", loginRef)
                .detail("cn_operation_id", opId)
                .detail("cn_revoked_online", Integer.toString(revokedOnline))
                .detail("cn_revoked_offline", Integer.toString(revokedOffline))
                .success();

        var payload = new LinkedHashMap<String, Object>();
        payload.put("status", "COMPLETED");
        payload.put("subject", subject);
        payload.put("revokedOnlineSessions", revokedOnline);
        payload.put("revokedOfflineSessions", revokedOffline);
        if (keepIdpSessionId != null) payload.put("keptIdpSessionId", keepIdpSessionId);
        return response(200, payload);
    }

    private void backchannelLogout(RealmModel realm, UserSessionModel userSession, boolean offlineSession) {
        AuthenticationManager.backchannelLogout(
                session, realm, userSession,
                session.getContext().getUri(),
                session.getContext().getConnection(),
                session.getContext().getRequestHeaders(),
                true, offlineSession);
    }

    @GET
    @Path("registrations/{registrationRef}")
    public Response registration(@PathParam("registrationRef") String ref) {
        var caller = authorize();
        if (ref == null || !REG_REF.matcher(ref).matches()) return failure(400, "registration_ref_invalid");
        var user = session.users().getUserByUsername(caller.realm(), ref);
        return user == null || user.isServiceAccount()
                ? failure(404, "not_found") : response(200, Map.of("subject", user.getId()));
    }

    @GET
    @Path("security-events/deliveries/{deliveryId}")
    public Response securityEventDelivery(@PathParam("deliveryId") String deliveryId) {
        var caller = authorize();
        String validId = deliveryId(deliveryId);
        var snapshot = SecurityEventListenerProvider.sharedStore().findDelivery(session, caller.realm().getId(), validId);
        if (snapshot == null) return failure(404, "not_found");
        var payload = new LinkedHashMap<String, Object>();
        payload.put("deliveryId", snapshot.deliveryId());
        payload.put("eventId", snapshot.eventId());
        payload.put("sourceRef", snapshot.sourceRef());
        payload.put("subject", snapshot.subject());
        payload.put("targetId", snapshot.targetId());
        payload.put("endpointUrl", snapshot.endpointUrl());
        payload.put("audienceOrigin", snapshot.audienceOrigin());
        payload.put("eventType", snapshot.eventType().name());
        payload.put("accountStatus", snapshot.accountStatus().name());
        payload.put("stateVersion", Long.toString(snapshot.stateVersion()));
        payload.put("revocationVersion", Long.toString(snapshot.revocationVersion()));
        payload.put("revokedThrough", snapshot.revokedThroughSec() == null
                ? null : SecurityEventModels.formatUtcIso(snapshot.revokedThroughSec()));
        payload.put("occurredAt", SecurityEventModels.formatUtcIso(snapshot.occurredAtSec()));
        payload.put("status", snapshot.status().name());
        payload.put("attemptCount", snapshot.attemptCount());
        payload.put("nextAttemptAt", snapshot.nextAttemptAt() == null
                ? null : SecurityEventModels.formatUtcIso(snapshot.nextAttemptAt()));
        payload.put("lastHttpStatus", snapshot.lastHttpStatus());
        payload.put("lastErrorCode", snapshot.lastErrorCode());
        payload.put("deliveredAt", snapshot.deliveredAt() == null
                ? null : SecurityEventModels.formatUtcIso(snapshot.deliveredAt()));
        payload.put("receiverAuditRef", snapshot.receiverAuditRef());
        payload.put("createdAt", SecurityEventModels.formatUtcIso(snapshot.createdAt()));
        return response(200, payload);
    }

    @POST
    @Path("security-events/deliveries/{deliveryId}/replay")
    public Response replaySecurityEventDelivery(@PathParam("deliveryId") String deliveryId) {
        var caller = authorize();
        String validId = deliveryId(deliveryId);
        var outcome = SecurityEventListenerProvider.sharedStore()
                .replayDelivery(session, caller.realm(), SecurityEventListenerProvider.sharedConfig(), validId);
        return switch (outcome) {
            case NOT_FOUND -> failure(404, "not_found");
            case ALREADY_DELIVERED -> failure(409, "already_delivered");
            case TARGET_NOT_CONFIGURED -> failure(409, "target_not_configured");
            case REPLAYED -> response(200, Map.of("status", "REPLAY_SCHEDULED", "deliveryId", validId));
        };
    }

    @POST
    @Path("security-events/authorization-revoked")
    public Response recordAuthorizationRevoked(AuthorizationRevokedInput input) {
        var caller = authorize();
        if (input == null) return failure(400, "invalid_request");
        String subject = subject(input.subject());
        String opId = operationId(input.operationId());
        SecurityEventConfig.RealmConfig realmCfg;
        try {
            realmCfg = SecurityEventListenerProvider.sharedConfig().forRealm(caller.realm());
        } catch (RuntimeException e) {
            return failure(503, "unavailable");
        }
        if (realmCfg == null) return failure(503, "unavailable");
        var user = session.users().getUserById(caller.realm(), subject);
        if (user != null && user.isServiceAccount()) return failure(403, "account_unavailable");
        Boolean currentUserEnabled = user == null ? null : user.isEnabled();
        var result = SecurityEventListenerProvider.sharedStore().recordAuthorizationRevoked(
                session, caller.realm(), realmCfg, caller.client().getClientId(), subject, opId, currentUserEnabled);
        return switch (result.status()) {
            case OPERATION_CONFLICT -> failure(409, "operation_id_conflict");
            case ACCOUNT_DELETED -> failure(409, "account_deleted");
            case ACCOUNT_UNAVAILABLE -> failure(403, "account_unavailable");
            case RECORDED, IDEMPOTENT_REPLAY -> {
                var recorded = result.event();
                var payload = new LinkedHashMap<String, Object>();
                payload.put("status", "RECORDED");
                payload.put("eventId", recorded.eventId());
                payload.put("subject", recorded.subject());
                payload.put("eventType", recorded.eventType().name());
                payload.put("accountStatus", recorded.accountStatus().name());
                payload.put("stateVersion", Long.toString(recorded.stateVersion()));
                payload.put("revocationVersion", Long.toString(recorded.revocationVersion()));
                payload.put("revokedThrough", recorded.revokedThroughSec() == null
                        ? null : SecurityEventModels.formatUtcIso(recorded.revokedThroughSec()));
                payload.put("occurredAt", SecurityEventModels.formatUtcIso(recorded.occurredAtSec()));
                payload.put("deliveryCount", recorded.deliveryCount());
                payload.put("idempotentReplay", recorded.idempotentReplay());
                yield response(200, payload);
            }
        };
    }

    private String issueProof(Caller caller, String subject, String channel, String loginRef, String opId,
                              String oldPhone, String oldRev, String verificationMethod) {
        String proofToken = Crypto.randomHex(32);
        var quotaStore = PhoneOtp.quotaStore(session);
        long expiresAt = quotaStore.clock().instant().getEpochSecond() + caller.proofTtl();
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
        data.put("status", "ACTIVE");
        data.put("version", "1");
        data.put("sendLeaseOwner", "");
        data.put("sendLeaseUntil", "0");
        data.put("probeCount", "0");
        data.put("probedHashes", "");
        data.put("activeOtpId", "");
        data.put("expiresAt", Long.toString(expiresAt));
        quotaStore.putIfAbsent(caller.proofKey(proofToken), data, caller.proofTtl());
        return proofToken;
    }

    private static Map<String, String> loadProof(PhoneOtp.QuotaStore store, String proofKey,
                                                 Caller caller, String subject, String channel, String loginRef, String opId) {
        if (store.get(proofKey + ":used") != null) return null;
        var data = store.get(proofKey);
        if (data == null || "USED".equals(data.get("status"))) return null;
        long expiresAt;
        try { expiresAt = Long.parseLong(data.getOrDefault("expiresAt", "0")); } catch (NumberFormatException e) { return null; }
        if (expiresAt <= store.clock().instant().getEpochSecond()) return null;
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
        return requireEligibleUser(session, caller.realm(), subject);
    }

    private UserModel requireEligibleUser(KeycloakSession activeSession, RealmModel realm, String subject) {
        var user = activeSession.users().getUserById(realm, subject);
        if (user == null || !user.isEnabled() || user.isServiceAccount()
                || !StorageId.isLocalStorage(user.getId()) || user.getFederationLink() != null) {
            throw new WebApplicationException(failure(403, "account_unavailable"));
        }
        if (realm.isBruteForceProtected()
                && activeSession.getProvider(BruteForceProtector.class).isTemporarilyDisabled(activeSession, realm, user)) {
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

    private static String deliveryId(String input) {
        if (input == null || !DELIVERY_ID.matcher(input).matches()) throw new WebApplicationException(failure(400, "delivery_id_invalid"));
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

    private static String optionalSessionId(String input) {
        if (input == null) return null;
        String value = input.strip();
        if (value.isEmpty()) return null;
        if (value.length() > 128 || value.chars().anyMatch(c -> c <= 32 || c == 127)) {
            throw new WebApplicationException(failure(400, "session_id_invalid"));
        }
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
