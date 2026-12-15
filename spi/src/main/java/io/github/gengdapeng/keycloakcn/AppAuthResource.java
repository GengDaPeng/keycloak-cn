package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.storage.StorageId;

@Provider
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public final class AppAuthResource implements RealmResourceProvider {
    private static final Pattern REF = Pattern.compile("[a-zA-Z][a-zA-Z0-9._-]{7,63}");
    private final KeycloakSession session;

    public AppAuthResource(KeycloakSession session) { this.session = session; }
    @Override public Object getResource() { return this; }
    @Override public void close() {}

    public record CaptchaInput(String source) {}
    public record SendInput(String phone, String source, String challengeId, String captcha) {}
    public record AuthInput(String phone, String code, String source, String registrationRef) {}

    private record Caller(RealmModel realm, ClientModel client, CnSettings sms, boolean registration,
                          String captchaPolicy, int freeSends, int windowSeconds,
                          int captchaMaxPerSource, int captchaRateWindowSeconds) {
        String namespace() { return realm.getId() + "\n" + client.getClientId() + "\n"; }
        String scope(String source) { return "app-auth\n" + namespace() + source; }
        String otpKey(String phone) { return "cn:app-auth:otp:" + Crypto.sha256(namespace() + phone); }
        String freeSlotPrefix(String source) { return "cn:app-auth:free:" + Crypto.sha256(scope(source)) + ":"; }
    }

    private Caller authorize() {
        var realm = session.getContext().getRealm();
        if (realm == null || !realm.isEnabled()) throw new WebApplicationException(failure(403, "realm_unavailable"));
        var settings = new CnSettings("app_auth", Map.of(), realm);
        AuthResult auth;
        try {
            auth = new AppAuthManager.BearerTokenAuthenticator(session)
                    .setAudience(settings.get("audience", "cn-app-auth")).authenticate();
        } catch (WebApplicationException e) {
            throw unauthorized();
        }
        if (auth == null) throw unauthorized();
        var client = auth.client();
        var user = auth.user();
        if (client == null || !client.isEnabled() || client.isPublicClient() || !client.isServiceAccountsEnabled()
                || user == null || !user.isServiceAccount() || !client.getId().equals(user.getServiceAccountClientLink())
                || !client.getClientId().equals(auth.token().getIssuedFor())
                || Arrays.stream(settings.get("clients", "").split(",")).map(String::strip).noneMatch(client.getClientId()::equals)) {
            throw new WebApplicationException(failure(403, "client_forbidden"));
        }
        try {
            String policy = settings.get("captchaPolicy", "always");
            if (!policy.equals("always") && !policy.equals("risk") && !policy.equals("never")) {
                throw new IllegalArgumentException("Invalid CAPTCHA policy");
            }
            boolean risk = policy.equals("risk");
            return new Caller(realm, client, new CnSettings("sms", Map.of(), realm),
                    settings.flag("allowRegistration", false), policy,
                    risk ? settings.integer("captchaFreeSends", 1, 0, 20) : 0,
                    risk ? settings.integer("captchaWindowSeconds", 3600, 60, 86400) : 0,
                    settings.integer("captchaMaxPerSource", 30, 1, 1000),
                    settings.integer("captchaRateWindowSeconds", 60, 1, 3600));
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
            return response(200, Map.of("available", true, "registrationEnabled", caller.registration(),
                    "captchaPolicy", caller.captchaPolicy()));
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
    }

    @POST
    @Path("captcha")
    public Response captcha(CaptchaInput input) {
        var caller = authorize();
        String source = source(input == null ? null : input.source());
        String scope = caller.scope(source);
        int captchaTtl;
        try {
            captchaTtl = BrowserAuthenticator.captchaTtl(caller.sms());
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
        String rateKey = "cn:captcha:rate:" + Crypto.sha256(scope);
        var rateDecision = PhoneOtp.forSession(session).reserveRate(
                rateKey, "captcha_source", caller.captchaMaxPerSource(), caller.captchaRateWindowSeconds());
        if (rateDecision instanceof PhoneOtp.QuotaResult.Denied denied) {
            return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        if (rateDecision instanceof PhoneOtp.QuotaResult.Contended) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }
        var quotaStore = PhoneOtp.quotaStore(session);
        try {
            var challenge = new LocalCaptchaService(session.singleUseObjects(), quotaStore.clock())
                    .createExclusive(quotaStore, scope, captchaTtl);
            return response(200, challenge);
        } catch (IllegalStateException e) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }
    }

    @POST
    @Path("send")
    public Response send(SendInput input) {
        var caller = authorize();
        String phone = phone(input == null ? null : input.phone());
        String source = source(input.source());
        var quotaStore = PhoneOtp.quotaStore(session);
        var sms = caller.sms();
        PhoneOtp.QuotaReservation reservation = null;
        SmsSender sender;
        int ttl;
        int attempts;
        PhoneOtp.QuotaPolicy quota;
        String phoneAttr;
        try {
            phoneAttr = sms.get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE);
            accounts(caller);
            sender = SmsSenders.create(sms);
            ttl = sms.integer("otpTtlSeconds", 300, 1, 900);
            attempts = sms.integer("maxAttempts", 5, 1, 10);
            quota = PhoneOtp.QuotaPolicy.from(sms);
        } catch (HttpTransport.InvalidEndpointException e) {
            return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
        boolean explicitCaptcha = present(input.challengeId()) || present(input.captcha());
        if (explicitCaptcha) {
            if (!new LocalCaptchaService(session.singleUseObjects(), quotaStore.clock())
                    .consumeExclusive(quotaStore, caller.scope(source), input.challengeId(), input.captcha())) {
                return failure(403, "captcha_required");
            }
        } else if (caller.captchaPolicy().equals("always")) {
            return failure(403, "captcha_required");
        } else if (caller.captchaPolicy().equals("risk") && !hasAvailableFreeSlot(caller, source, quotaStore)) {
            return failure(403, "captcha_required");
        }
        var otp = PhoneOtp.forSession(session);
        String realmId = caller.realm().getId();
        var decision = otp.reserveQuota(realmId, phone, source, quota);
        if (decision instanceof PhoneOtp.QuotaResult.Denied denied) {
            return response(429, Map.of("error", "rate_limited", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        if (decision instanceof PhoneOtp.QuotaResult.Contended) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }
        reservation = ((PhoneOtp.QuotaResult.Admitted) decision).reservation();
        String claimedFreeSlotKey = null;
        Map<String, String> freeSlotOwner = null;
        if (!explicitCaptcha && caller.captchaPolicy().equals("risk")) {
            freeSlotOwner = Map.of("owner", Crypto.randomHex(8));
            claimedFreeSlotKey = claimFreeSlot(caller, source, quotaStore, freeSlotOwner);
            if (claimedFreeSlotKey == null) {
                PhoneOtp.releaseWithRetry(session, reservation);
                return failure(403, "captcha_required");
            }
        }

        // Silent suppression check in a short read-only transaction so no JDBC connection is held across SMS HTTP I/O.
        String denialReason = PhoneNumberStore.readShortTx(session, realmId, worker -> {
            var workerRealm = worker.getContext().getRealm();
            var workerAccounts = new PhoneAccounts(worker, workerRealm, phoneAttr);
            var matches = workerAccounts.lookup(phone);
            String denial = PhoneAccounts.deliveryDenial(matches, caller.registration());
            if (denial == null && !matches.isEmpty()
                    && !eligibleForSend(worker, workerRealm, workerAccounts.store(), matches.getFirst(), phone)) {
                denial = "account_unavailable";
            }
            return denial;
        });

        String key = caller.otpKey(phone);
        int cooldownSeconds = quota.cooldownSeconds();
        String id = Crypto.randomHex(16);
        String code = PhoneOtp.code();
        var state = otp.create(id, phone, code, ttl, attempts);

        // Release any outer request JDBC connection lazily acquired by bearer auth / UserProfile before blocking HTTP.
        PhoneNumberStore.releaseRequestTransaction(session);

        if (denialReason == null) {
            try {
                SyncSmsDispatcher.send(sender, new SmsSender.Message(id, phone, code, "app-login", ttl));
            } catch (SmsDeliveryException e) {
                if (e.outcome() == SmsDeliveryException.Outcome.NOT_SENT) {
                    PhoneOtp.releaseWithRetry(session, reservation);
                    if (claimedFreeSlotKey != null) quotaStore.remove(claimedFreeSlotKey, freeSlotOwner);
                    return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
                }
                return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
            } catch (IOException e) {
                return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
            } catch (IllegalArgumentException e) {
                PhoneOtp.releaseWithRetry(session, reservation);
                if (claimedFreeSlotKey != null) quotaStore.remove(claimedFreeSlotKey, freeSlotOwner);
                return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
            }
        }
        var encoded = new HashMap<>(PhoneOtp.encode(state));
        if (denialReason != null) {
            encoded.put("suppressed", "true");
        }
        if (!otp.publishLatest(quotaStore, key, encoded, ttl)) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "UNKNOWN"));
        }
        return response(200, Map.of("status", "SENT", "expiresIn", ttl, "cooldownSeconds", cooldownSeconds));
    }

    private static boolean hasAvailableFreeSlot(Caller caller, String source, PhoneOtp.QuotaStore store) {
        String prefix = caller.freeSlotPrefix(source);
        for (int slot = 0; slot < caller.freeSends(); slot++) {
            if (store.get(prefix + slot) == null) return true;
        }
        return false;
    }

    private static String claimFreeSlot(Caller caller, String source, PhoneOtp.QuotaStore store, Map<String, String> owner) {
        String prefix = caller.freeSlotPrefix(source);
        for (int slot = 0; slot < caller.freeSends(); slot++) {
            String key = prefix + slot;
            if (store.putIfAbsent(key, owner, caller.windowSeconds())) return key;
        }
        return null;
    }

    @POST
    @Path("authenticate")
    public Response authenticate(AuthInput input) {
        var caller = authorize();
        String phone = phone(input == null ? null : input.phone());
        source(input.source());
        String ref = input.registrationRef();
        boolean hasRef = present(ref);
        if (hasRef && !REF.matcher(ref).matches()) return failure(400, "registration_ref_invalid");
        String key = caller.otpKey(phone);
        var quotaStore = PhoneOtp.quotaStore(session);
        if (quotaStore.get(key) == null) return failure(401, "code_expired");
        var accounts = accounts(caller);
        var store = accounts.store();
        store.lockAppOtp(key, caller.client().getId());
        var data = quotaStore.get(key);
        if (data == null) return failure(401, "code_expired");
        boolean suppressed = "true".equals(data.get("suppressed"));
        var matches = suppressed ? List.<UserModel>of() : accounts.lookup(phone);
        boolean precheck = !suppressed && matches.isEmpty() && caller.registration() && !hasRef;
        var result = PhoneOtp.forSession(session).verify(PhoneOtp.decode(data), phone, input.code(), !precheck);
        switch (result) {
            case EXPIRED -> { return failure(401, "code_expired"); }
            case LOCKED -> { return failure(429, "code_limited"); }
            case INVALID -> { return failure(401, "code_invalid"); }
            case SUCCESS -> {}
        }
        if (suppressed) {
            quotaStore.remove(key, data);
            return failure(401, "code_invalid");
        }
        if (matches.size() > 1) {
            quotaStore.remove(key, data);
            return failure(403, "account_unavailable");
        }
        if (precheck) return response(200, Map.of("status", "SIGNUP_REQUIRED"));
        if (!matches.isEmpty()) {
            if (!quotaStore.remove(key, data)) {
                return failure(401, "code_expired");
            }
            if (hasRef) return failure(409, "phone_unavailable");
            var user = matches.getFirst();
            if (!eligible(caller.realm(), store, user, phone)) return failure(403, "account_unavailable");
            return authenticated(caller, user, EventType.LOGIN);
        }
        if (!caller.registration()) {
            quotaStore.remove(key, data);
            return failure(403, "registration_disabled");
        }
        try {
            store.lockNumber(phone);
            if (accounts.unavailableTo(store, phone, null)) {
                session.getTransactionManager().setRollbackOnly();
                return failure(409, "phone_unavailable");
            }
            store.lockRegistrationRef(ref);
            if (session.users().getUserByUsername(caller.realm(), ref) != null) return failure(409, "registration_ref_in_use");
            var user = accounts.register(phone, ref);
            store.flush();
            if (!quotaStore.remove(key, data)) {
                session.getTransactionManager().setRollbackOnly();
                return failure(401, "code_expired");
            }
            return authenticated(caller, user, EventType.REGISTER);
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            throw e;
        }
    }

    private boolean eligibleForSend(KeycloakSession activeSession, RealmModel realm, PhoneNumberStore store,
                                    UserModel user, String phone) {
        if (user.isServiceAccount() || !user.isEnabled() || !PhoneAccounts.verified(user)) return false;
        if (realm.isBruteForceProtected()
                && activeSession.getProvider(BruteForceProtector.class).isTemporarilyDisabled(activeSession, realm, user)) return false;
        return !StorageId.isLocalStorage(user.getId()) || user.getFederationLink() != null
                || store.readVerifiedLoginOwner(user.getId(), phone);
    }

    private boolean eligible(RealmModel realm, PhoneNumberStore store, UserModel user, String phone) {
        if (user.isServiceAccount() || !user.isEnabled() || !PhoneAccounts.verified(user)) return false;
        if (realm.isBruteForceProtected()
                && session.getProvider(BruteForceProtector.class).isTemporarilyDisabled(session, realm, user)) return false;
        return !StorageId.isLocalStorage(user.getId()) || user.getFederationLink() != null
                || store.verifiedLoginOwner(user.getId(), phone);
    }

    private Response authenticated(Caller caller, UserModel user, EventType type) {
        new EventBuilder(caller.realm(), session, session.getContext().getConnection()).event(type)
                .client(caller.client()).user(user).detail("cn_channel", "app-auth").success();
        return response(200, Map.of("status", "AUTHENTICATED", "subject", user.getId(),
                "authTime", Instant.now().getEpochSecond()));
    }

    @GET
    @Path("registrations/{registrationRef}")
    public Response registration(@PathParam("registrationRef") String ref) {
        var caller = authorize();
        if (ref == null || !REF.matcher(ref).matches()) return failure(400, "registration_ref_invalid");
        var user = session.users().getUserByUsername(caller.realm(), ref);
        return user == null || user.isServiceAccount()
                ? failure(404, "not_found") : response(200, Map.of("subject", user.getId()));
    }

    private PhoneAccounts accounts(Caller caller) {
        try {
            return new PhoneAccounts(session, caller.realm(), caller.sms().get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE));
        } catch (IllegalArgumentException e) {
            throw new WebApplicationException(failure(503, "unavailable"));
        }
    }

    private static String phone(String input) {
        String phone = PhoneOtp.normalize(input);
        if (phone == null) throw new WebApplicationException(failure(400, "phone_invalid"));
        return phone;
    }

    private static boolean present(String value) { return value != null && !value.isBlank(); }

    private static String source(String input) {
        String source = input == null ? "" : input.strip();
        if (source.isEmpty() || source.length() > 128) throw new WebApplicationException(failure(400, "source_invalid"));
        return source;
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
        @Override public String getId() { return "cn-app-auth"; }
        @Override public RealmResourceProvider create(KeycloakSession session) { return new AppAuthResource(session); }
    }
}
