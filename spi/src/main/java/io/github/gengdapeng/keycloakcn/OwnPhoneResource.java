package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.cache.CachedUserModel;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import org.keycloak.services.resource.RealmResourceProvider;

@Provider
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public final class OwnPhoneResource implements RealmResourceProvider {
    private final KeycloakSession session;

    public OwnPhoneResource(KeycloakSession session) {
        this.session = session;
    }

    @Override public Object getResource() { return this; }
    @Override public void close() {}

    public record Input(String phone, String challengeId, String captcha, String requestId, String code) {}
    private record Owner(RealmModel realm, AuthResult auth, CnSettings policy, CnSettings settings, String phone) {
        String subject() { return auth.user().getId(); }
        String rateScope() { return "own-phone\n" + realm.getId() + "\n" + subject(); }
        String scope() { return "own-phone\n" + realm.getId() + "\n" + subject() + "\n" + phone; }
    }

    @POST
    @Path("captcha")
    public Response captcha(Input input) {
        Owner owner = authorize(input);
        int captchaTtl;
        int maxPerSource;
        int rateWindowSeconds;
        try {
            captchaTtl = BrowserAuthenticator.captchaTtl(owner.settings());
            maxPerSource = owner.policy().integer("captchaMaxPerSource", 30, 1, 1000);
            rateWindowSeconds = owner.policy().integer("captchaRateWindowSeconds", 60, 1, 3600);
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
        String rateKey = "cn:captcha:rate:" + Crypto.sha256(owner.rateScope());
        var rateDecision = PhoneOtp.forSession(session).reserveRate(rateKey, "captcha_source", maxPerSource, rateWindowSeconds);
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
                    .createExclusive(quotaStore, owner.scope(), captchaTtl);
            return response(200, challenge);
        } catch (IllegalStateException e) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }
    }

    @POST
    @Path("send")
    public Response send(Input input) {
        Owner owner = authorize(input);
        var settings = owner.settings();
        var quotaStore = PhoneOtp.quotaStore(session);
        if (!new LocalCaptchaService(session.singleUseObjects(), quotaStore.clock())
                .consumeExclusive(quotaStore, owner.scope(), input.challengeId(), input.captcha())) {
            return failure(403, "captcha_invalid");
        }
        SmsSender sender;
        int ttl;
        int attempts;
        PhoneOtp.QuotaPolicy quota;
        String phoneAttr = attribute(owner);
        try {
            accounts(owner);
            sender = SmsSenders.create(settings);
            ttl = settings.integer("otpTtlSeconds", 300, 1, 900);
            attempts = settings.integer("maxAttempts", 5, 1, 10);
            quota = PhoneOtp.QuotaPolicy.from(settings);
        } catch (HttpTransport.InvalidEndpointException e) {
            return response(503, Map.of("error", "sms_not_sent", "deliveryStatus", "NOT_SENT"));
        } catch (IllegalArgumentException e) {
            return failure(503, "unavailable");
        }
        String realmId = owner.realm().getId();
        String subject = owner.subject();
        String targetPhone = owner.phone();
        var original = PhoneNumberStore.readShortTx(session, realmId, worker -> {
            var workerRealm = worker.getContext().getRealm();
            var workerAccounts = new PhoneAccounts(worker, workerRealm, phoneAttr);
            var workerStore = workerAccounts.store();
            var snap = workerStore.readForSend(subject);
            if (snap == null || workerAccounts.unavailableTo(workerStore, targetPhone, subject)) {
                return null;
            }
            return snap;
        });
        if (original == null) return failure(409, "phone_unavailable");
        var otp = PhoneOtp.forSession(session);
        String source = session.getContext().getConnection() == null
                ? null : session.getContext().getConnection().getRemoteAddr();
        var decision = otp.reserveQuota(realmId, targetPhone, source, quota);
        if (decision instanceof PhoneOtp.QuotaResult.Denied denied) {
            return response(429, Map.of("error", "send_cooldown", "limitScope", denied.limitScope(),
                    "retryAfterSeconds", denied.retryAfterSeconds()));
        }
        if (decision instanceof PhoneOtp.QuotaResult.Contended) {
            return response(503, Map.of("error", "unavailable", "deliveryStatus", "NOT_SENT"));
        }
        var reservation = ((PhoneOtp.QuotaResult.Admitted) decision).reservation();
        String id = Crypto.randomHex(16);
        String code = PhoneOtp.code();
        var state = otp.create(id, targetPhone, code, ttl, attempts);
        String targetOtpKey = otpKey(owner, id);
        String origPhone = original.phone();
        String origRev = original.revision();

        // Release any outer request JDBC connection lazily acquired by bearer auth / UserProfile before blocking HTTP.
        PhoneNumberStore.releaseRequestTransaction(session);

        try {
            SyncSmsDispatcher.send(sender, new SmsSender.Message(id, targetPhone, code, "own-phone", ttl));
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
        data.put("attribute", phoneAttr);
        data.put("originalPhone", origPhone);
        data.put("originalRev", origRev);
        ActionTicketStore.writeImmediate(session, objects -> objects.put(targetOtpKey, ttl, data));
        return response(200, Map.of("requestId", id, "expiresIn", ttl));
    }

    @POST
    @Path("confirm")
    public Response confirm(Input input) {
        Owner owner = authorize(input);
        if (input.requestId() == null || !input.requestId().matches("[a-f0-9]{32}")) return failure(403, "proof_invalid");
        var cache = session.singleUseObjects();
        String key = otpKey(owner, input.requestId());
        var data = cache.get(key);
        if (data == null) return failure(403, "proof_invalid");
        var otp = PhoneOtp.forSession(session);
        if (otp.verify(PhoneOtp.decode(data), owner.phone(), input.code()) != PhoneOtp.Result.SUCCESS) {
            return failure(403, "proof_invalid");
        }
        cache.remove(key);
        var accounts = accounts(owner);
        if (!attribute(owner).equals(data.get("attribute"))) return failure(409, "phone_unavailable");
        var store = accounts.store();
        var current = store.lockForConfirm(owner.subject(), owner.phone());
        if (current == null || !current.matches(data.get("originalPhone"), data.get("originalRev"))
                || accounts.unavailableTo(store, owner.phone(), owner.subject())) return failure(409, "phone_unavailable");
        try {
            var user = owner.auth().user();
            if (user instanceof CachedUserModel cached) user = cached.getDelegateForUpdate();
            accounts.update(user, owner.phone());
            user.setSingleAttribute(PhoneNumberStore.REVISION, Crypto.randomHex(16));
            store.flush();
            return Response.noContent().header("Cache-Control", "no-store").build();
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            throw e;
        }
    }

    private Owner authorize(Input input) {
        var realm = session.getContext().getRealm();
        if (realm == null || !realm.isEnabled()) throw new WebApplicationException(failure(403, "realm_unavailable"));
        var policy = new CnSettings("own_phone", Map.of(), realm);
        String audience = policy.get("audience", "cn-own-phone");
        AuthResult auth;
        try {
            auth = new AppAuthManager.BearerTokenAuthenticator(session).setAudience(audience).authenticate();
        } catch (WebApplicationException e) {
            throw unauthorized();
        }
        if (auth == null) throw unauthorized();
        if (auth.client() == null || !auth.client().isEnabled() || auth.user().isServiceAccount()
                || !auth.user().getId().equals(auth.token().getSubject())
                || !auth.client().getClientId().equals(auth.token().getIssuedFor())
                || Arrays.stream(policy.get("clients", "").split(",")).map(String::strip)
                        .noneMatch(auth.client().getClientId()::equals)) {
            throw new WebApplicationException(failure(403, "client_forbidden"));
        }
        String phone = input == null ? null : PhoneOtp.normalize(input.phone());
        if (phone == null) throw new WebApplicationException(failure(400, "phone_invalid"));
        return new Owner(realm, auth, policy, new CnSettings("sms", Map.of(), realm), phone);
    }

    private static WebApplicationException unauthorized() {
        return new WebApplicationException(Response.status(401).entity(Map.of("error", "token_required"))
                .header("WWW-Authenticate", "Bearer").header("Cache-Control", "no-store")
                .type(MediaType.APPLICATION_JSON).build());
    }

    private PhoneAccounts accounts(Owner owner) {
        try {
            var accounts = new PhoneAccounts(session, owner.realm(), attribute(owner));
            accounts.requireProtectedRevision();
            return accounts;
        } catch (IllegalArgumentException e) {
            throw new WebApplicationException(failure(503, "unavailable"));
        }
    }

    private String attribute(Owner owner) {
        return owner.settings().get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE);
    }

    private static String otpKey(Owner owner, String id) {
        return "cn:own-phone:" + Crypto.sha256(owner.scope() + "\n" + id);
    }

    private static Response response(int status, Object payload) {
        return Response.status(status).entity(payload).type(MediaType.APPLICATION_JSON)
                .header("Cache-Control", "no-store").build();
    }

    private static Response failure(int status, String error) {
        return response(status, Map.of("error", error));
    }

    public static final class Factory extends CnResourceFactory {
        @Override public String getId() { return "cn-own-phone"; }
        @Override public RealmResourceProvider create(KeycloakSession session) { return new OwnPhoneResource(session); }
    }
}
