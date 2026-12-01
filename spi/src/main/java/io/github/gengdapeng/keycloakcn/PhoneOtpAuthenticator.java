package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.core.MultivaluedMap;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.storage.StorageId;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;

public final class PhoneOtpAuthenticator extends BrowserAuthenticator {
    private static final org.jboss.logging.Logger LOG = org.jboss.logging.Logger.getLogger(PhoneOtpAuthenticator.class);
    private static final String NOTE = "cn.otp";
    private record Issued(PhoneOtp.State state, String owner) {}
    private static final String STRING = ProviderConfigProperty.STRING_TYPE;
    private static final String SECRET = ProviderConfigProperty.PASSWORD;
    @Override public String getId() { return "cn-phone-otp"; }
    @Override public String getDisplayType() { return "CN Phone SMS Login"; }
    @Override public String getHelpText() { return "Authenticates a mainland China number with a CAPTCHA and SMS code."; }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        var properties = new ArrayList<>(super.getConfigProperties());
        properties.addAll(List.of(
                property("phoneAttribute", "Phone user attribute", STRING),
                property("allowRegistration", "Allow registration (true/false)", STRING),
                property("sendCooldownSeconds", "Send cooldown (seconds)", STRING),
                property("otpTtlSeconds", "SMS code lifetime (seconds)", STRING),
                property("maxSendsPerIp", "Maximum send requests per source IP", STRING),
                property("ipWindowSeconds", "Source IP rolling window (seconds)", STRING),
                property("maxAttempts", "Maximum verification attempts", STRING),
                property("provider", "SMS provider (aliyun/webhook)", STRING),
                property("endpoint", "SMS provider endpoint", STRING),
                property("accessKeyId", "Aliyun AccessKey ID", SECRET),
                property("aliyunAccessKeySecret", "Aliyun AccessKey secret", SECRET),
                property("accessKeySecret", "Aliyun AccessKey secret (alternate key)", SECRET),
                property("signName", "Aliyun signature name", STRING),
                property("templateCode", "Aliyun template code", STRING),
                property("webhookSecret", "Webhook HMAC secret", SECRET)));
        return List.copyOf(properties);
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        show(context, initialPage(context));
    }

    static SmsPage initialPage(AuthenticationFlowContext context) {
        var issued = load(context);
        return new SmsPage(issued == null ? "" : issued.state().phone(), null, false, false);
    }

    private void show(AuthenticationFlowContext context, SmsPage page) {
        var form = context.form();
        page.apply(context, form);
        context.challenge(form.createForm("cn-phone-login.ftl"));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        handleAction(context, page -> show(context, page));
    }

    static void handleAction(AuthenticationFlowContext context, Consumer<SmsPage> htmlChallenge) {
        var form = context.getHttpRequest().getDecodedFormParameters();
        var settings = settings(context);
        String phone = PhoneOtp.normalize(form.getFirst("phone"));
        boolean confirmed = "true".equals(form.getFirst("confirmRegistration"));
        String intent = form.getFirst("intent");
        Consumer<SmsPage> redisplay = CaptchaActionResponse.requested(context, intent)
                ? page -> page.response(context).challenge(context) : htmlChallenge;
        if ("refresh".equals(intent)) {
            redisplay.accept(new SmsPage(phone, null, false, confirmed));
            return;
        }
        if (phone == null) {
            redisplay.accept(new SmsPage("", "cnPhoneInvalid", false, confirmed));
            return;
        }

        try {
            var accounts = new PhoneAccounts(context.getSession(), context.getRealm(),
                    settings.get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE));
            String error = "send".equals(intent) ? send(context, settings, accounts, form, phone)
                    : verify(context, settings, accounts, form, phone, confirmed);
            if ("send".equals(intent) || error != null) {
                redisplay.accept(new SmsPage(phone, error, error == null, confirmed));
            }
        } catch (IllegalArgumentException e) {
            redisplay.accept(new SmsPage(phone, "cnSmsUnavailable", false, confirmed));
        }
    }

    private static String send(AuthenticationFlowContext context, CnSettings settings, PhoneAccounts accounts,
                        MultivaluedMap<String, String> form, String phone) {
        var cache = context.getSession().singleUseObjects();
        if (!new LocalCaptchaService(cache).consume(scope(context), form.getFirst("challengeId"), form.getFirst("captcha"))) {
            return "cnCaptchaInvalid";
        }
        var otp = new PhoneOtp(cache);
        String realmId = context.getRealm().getId();
        int cooldown = settings.integer("sendCooldownSeconds", 60, 1, 600);
        if (!otp.reserveSource(realmId, context.getConnection().getRemoteAddr(),
                settings.integer("maxSendsPerIp", 10, 1, 100), settings.integer("ipWindowSeconds", 600, 1, 3600))
                || !otp.reserveSend(realmId, phone, cooldown)) {
            return "cnSendCooldown";
        }

        long cooldownUntil = Instant.now().getEpochSecond() + cooldown;
        var users = accounts.lookup(phone);
        String reason = PhoneAccounts.deliveryDenial(users, settings.flag("allowRegistration", false));
        if (reason == null && !users.isEmpty() && !eligible(context, users.getFirst())) reason = "account_unavailable";
        // Retain identical verification and attempt-limit behavior for suppressed deliveries.
        String owner = users.size() == 1 ? users.getFirst().getId() : "";
        int ttl = settings.integer("otpTtlSeconds", 300, 1, 900);
        String id = Crypto.randomHex(16);
        String code = PhoneOtp.code();
        var state = otp.create(id, phone, code, ttl, settings.integer("maxAttempts", 5, 1, 10));
        if (reason == null) {
            LoginSmsDelivery.schedule(context.getSession(), realmId, configuration(context),
                    new SmsSender.Message(id, phone, code, "login", ttl), state.expiresAt());
        } else {
            LOG.debugf("SMS login delivery suppressed: %s", reason);
        }
        var previous = load(context);
        if (previous != null) otp.invalidate(previous.state());
        stateNotes(context, state, owner);
        context.getAuthenticationSession().setAuthNote(NOTE + ".cooldownUntil", Long.toString(cooldownUntil));
        return null;
    }

    private static String verify(AuthenticationFlowContext context, CnSettings settings, PhoneAccounts accounts,
                          MultivaluedMap<String, String> form, String phone, boolean confirmed) {
        var issued = load(context);
        if (issued == null || !issued.state().phone().equals(phone)) return "cnOtpRequired";
        String owner = issued.owner();
        boolean allowRegistration = settings.flag("allowRegistration", false);
        boolean registration = PhoneAccounts.registrationAllowed(allowRegistration, owner, confirmed);
        boolean needsConsent = owner.isEmpty() && allowRegistration && !confirmed;

        var otp = new PhoneOtp(context.getSession().singleUseObjects());
        boolean delivered = LoginSmsDelivery.accepted(context.getSession(), issued.state().id());
        var result = otp.verify(issued.state(), phone, form.getFirst("otp"), delivered && !needsConsent);
        if (result != PhoneOtp.Result.SUCCESS) {
            return switch (result) {
                case INVALID -> "cnOtpInvalid";
                case LOCKED -> "cnOtpLocked";
                case EXPIRED -> "cnOtpExpired";
                default -> throw new IllegalStateException();
            };
        }
        if (!delivered) return "cnOtpInvalid";
        if (needsConsent) return "cnRegistrationConfirm";
        context.getAuthenticationSession().removeAuthNote(NOTE);

        if (registration) {
            // Account creation and self-service binding compete for the same number.
            var store = accounts.store();
            store.lockNumber(phone);
            if (store.occupiedByOther(phone, null)) return "cnPhoneUnavailable";
        }
        var users = accounts.lookup(phone);
        if (users.size() > 1) return "cnPhoneUnavailable";
        UserModel user;
        if (users.isEmpty()) {
            if (!registration) return "cnPhoneUnavailable";
            user = accounts.register(phone);
        } else {
            user = users.getFirst();
            if (!user.getId().equals(owner) || !eligible(context, user)) return "cnPhoneUnavailable";
            if (StorageId.isLocalStorage(owner) && user.getFederationLink() == null
                    && !accounts.store().verifiedLoginOwner(owner, phone)) return "cnPhoneUnavailable";
        }
        context.setUser(user);
        context.success();
        return null;
    }

    private static boolean eligible(AuthenticationFlowContext context, UserModel user) {
        var current = context.getUser();
        return PhoneAccounts.verified(user) && user.isEnabled() && (current == null || current.getId().equals(user.getId()))
                && AuthenticatorUtils.getDisabledByBruteForceEventError(context, user) == null;
    }

    record SmsPage(String phone, String error, boolean sent, boolean confirmed) {
        private String errorField() {
            return switch (error) {
                case "cnPhoneInvalid", "cnPhoneUnavailable" -> "phone";
                case "cnCaptchaInvalid" -> "captcha";
                case "cnOtpRequired", "cnOtpInvalid", "cnOtpLocked", "cnOtpExpired" -> "otp";
                case "cnRegistrationConfirm" -> "confirmRegistration";
                case null, default -> null;
            };
        }

        CaptchaActionResponse response(AuthenticationFlowContext context) {
            var captcha = newCaptcha(context, captchaTtl(settings(context)));
            String until = context.getAuthenticationSession().getAuthNote(NOTE + ".cooldownUntil");
            var issued = load(context);
            long remaining = until != null && issued != null && issued.state().phone().equals(phone)
                    ? Math.max(0, Long.parseLong(until) - Instant.now().getEpochSecond()) : 0;
            return new CaptchaActionResponse(captcha.challengeId(), captcha.image(), phone == null ? "" : phone, remaining,
                    error != null ? "error" : sent ? "sent" : "ok", sent ? "cnOtpSent" : error, errorField());
        }

        void apply(AuthenticationFlowContext context, LoginFormsProvider form) {
            var data = response(context);
            form.setAttribute("cnCooldownSeconds", data.cooldownSeconds())
                    .setAttribute("cnChallengeId", data.challengeId())
                    .setAttribute("cnCaptchaImage", data.captchaImage())
                    .setAttribute("cnPhone", data.phone())
                    .setAttribute("cnAllowRegistration", settings(context).flag("allowRegistration", false))
                    .setAttribute("cnConfirmRegistration", confirmed);
            if (data.field() != null) form.addError(new FormMessage(data.field(), error));
            else if (error != null) form.setError(error);
            else if (sent) form.setSuccess("cnOtpSent");
        }
    }

    static CnSettings settings(AuthenticationFlowContext context) {
        return new CnSettings("sms", configuration(context), context.getRealm());
    }

    private static Issued load(AuthenticationFlowContext context) {
        String note = context.getAuthenticationSession().getAuthNote(NOTE);
        if (note == null) return null;
        String[] fields = note.split(":", 7);
        var state = new PhoneOtp.State(fields[0], fields[1], fields[2], fields[3], Long.parseLong(fields[4]), Integer.parseInt(fields[5]));
        return new Issued(state, fields[6]);
    }

    private static void stateNotes(AuthenticationFlowContext context, PhoneOtp.State state, String owner) {
        String encoded = String.join(":", state.id(), state.phone(), state.salt(), state.hash(),
                Long.toString(state.expiresAt()), Integer.toString(state.maxAttempts()), owner);
        context.getAuthenticationSession().setAuthNote(NOTE, encoded);
    }
}
