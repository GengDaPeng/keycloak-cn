package io.github.gengdapeng.keycloakcn;

import jakarta.ws.rs.core.MultivaluedMap;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.storage.StorageId;

public final class PhoneOtpAuthenticator extends BrowserAuthenticator {
    private static final org.jboss.logging.Logger LOG = org.jboss.logging.Logger.getLogger(PhoneOtpAuthenticator.class);
    private static final String NOTE = "cn.otp";
    private static final String CONSENT_PREFIX = "cn.consent.";
    private static final String CONSENT_CHALLENGED = "__CONSENT_CHALLENGED__";

    private record Issued(PhoneOtp.State state, String owner) {}

    private record PendingConsent(String registrationRef, String phone, String otpId,
                                  String termsVersion, String termsTitle, String termsText,
                                  String privacyVersion, String privacyTitle, String privacyText) {}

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
                property("requireConsent", "Require external platform consent before registration (true/false)", STRING),
                property("consentEndpoint", "Platform registration consent endpoint", STRING),
                property("consentSecret", "Platform registration consent HMAC secret", SECRET),
                property("sendCooldownSeconds", "Send cooldown (seconds)", STRING),
                property("otpTtlSeconds", "SMS code lifetime (seconds)", STRING),
                property("maxSendsPerPhoneHour", "Maximum send requests per phone per hour", STRING),
                property("maxSendsPerPhoneDay", "Maximum send requests per phone per day", STRING),
                property("maxSendsPerIp", "Maximum send requests per source IP", STRING),
                property("ipWindowSeconds", "Source IP rolling window (seconds)", STRING),
                property("maxSendsPerIpDay", "Maximum send requests per source IP per day", STRING),
                property("maxAttempts", "Maximum verification attempts", STRING),
                property("provider", "SMS provider (aliyun/tencent/webhook)", STRING),
                property("endpoint", "SMS provider endpoint", STRING),
                property("region", "Tencent SMS region (default ap-guangzhou)", STRING),
                property("secretId", "Tencent SecretId", SECRET),
                property("tencentSecretKey", "Tencent SecretKey", SECRET),
                property("secretKey", "Tencent SecretKey (alternate key)", SECRET),
                property("sdkAppId", "Tencent SmsSdkAppId", STRING),
                property("templateId", "Tencent template ID", STRING),
                property("accessKeyId", "Aliyun AccessKey ID", SECRET),
                property("aliyunAccessKeySecret", "Aliyun AccessKey secret", SECRET),
                property("accessKeySecret", "Aliyun AccessKey secret (alternate key)", SECRET),
                property("signName", "SMS signature name", STRING),
                property("templateCode", "Aliyun template code", STRING),
                property("webhookSecret", "Webhook HMAC secret", SECRET)));
        return List.copyOf(properties);
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        show(context, initialPage(context));
    }

    static SmsPage initialPage(AuthenticationFlowContext context) {
        var settings = settings(context);
        String fixedPhone = fixedUserPhone(context, settings);
        if (fixedPhone != null) {
            return new SmsPage(PhoneAccounts.maskPhone(fixedPhone), null, false, false);
        }
        var issued = load(context);
        return new SmsPage(issued == null ? "" : issued.state().phone(), null, false, false);
    }

    static String fixedUserPhone(AuthenticationFlowContext context, CnSettings settings) {
        var user = context.getUser();
        if (user == null) return null;
        return PhoneAccounts.verifiedPhone(user, settings.get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE));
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
        String intent = form.getFirst("intent");
        if ("consent_decline".equals(intent) && context.getUser() == null) {
            clearPendingConsent(context);
            context.getAuthenticationSession().removeAuthNote(NOTE);
            htmlChallenge.accept(new SmsPage("", "cnRegistrationDeclined", false, false));
            return;
        }
        if ("consent_accept".equals(intent) && context.getUser() == null) {
            acceptExternalConsent(context, settings, form, htmlChallenge);
            return;
        }

        String fixedPhone = fixedUserPhone(context, settings);
        String phone = fixedPhone != null ? fixedPhone : PhoneOtp.normalize(form.getFirst("phone"));
        String displayPhone = fixedPhone != null ? PhoneAccounts.maskPhone(fixedPhone) : (phone == null ? "" : phone);
        boolean confirmed = fixedPhone == null && "true".equals(form.getFirst("confirmRegistration"));
        Consumer<SmsPage> redisplay = CaptchaActionResponse.requested(context, intent)
                ? page -> page.response(context).challenge(context) : htmlChallenge;
        if ("refresh".equals(intent)) {
            clearPendingConsent(context);
            redisplay.accept(new SmsPage(displayPhone, null, false, confirmed));
            return;
        }
        if (phone == null) {
            redisplay.accept(new SmsPage("", "cnPhoneInvalid", false, confirmed));
            return;
        }

        try {
            var accounts = new PhoneAccounts(context.getSession(), context.getRealm(),
                    settings.get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE));
            String error = "send".equals(intent)
                    ? send(context, settings, accounts, form, phone, fixedPhone != null)
                    : verify(context, settings, accounts, form, phone, confirmed, fixedPhone != null);
            if (CONSENT_CHALLENGED.equals(error)) {
                return;
            }
            if ("send".equals(intent) || error != null) {
                redisplay.accept(new SmsPage(displayPhone, error, error == null, confirmed));
            }
        } catch (IllegalArgumentException e) {
            redisplay.accept(new SmsPage(displayPhone, "cnSmsUnavailable", false, confirmed));
        }
    }

    private static String send(AuthenticationFlowContext context, CnSettings settings, PhoneAccounts accounts,
                               MultivaluedMap<String, String> form, String phone, boolean fixedUser) {
        clearPendingConsent(context);
        var cache = context.getSession().singleUseObjects();
        if (!new LocalCaptchaService(cache).consume(scope(context), form.getFirst("challengeId"), form.getFirst("captcha"))) {
            return "cnCaptchaInvalid";
        }
        var otp = PhoneOtp.forSession(context.getSession());
        String realmId = context.getRealm().getId();
        var quota = PhoneOtp.QuotaPolicy.from(settings);
        var decision = otp.reserveQuota(realmId, phone, context.getConnection().getRemoteAddr(), quota);
        if (decision instanceof PhoneOtp.QuotaResult.Denied) {
            return "cnSendCooldown";
        }
        if (decision instanceof PhoneOtp.QuotaResult.Contended) {
            return "cnSmsUnavailable";
        }

        var reservation = ((PhoneOtp.QuotaResult.Admitted) decision).reservation();
        long cooldownUntil = Instant.now().getEpochSecond() + quota.cooldownSeconds();
        String reason;
        String owner;
        if (fixedUser) {
            var current = context.getUser();
            reason = current != null && eligible(context, current) ? null : "account_unavailable";
            owner = current != null ? current.getId() : "";
        } else {
            var users = accounts.lookup(phone);
            reason = PhoneAccounts.deliveryDenial(users, settings.flag("allowRegistration", false));
            if (reason == null && !users.isEmpty() && !eligible(context, users.getFirst())) reason = "account_unavailable";
            owner = users.size() == 1 ? users.getFirst().getId() : "";
        }
        // Retain identical verification and attempt-limit behavior for suppressed deliveries.
        int ttl = settings.integer("otpTtlSeconds", 300, 1, 900);
        String id = Crypto.randomHex(16);
        String code = PhoneOtp.code();
        var state = otp.create(id, phone, code, ttl, settings.integer("maxAttempts", 5, 1, 10));
        if (reason == null) {
            LoginSmsDelivery.schedule(context.getSession(), realmId, configuration(context),
                    new SmsSender.Message(id, phone, code, "login", ttl), state.expiresAt(), reservation);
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
                                 MultivaluedMap<String, String> form, String phone, boolean confirmed, boolean fixedUser) {
        var issued = load(context);
        if (issued == null || !issued.state().phone().equals(phone)) return "cnOtpRequired";
        String owner = issued.owner();
        boolean allowRegistration = !fixedUser && settings.flag("allowRegistration", false);
        boolean externalConsent = allowRegistration && usesExternalConsent(settings);
        boolean registration = !externalConsent && PhoneAccounts.registrationAllowed(allowRegistration, owner, confirmed);
        boolean needsInlineConsent = !externalConsent && owner.isEmpty() && allowRegistration && !confirmed;
        boolean needsExternalConsent = externalConsent && owner.isEmpty();

        var otp = PhoneOtp.forSession(context.getSession());
        boolean delivered = LoginSmsDelivery.accepted(context.getSession(), issued.state().id());
        var result = otp.verify(issued.state(), phone, form.getFirst("otp"),
                delivered && !needsInlineConsent && !needsExternalConsent);
        if (result != PhoneOtp.Result.SUCCESS) {
            return switch (result) {
                case INVALID -> "cnOtpInvalid";
                case LOCKED -> "cnOtpLocked";
                case EXPIRED -> "cnOtpExpired";
                default -> throw new IllegalStateException();
            };
        }
        if (!delivered) return "cnOtpInvalid";
        if (needsInlineConsent) return "cnRegistrationConfirm";
        if (needsExternalConsent) {
            return challengeExternalConsent(context, settings, issued.state(), phone);
        }

        context.getAuthenticationSession().removeAuthNote(NOTE);
        clearPendingConsent(context);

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
            if (fixedUser && (context.getUser() == null || !context.getUser().getId().equals(user.getId()))) {
                return "cnPhoneUnavailable";
            }
            if (StorageId.isLocalStorage(owner) && user.getFederationLink() == null
                    && !accounts.store().verifiedLoginOwner(owner, phone)) return "cnPhoneUnavailable";
        }
        CnLoginAuthenticator.markFreshAuth(context, user, "sms");
        context.setUser(user);
        context.success();
        return null;
    }

    private static String challengeExternalConsent(AuthenticationFlowContext context, CnSettings settings,
                                                   PhoneOtp.State state, String phone) {
        WebRegistrationConsentClient.Policies policies;
        try {
            policies = WebRegistrationConsentClient.from(settings).fetchPolicies();
        } catch (IOException | IllegalArgumentException e) {
            LOG.warn("Failed to fetch platform registration consent policies");
            return "cnConsentUnavailable";
        }
        var existing = loadPendingConsent(context);
        String ref = existing != null && Objects.equals(existing.otpId(), state.id()) && Objects.equals(existing.phone(), phone)
                ? existing.registrationRef()
                : "reg_" + Crypto.randomHex(16);
        var pending = new PendingConsent(ref, phone, state.id(),
                policies.termsVersion(), policies.termsTitle(), policies.termsText(),
                policies.privacyVersion(), policies.privacyTitle(), policies.privacyText());
        savePendingConsent(context, pending);
        showConsentForm(context, pending, null, null);
        return CONSENT_CHALLENGED;
    }

    private static void acceptExternalConsent(AuthenticationFlowContext context, CnSettings settings,
                                              MultivaluedMap<String, String> form, Consumer<SmsPage> htmlChallenge) {
        var pending = loadPendingConsent(context);
        var issued = load(context);
        if (pending == null || issued == null || !Objects.equals(pending.otpId(), issued.state().id())
                || !Objects.equals(pending.phone(), issued.state().phone()) || !issued.owner().isEmpty()) {
            clearPendingConsent(context);
            context.getAuthenticationSession().removeAuthNote(NOTE);
            htmlChallenge.accept(new SmsPage("", "cnOtpExpired", false, false));
            return;
        }
        long remaining = issued.state().expiresAt() - Instant.now().getEpochSecond();
        var cache = context.getSession().singleUseObjects();
        String usedKey = "cn:otp:" + issued.state().id() + ":used";
        if (remaining <= 0 || cache.contains(usedKey) || !LoginSmsDelivery.accepted(context.getSession(), issued.state().id())) {
            clearPendingConsent(context);
            context.getAuthenticationSession().removeAuthNote(NOTE);
            htmlChallenge.accept(new SmsPage(pending.phone(), "cnOtpExpired", false, false));
            return;
        }
        if (!"true".equals(form.getFirst("consentAgreed"))
                || !Objects.equals(pending.registrationRef(), form.getFirst("registrationRef"))
                || !Objects.equals(pending.termsVersion(), form.getFirst("termsVersion"))
                || !Objects.equals(pending.privacyVersion(), form.getFirst("privacyVersion"))) {
            showConsentForm(context, pending, "consentAgreed", "cnConsentRequired");
            return;
        }

        WebRegistrationConsentClient client;
        PhoneAccounts accounts;
        try {
            if (!settings.flag("allowRegistration", false) || !usesExternalConsent(settings)) {
                clearPendingConsent(context);
                htmlChallenge.accept(new SmsPage(pending.phone(), "cnPhoneUnavailable", false, false));
                return;
            }
            accounts = new PhoneAccounts(context.getSession(), context.getRealm(),
                    settings.get("phoneAttribute", PhoneAccounts.DEFAULT_ATTRIBUTE));
            client = WebRegistrationConsentClient.from(settings);
            client.accept(pending.registrationRef(), pending.phone(), context.getRealm().getName(),
                    pending.termsVersion(), pending.privacyVersion(), issued.state().expiresAt() * 1000L);
        } catch (IOException | IllegalArgumentException e) {
            LOG.warn("Platform registration consent acceptance failed; refusing to create account");
            showConsentForm(context, pending, null, "cnConsentUnavailable");
            return;
        }

        var store = accounts.store();
        try {
            store.lockNumber(pending.phone());
            if (accounts.unavailableTo(store, pending.phone(), null)) {
                context.getSession().getTransactionManager().setRollbackOnly();
                clearPendingConsent(context);
                context.getAuthenticationSession().removeAuthNote(NOTE);
                htmlChallenge.accept(new SmsPage(pending.phone(), "cnPhoneUnavailable", false, false));
                return;
            }
            store.lockRegistrationRef(pending.registrationRef());
            if (context.getSession().users().getUserByUsername(context.getRealm(), pending.registrationRef()) != null) {
                context.getSession().getTransactionManager().setRollbackOnly();
                clearPendingConsent(context);
                context.getAuthenticationSession().removeAuthNote(NOTE);
                htmlChallenge.accept(new SmsPage(pending.phone(), "cnPhoneUnavailable", false, false));
                return;
            }
            if (!cache.putIfAbsent(usedKey, remaining + 1)) {
                context.getSession().getTransactionManager().setRollbackOnly();
                clearPendingConsent(context);
                context.getAuthenticationSession().removeAuthNote(NOTE);
                htmlChallenge.accept(new SmsPage(pending.phone(), "cnOtpLocked", false, false));
                return;
            }
            UserModel user = accounts.register(pending.phone(), pending.registrationRef());
            store.flush();
            clearPendingConsent(context);
            context.getAuthenticationSession().removeAuthNote(NOTE);
            client.scheduleLinkedNotification(context.getSession(), pending.registrationRef(), pending.phone(),
                    context.getRealm().getName(), user.getId());
            CnLoginAuthenticator.markFreshAuth(context, user, "sms");
            context.setUser(user);
            context.success();
        } catch (RuntimeException e) {
            context.getSession().getTransactionManager().setRollbackOnly();
            throw e;
        }
    }

    private static void showConsentForm(AuthenticationFlowContext context, PendingConsent pending,
                                        String errorField, String errorKey) {
        var form = context.form();
        form.setAttribute("cnConsentPhoneMasked", PhoneAccounts.maskPhone(pending.phone()))
                .setAttribute("cnRegistrationRef", pending.registrationRef())
                .setAttribute("cnTermsVersion", pending.termsVersion())
                .setAttribute("cnTermsTitle", pending.termsTitle())
                .setAttribute("cnTermsText", pending.termsText())
                .setAttribute("cnPrivacyVersion", pending.privacyVersion())
                .setAttribute("cnPrivacyTitle", pending.privacyTitle())
                .setAttribute("cnPrivacyText", pending.privacyText());
        if (errorField != null && errorKey != null) form.addError(new FormMessage(errorField, errorKey));
        else if (errorKey != null) form.setError(errorKey);
        context.challenge(form.createForm("cn-phone-consent.ftl"));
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
            var settings = settings(context);
            var captcha = newCaptcha(context, captchaTtl(settings));
            String fixedPhone = fixedUserPhone(context, settings);
            String until = context.getAuthenticationSession().getAuthNote(NOTE + ".cooldownUntil");
            var issued = load(context);
            String comparePhone = fixedPhone != null ? fixedPhone : phone;
            long remaining = until != null && issued != null && issued.state().phone().equals(comparePhone)
                    ? Math.max(0, Long.parseLong(until) - Instant.now().getEpochSecond()) : 0;
            String displayPhone = fixedPhone != null ? PhoneAccounts.maskPhone(fixedPhone) : (phone == null ? "" : phone);
            return new CaptchaActionResponse(captcha.challengeId(), captcha.image(), displayPhone, remaining,
                    error != null ? "error" : sent ? "sent" : "ok", sent ? "cnOtpSent" : error, errorField());
        }

        void apply(AuthenticationFlowContext context, LoginFormsProvider form) {
            var settings = settings(context);
            var data = response(context);
            String fixedPhone = fixedUserPhone(context, settings);
            boolean externalConsent = usesExternalConsent(settings);
            form.setAttribute("cnCooldownSeconds", data.cooldownSeconds())
                    .setAttribute("cnChallengeId", data.challengeId())
                    .setAttribute("cnCaptchaImage", data.captchaImage())
                    .setAttribute("cnPhone", data.phone())
                    .setAttribute("cnFixedPhoneMasked", fixedPhone != null ? PhoneAccounts.maskPhone(fixedPhone) : "")
                    .setAttribute("cnExternalConsent", externalConsent)
                    .setAttribute("cnAllowRegistration", fixedPhone == null && settings.flag("allowRegistration", false))
                    .setAttribute("cnConfirmRegistration", confirmed);
            if (data.field() != null) form.addError(new FormMessage(data.field(), error));
            else if (error != null) form.setError(error);
            else if (sent) form.setSuccess("cnOtpSent");
        }
    }

    static boolean usesExternalConsent(CnSettings settings) {
        return settings.flag("requireConsent", false) || WebRegistrationConsentClient.configured(settings);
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

    private static void savePendingConsent(AuthenticationFlowContext context, PendingConsent pending) {
        var auth = context.getAuthenticationSession();
        auth.setAuthNote(CONSENT_PREFIX + "ref", pending.registrationRef());
        auth.setAuthNote(CONSENT_PREFIX + "phone", pending.phone());
        auth.setAuthNote(CONSENT_PREFIX + "otpId", pending.otpId());
        auth.setAuthNote(CONSENT_PREFIX + "termsVersion", pending.termsVersion());
        auth.setAuthNote(CONSENT_PREFIX + "termsTitle", pending.termsTitle());
        auth.setAuthNote(CONSENT_PREFIX + "termsText", pending.termsText());
        auth.setAuthNote(CONSENT_PREFIX + "privacyVersion", pending.privacyVersion());
        auth.setAuthNote(CONSENT_PREFIX + "privacyTitle", pending.privacyTitle());
        auth.setAuthNote(CONSENT_PREFIX + "privacyText", pending.privacyText());
    }

    private static PendingConsent loadPendingConsent(AuthenticationFlowContext context) {
        var auth = context.getAuthenticationSession();
        String ref = auth.getAuthNote(CONSENT_PREFIX + "ref");
        String phone = auth.getAuthNote(CONSENT_PREFIX + "phone");
        String otpId = auth.getAuthNote(CONSENT_PREFIX + "otpId");
        String termsVersion = auth.getAuthNote(CONSENT_PREFIX + "termsVersion");
        String termsTitle = auth.getAuthNote(CONSENT_PREFIX + "termsTitle");
        String termsText = auth.getAuthNote(CONSENT_PREFIX + "termsText");
        String privacyVersion = auth.getAuthNote(CONSENT_PREFIX + "privacyVersion");
        String privacyTitle = auth.getAuthNote(CONSENT_PREFIX + "privacyTitle");
        String privacyText = auth.getAuthNote(CONSENT_PREFIX + "privacyText");
        if (ref == null || phone == null || otpId == null || termsVersion == null || termsTitle == null
                || termsText == null || privacyVersion == null || privacyTitle == null || privacyText == null) {
            return null;
        }
        return new PendingConsent(ref, phone, otpId, termsVersion, termsTitle, termsText,
                privacyVersion, privacyTitle, privacyText);
    }

    private static void clearPendingConsent(AuthenticationFlowContext context) {
        var auth = context.getAuthenticationSession();
        for (String field : List.of("ref", "phone", "otpId", "termsVersion", "termsTitle", "termsText",
                "privacyVersion", "privacyTitle", "privacyText")) {
            auth.removeAuthNote(CONSENT_PREFIX + field);
        }
    }
}
