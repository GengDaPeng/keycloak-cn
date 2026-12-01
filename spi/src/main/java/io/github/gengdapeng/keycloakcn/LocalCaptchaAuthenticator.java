package io.github.gengdapeng.keycloakcn;

import org.keycloak.authentication.AuthenticationFlowContext;

public final class LocalCaptchaAuthenticator extends BrowserAuthenticator {
    private static final String ID = "cn-local-captcha";
    @Override public String getId() { return ID; }
    @Override public String getDisplayType() { return "CN Offline CAPTCHA"; }
    @Override public String getHelpText() { return "Verifies a single-use local image challenge."; }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        show(context, null);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        var form = context.getHttpRequest().getDecodedFormParameters();
        if (!"refresh".equals(form.getFirst("intent"))
                && new LocalCaptchaService(context.getSession().singleUseObjects()).consume(
                scope(context), form.getFirst("challengeId"), form.getFirst("captcha"))) {
            context.success();
            return;
        }
        show(context, "refresh".equals(form.getFirst("intent")) ? null : "cnCaptchaInvalid");
    }

    private void show(AuthenticationFlowContext context, String error) {
        var settings = new CnSettings("sms", configuration(context), context.getRealm());
        var captcha = newCaptcha(context, captchaTtl(settings));
        var form = context.form().setAttribute("cnChallengeId", captcha.challengeId())
                .setAttribute("cnCaptchaImage", captcha.image());
        if (error != null) form.setError(error);
        context.challenge(form.createForm("cn-local-captcha.ftl"));
    }
}
