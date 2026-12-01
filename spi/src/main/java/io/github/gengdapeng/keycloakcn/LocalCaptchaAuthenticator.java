package io.github.gengdapeng.keycloakcn;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.utils.FormMessage;

public final class LocalCaptchaAuthenticator extends BrowserAuthenticator {
    private static final String ID = "cn-local-captcha";
    @Override public String getId() { return ID; }
    @Override public String getDisplayType() { return "CN Offline CAPTCHA"; }
    @Override public String getHelpText() { return "Verifies a single-use local image challenge."; }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        show(context, null, false);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        var form = context.getHttpRequest().getDecodedFormParameters();
        boolean refresh = "refresh".equals(form.getFirst("intent"));
        if (!refresh
                && new LocalCaptchaService(context.getSession().singleUseObjects()).consume(
                scope(context), form.getFirst("challengeId"), form.getFirst("captcha"))) {
            context.success();
            return;
        }
        show(context, refresh ? null : "cnCaptchaInvalid", refresh && CaptchaActionResponse.requested(context, "refresh"));
    }

    private void show(AuthenticationFlowContext context, String error, boolean json) {
        var settings = new CnSettings("sms", configuration(context), context.getRealm());
        var captcha = newCaptcha(context, captchaTtl(settings));
        if (json) {
            new CaptchaActionResponse(captcha.challengeId(), captcha.image(), "", 0, "ok", null, null).challenge(context);
            return;
        }
        var form = context.form().setAttribute("cnChallengeId", captcha.challengeId())
                .setAttribute("cnCaptchaImage", captcha.image());
        if (error != null) form.addError(new FormMessage("captcha", error));
        context.challenge(form.createForm("cn-local-captcha.ftl"));
    }
}
