package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.annotation.JsonInclude;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;

@JsonInclude(JsonInclude.Include.ALWAYS)
public record CaptchaActionResponse(String challengeId, String captchaImage, String phone, long cooldownSeconds,
                                    String status, String messageKey, String field) {
    static boolean requested(AuthenticationFlowContext context, String intent) {
        if (!"refresh".equals(intent) && !"send".equals(intent)) return false;
        var headers = context.getHttpRequest().getHttpHeaders();
        String accept = headers.getHeaderString(HttpHeaders.ACCEPT);
        return accept != null && accept.toLowerCase(java.util.Locale.ROOT).contains(MediaType.APPLICATION_JSON)
                && "fetch".equals(headers.getHeaderString("X-Requested-With"));
    }

    void challenge(AuthenticationFlowContext context) {
        // Keycloak consumes active_code while validating the POST. Return the next native form action.
        var nextAction = context.getActionUrl(context.generateAccessCode());
        context.challenge(Response.ok(this, MediaType.APPLICATION_JSON_TYPE)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").header("X-Login-Action", nextAction).build());
    }
}
