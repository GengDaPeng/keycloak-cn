package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.keycloak.util.JsonSerialization;

/**
 * Pure Java 21 Tencent Cloud SMS V3 (2021-01-11 SendSms) sender using TC3-HMAC-SHA256 signing.
 * Avoids heavy third-party cloud SDK dependencies while mapping transport and business errors
 * strictly to NOT_SENT vs UNKNOWN delivery outcomes.
 */
public final class TencentSmsSender implements SmsSender {
    static final String DEFAULT_ENDPOINT = "https://sms.tencentcloudapi.com/";
    static final String DEFAULT_REGION = "ap-guangzhou";
    private static final String ALGORITHM = "TC3-HMAC-SHA256";
    private static final String SERVICE = "sms";
    private static final String ACTION = "SendSms";
    private static final String VERSION = "2021-01-11";
    private static final String CONTENT_TYPE = "application/json; charset=utf-8";
    private static final DateTimeFormatter UTC_DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd", Locale.ROOT)
            .withZone(ZoneOffset.UTC);

    /**
     * Documented Tencent Cloud SMS (2021-01-11 SendSms) pre-dispatch rejection codes where no SMS was sent.
     * Unrecognized or ambiguous codes default conservatively to UNKNOWN so quota/bindings are retained.
     */
    private static final List<String> CONFIRMED_NOT_SENT_PREFIXES = List.of(
            "AuthFailure.",
            "InvalidAction.",
            "InvalidParameter.",
            "InvalidParameterValue.",
            "LimitExceeded.",
            "MissingParameter.",
            "RequestLimitExceeded.",
            "ResourceNotFound.",
            "ResourceUnavailable.",
            "UnauthorizedOperation.",
            "UnsupportedOperation.");

    private static final Set<String> CONFIRMED_NOT_SENT_EXACT = Set.of(
            "AuthFailure",
            "InvalidAction",
            "InvalidParameter",
            "InvalidParameterValue",
            "LimitExceeded",
            "MissingParameter",
            "RequestLimitExceeded",
            "ResourceNotFound",
            "ResourceUnavailable",
            "UnauthorizedOperation",
            "UnsupportedOperation",
            "UnsupportedProtocol",
            "UnsupportedRegion",
            "FailedOperation.ContainSensitiveWord",
            "FailedOperation.FailResolvePacket",
            "FailedOperation.ForbidAddMarketingTemplates",
            "FailedOperation.InsufficientBalanceInSmsPackage",
            "FailedOperation.InsufficientPrivilege",
            "FailedOperation.JsonParseFail",
            "FailedOperation.MarketingSendTimeConstraint",
            "FailedOperation.MissingSignature",
            "FailedOperation.MissingSignatureList",
            "FailedOperation.MissingSignatureToModify",
            "FailedOperation.MissingTemplateList",
            "FailedOperation.MissingTemplateToModify",
            "FailedOperation.NotEnterpriseCertification",
            "FailedOperation.ParametersOtherError",
            "FailedOperation.PhoneNumberInBlacklist",
            "FailedOperation.PhoneNumberOnBlacklist",
            "FailedOperation.SignatureIncorrectOrUnapproved",
            "FailedOperation.TemplateIncorrectOrUnapproved",
            "FailedOperation.TemplateParamSetNotMatchApprovedTemplate",
            "FailedOperation.TemplateUnapprovedOrNotExist",
            "InternalError.JsonParseFail",
            "InternalError.MissingParameters",
            "InternalError.RequestTimeException",
            "InternalError.RestApiInterfaceNotExist",
            "InternalError.SigFieldMissing",
            "InternalError.SigVerificationFail");

    private final URI endpoint;
    private final String region;
    private final String secretId;
    private final String secretKey;
    private final String smsSdkAppId;
    private final String signName;
    private final String templateId;

    public TencentSmsSender(URI endpoint, String region, String secretId, String secretKey,
                            String smsSdkAppId, String signName, String templateId) {
        URI validated = HttpTransport.endpoint(endpoint, Boolean.parseBoolean(System.getenv("KC_CN_ALLOW_INSECURE_HTTP")));
        if (validated.getRawQuery() != null || validated.getRawFragment() != null) {
            throw new HttpTransport.InvalidEndpointException("Endpoint must omit query and fragment");
        }
        this.endpoint = validated.getRawPath().isEmpty() ? validated.resolve("/") : validated;
        this.region = requireNonBlank(region, "region");
        this.secretId = requireNonBlank(secretId, "secretId");
        this.secretKey = requireNonBlank(secretKey, "secretKey");
        this.smsSdkAppId = requireNonBlank(smsSdkAppId, "sdkAppId");
        this.signName = requireNonBlank(signName, "signName");
        this.templateId = requireNonBlank(templateId, "templateId");
    }

    @Override
    public void send(Message message) throws IOException {
        long timestamp = Instant.now().getEpochSecond();
        String e164Phone = message.phone().startsWith("+") ? message.phone() : "+86" + message.phone();
        var bodyMap = new LinkedHashMap<String, Object>();
        bodyMap.put("PhoneNumberSet", List.of(e164Phone));
        bodyMap.put("SmsSdkAppId", smsSdkAppId);
        bodyMap.put("SignName", signName);
        bodyMap.put("TemplateId", templateId);
        bodyMap.put("TemplateParamSet", List.of(message.code()));
        String payload = JsonSerialization.writeValueAsString(bodyMap);

        String authHeader = authorization(SERVICE, ACTION, endpoint, timestamp, CONTENT_TYPE, payload, secretId, secretKey);
        var request = HttpTransport.request(endpoint)
                .header("Content-Type", CONTENT_TYPE)
                .header("X-TC-Action", ACTION)
                .header("X-TC-Version", VERSION)
                .header("X-TC-Timestamp", Long.toString(timestamp))
                .header("X-TC-Region", region)
                .header("Authorization", authHeader)
                .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                .build();

        JsonNode root = HttpTransport.json(request);
        JsonNode response = root.path("Response");
        String errorCode = response.path("Error").path("Code").textValue();
        if (errorCode != null && !errorCode.isBlank()) {
            var outcome = isConfirmedNotSent(errorCode)
                    ? SmsDeliveryException.Outcome.NOT_SENT
                    : SmsDeliveryException.Outcome.UNKNOWN;
            throw new SmsDeliveryException(outcome, "Tencent SMS rejected request: " + errorCode);
        }
        JsonNode statusSet = response.path("SendStatusSet");
        if (!statusSet.isArray() || statusSet.isEmpty()) {
            throw new SmsDeliveryException(SmsDeliveryException.Outcome.UNKNOWN,
                    "Tencent SMS returned missing SendStatusSet");
        }
        String statusCode = statusSet.get(0).path("Code").textValue();
        if ("Ok".equals(statusCode)) {
            return;
        }
        if (statusCode != null && !statusCode.isBlank()) {
            var outcome = isConfirmedNotSent(statusCode)
                    ? SmsDeliveryException.Outcome.NOT_SENT
                    : SmsDeliveryException.Outcome.UNKNOWN;
            throw new SmsDeliveryException(outcome, "Tencent SMS delivery failed: " + statusCode);
        }
        throw new SmsDeliveryException(SmsDeliveryException.Outcome.UNKNOWN,
                "Tencent SMS returned an ambiguous delivery status");
    }

    static boolean isConfirmedNotSent(String code) {
        if (code == null || code.isBlank()) return false;
        if (CONFIRMED_NOT_SENT_EXACT.contains(code)) return true;
        for (String prefix : CONFIRMED_NOT_SENT_PREFIXES) {
            if (code.startsWith(prefix)) return true;
        }
        return false;
    }

    static String authorization(String service, String action, URI endpoint, long timestamp,
                                String contentType, String payload, String secretId, String secretKey) {
        String date = UTC_DATE.format(Instant.ofEpochSecond(timestamp));
        String credentialScope = date + "/" + service + "/tc3_request";
        String canonicalUri = endpoint.getRawPath() == null || endpoint.getRawPath().isEmpty()
                ? "/" : endpoint.getRawPath();
        String canonicalQuery = endpoint.getRawQuery() == null ? "" : endpoint.getRawQuery();
        String canonicalHeaders = "content-type:" + contentType.strip().toLowerCase(Locale.ROOT) + "\n"
                + "host:" + AliyunSmsSender.hostHeader(endpoint).toLowerCase(Locale.ROOT) + "\n"
                + "x-tc-action:" + action.strip().toLowerCase(Locale.ROOT) + "\n";
        String signedHeaders = "content-type;host;x-tc-action";
        String hashedPayload = Crypto.sha256(payload);
        String canonicalRequest = "POST\n"
                + canonicalUri + "\n"
                + canonicalQuery + "\n"
                + canonicalHeaders + "\n"
                + signedHeaders + "\n"
                + hashedPayload;
        String stringToSign = ALGORITHM + "\n"
                + timestamp + "\n"
                + credentialScope + "\n"
                + Crypto.sha256(canonicalRequest);

        byte[] secretDate = Crypto.hmacBytes(("TC3" + secretKey).getBytes(StandardCharsets.UTF_8), date);
        byte[] secretService = Crypto.hmacBytes(secretDate, service);
        byte[] secretSigning = Crypto.hmacBytes(secretService, "tc3_request");
        String signature = HexFormat.of().formatHex(Crypto.hmacBytes(secretSigning, stringToSign));

        return ALGORITHM + " Credential=" + secretId + "/" + credentialScope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
    }

    private static String requireNonBlank(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Missing configuration: " + name);
        }
        return value.strip();
    }
}
