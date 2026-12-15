package io.github.gengdapeng.keycloakcn;

import java.net.URI;
import java.util.ServiceLoader;

final class SmsSenders {
    static SmsSender create(CnSettings settings) {
        String provider = settings.get("provider", "disabled");
        return switch (provider) {
            case "aliyun" -> new AliyunSmsSender(
                    parseEndpoint(settings.get("endpoint", "https://dysmsapi.aliyuncs.com/")),
                    settings.required("accessKeyId"), settings.required("accessKeySecret"),
                    settings.required("signName"), settings.required("templateCode"));
            case "tencent" -> new TencentSmsSender(
                    parseEndpoint(settings.get("endpoint", TencentSmsSender.DEFAULT_ENDPOINT)),
                    settings.get("region", TencentSmsSender.DEFAULT_REGION),
                    settings.required("secretId"), settings.required("tencentSecretKey"),
                    settings.required("sdkAppId"), settings.required("signName"),
                    settings.required("templateId"));
            case "webhook" -> new WebhookSmsSender(parseEndpoint(settings.required("endpoint")), settings.required("webhookSecret"));
            case "disabled" -> throw new IllegalArgumentException("SMS delivery disabled");
            default -> ServiceLoader.load(SmsSenderFactory.class, SmsSenders.class.getClassLoader()).stream()
                    .map(ServiceLoader.Provider::get)
                    .filter(factory -> provider.equals(factory.id()))
                    .findFirst().orElseThrow(() -> new IllegalArgumentException("Unknown SMS sender"))
                    .create(name -> settings.get(name, null));
        };
    }

    private static URI parseEndpoint(String raw) {
        try {
            return URI.create(raw);
        } catch (IllegalArgumentException e) {
            throw new HttpTransport.InvalidEndpointException("Invalid SMS endpoint URI");
        }
    }

    private SmsSenders() {}
}
