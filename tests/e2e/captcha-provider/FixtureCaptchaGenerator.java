package io.github.gengdapeng.keycloakcn.fixture;

import io.github.gengdapeng.keycloakcn.CaptchaCodeGenerator;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class FixtureCaptchaGenerator implements CaptchaCodeGenerator {
    private final SecretKeySpec key;

    public FixtureCaptchaGenerator() {
        String value = System.getenv("KC_CN_TEST_CAPTCHA_HMAC_KEY");
        if (value == null || value.length() < 32) throw new IllegalStateException("Missing sandbox CAPTCHA key");
        key = new SecretKeySpec(value.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    @Override
    public String generate(String challengeId, String alphabet, int length) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            byte[] digest = mac.doFinal(("captcha:" + challengeId).getBytes(StandardCharsets.UTF_8));
            var code = new StringBuilder(length);
            for (int i = 0; i < length; i++) code.append(alphabet.charAt(Byte.toUnsignedInt(digest[i]) % alphabet.length()));
            return code.toString();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
