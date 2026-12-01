package io.github.gengdapeng.keycloakcn;

/** Optional ServiceLoader extension. Implementations must be thread-safe and return exactly length supported characters. */
@FunctionalInterface
public interface CaptchaCodeGenerator {
    String generate(String challengeId, String alphabet, int length);
}
