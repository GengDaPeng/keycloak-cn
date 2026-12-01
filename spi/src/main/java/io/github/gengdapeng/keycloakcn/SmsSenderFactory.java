package io.github.gengdapeng.keycloakcn;

import java.util.function.Function;

/** Register implementations through META-INF/services using the factory's fully qualified interface name. */
public interface SmsSenderFactory {
    String id();
    SmsSender create(Function<String, String> settings);
}
