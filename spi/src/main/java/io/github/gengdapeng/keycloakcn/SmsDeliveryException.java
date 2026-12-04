package io.github.gengdapeng.keycloakcn;

import java.io.IOException;
import java.util.Objects;

/** Classifies SMS transport failures into confirmed unsent versus unknown in-flight outcome. */
final class SmsDeliveryException extends IOException {
    enum Outcome { NOT_SENT, UNKNOWN }

    private final Outcome outcome;

    SmsDeliveryException(Outcome outcome, String message) {
        super(message);
        this.outcome = Objects.requireNonNull(outcome);
    }

    SmsDeliveryException(Outcome outcome, String message, Throwable cause) {
        super(message, cause);
        this.outcome = Objects.requireNonNull(outcome);
    }

    Outcome outcome() {
        return outcome;
    }
}
