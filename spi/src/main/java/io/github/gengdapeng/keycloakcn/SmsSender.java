package io.github.gengdapeng.keycloakcn;

import java.io.IOException;

public interface SmsSender {
    void send(Message message) throws IOException;

    record Message(String requestId, String phone, String code, String scene, int ttlSeconds) {
        @Override
        public String toString() {
            return "SmsSender.Message[requestId=" + requestId + ", scene=" + scene + "]";
        }
    }
}
