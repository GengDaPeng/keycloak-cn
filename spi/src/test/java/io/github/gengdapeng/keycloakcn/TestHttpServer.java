package io.github.gengdapeng.keycloakcn;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

final class TestHttpServer implements AutoCloseable {
    interface Handler { void handle(HttpExchange exchange) throws IOException; }
    private final HttpServer server;
    private final AtomicReference<Throwable> error = new AtomicReference<>();

    TestHttpServer(Handler handler) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                handler.handle(exchange);
            } catch (Throwable t) {
                error.compareAndSet(null, t);
            }
        });
        server.start();
    }

    URI uri(String prefix) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + prefix);
    }

    static void json(HttpExchange exchange, int status, String value) throws IOException {
        var bytes = value.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, status == 204 ? -1 : bytes.length);
        if (status != 204) exchange.getResponseBody().write(bytes);
    }

    @Override
    public void close() {
        server.stop(0);
        if (error.get() != null) throw new AssertionError("Mock protocol assertion failed", error.get());
    }
}
