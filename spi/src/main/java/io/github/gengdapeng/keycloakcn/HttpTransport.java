package io.github.gengdapeng.keycloakcn;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;
import javax.net.ssl.SSLHandshakeException;
import org.keycloak.util.JsonSerialization;

final class HttpTransport {
    private static final int TIMEOUT_SECONDS = 12;
    private static final int MAX_RESPONSE = 128 * 1024;
    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    static final class InvalidEndpointException extends IllegalArgumentException {
        InvalidEndpointException(String message) {
            super(message);
        }
    }

    static HttpRequest.Builder request(URI uri) {
        return HttpRequest.newBuilder(endpoint(uri, Boolean.parseBoolean(System.getenv("KC_CN_ALLOW_INSECURE_HTTP"))))
                .timeout(Duration.ofSeconds(TIMEOUT_SECONDS));
    }

    static URI endpoint(URI uri, boolean allowInsecureHttp) {
        if (!uri.isAbsolute() || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getFragment() != null
                || !((allowInsecureHttp && uri.getScheme().equalsIgnoreCase("http")) || uri.getScheme().equalsIgnoreCase("https"))) {
            throw new InvalidEndpointException("Expected a secure HTTP endpoint");
        }
        return uri;
    }

    record HttpResult(int status, byte[] body) {}

    static HttpResult postJson(URI uri, String bearerToken, String jsonBody,
                               int timeoutSeconds, int maxResponseBytes, boolean allowInsecureHttp) throws IOException {
        var request = HttpRequest.newBuilder(endpoint(uri, allowInsecureHttp))
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .header("Authorization", "Bearer " + bearerToken)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                .build();
        var pending = CLIENT.sendAsync(request, response -> response.statusCode() == 200
                ? new BoundedBody(maxResponseBytes) : HttpResponse.BodySubscribers.replacing(new byte[0]));
        try {
            var response = pending.get(timeoutSeconds, TimeUnit.SECONDS);
            return new HttpResult(response.statusCode(), response.body());
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new IOException("HTTP request interrupted", e);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new IOException("HTTP response timed out", e);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof IOException io) throw io;
            throw new IOException("HTTP request failed", e.getCause());
        }
    }

    static JsonNode json(HttpRequest request) throws IOException {
        return exchange(request, true);
    }

    static void deliver(HttpRequest request) throws IOException {
        exchange(request, false);
    }

    private static JsonNode exchange(HttpRequest request, boolean readJson) throws IOException {
        var pending = CLIENT.sendAsync(request, response -> readJson && response.statusCode() == 200
                ? new BoundedBody() : HttpResponse.BodySubscribers.replacing(new byte[0]));
        try {
            var response = pending.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            int status = response.statusCode();
            if (readJson ? status != 200 : status < 200 || status >= 300) {
                // Only unambiguous pre-dispatch client rejections (4xx except 408 timeout) and 501 are NOT_SENT.
                // 408, 500, 502, 503, 504 may occur after upstream dispatch and must be treated as UNKNOWN.
                var outcome = (status >= 400 && status < 500 && status != 408) || status == 501
                        ? SmsDeliveryException.Outcome.NOT_SENT
                        : SmsDeliveryException.Outcome.UNKNOWN;
                throw new SmsDeliveryException(outcome, "Unexpected upstream HTTP status");
            }
            if (!readJson) return null;
            JsonNode json = JsonSerialization.mapper.readTree(response.body());
            if (json == null || !json.isObject()) {
                throw new SmsDeliveryException(SmsDeliveryException.Outcome.UNKNOWN, "Expected a JSON object");
            }
            return json;
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new SmsDeliveryException(SmsDeliveryException.Outcome.UNKNOWN, "Upstream request interrupted", e);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new SmsDeliveryException(SmsDeliveryException.Outcome.UNKNOWN, "Upstream response timed out", e);
        } catch (ExecutionException e) {
            var outcome = isPreSendFailure(e.getCause())
                    ? SmsDeliveryException.Outcome.NOT_SENT
                    : SmsDeliveryException.Outcome.UNKNOWN;
            throw new SmsDeliveryException(outcome, "Upstream request failed", e.getCause());
        }
    }

    private static boolean isPreSendFailure(Throwable cause) {
        for (Throwable current = cause; current != null; current = current.getCause()) {
            if (current instanceof ConnectException
                    || current instanceof UnknownHostException
                    || current instanceof NoRouteToHostException
                    || current instanceof HttpConnectTimeoutException
                    || current instanceof SSLHandshakeException) {
                return true;
            }
        }
        return false;
    }

    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private BoundedBody() { this(MAX_RESPONSE); }
        private BoundedBody(int maxBytes) { this.remaining = maxBytes; }
        private final HttpResponse.BodySubscriber<byte[]> delegate = HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;
        private int remaining;

        @Override public CompletionStage<byte[]> getBody() { return delegate.getBody(); }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            delegate.onSubscribe(subscription);
        }

        @Override
        public void onNext(List<ByteBuffer> item) {
            for (ByteBuffer buffer : item) {
                remaining -= buffer.remaining();
                if (remaining < 0) {
                    subscription.cancel();
                    delegate.onError(new IOException("Upstream response too large"));
                    return;
                }
            }
            delegate.onNext(item);
        }

        @Override public void onError(Throwable failure) { delegate.onError(failure); }
        @Override public void onComplete() { delegate.onComplete(); }
    }

    static URI query(URI endpoint, Map<String, String> parameters) {
        if (endpoint.getRawQuery() != null || endpoint.getRawFragment() != null) {
            throw new IllegalArgumentException("Endpoint must omit query and fragment");
        }
        return URI.create(endpoint.toASCIIString() + "?" + queryString(parameters));
    }

    static String queryString(Map<String, String> parameters) {
        var encoded = new TreeMap<String, String>();
        parameters.forEach((key, value) -> encoded.put(encode(key), encode(value)));
        return encoded.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue())
                .collect(Collectors.joining("&"));
    }

    static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8)
                .replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
    }

    private HttpTransport() {}
}
