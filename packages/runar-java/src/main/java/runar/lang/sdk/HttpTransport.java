package runar.lang.sdk;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Package-private HTTP transport seam used by the on-chain
 * {@link Provider} implementations. The default implementation is
 * backed by {@link java.net.http.HttpClient}; tests inject a fake
 * to assert request-shape and feed canned responses.
 *
 * <p>Kept intentionally narrow — no streaming, no async — because
 * SDK calls are short request/response round-trips.
 */
interface HttpTransport {

    /**
     * Issues a single HTTP request and returns the raw response.
     *
     * @param method  HTTP verb ({@code "GET"} or {@code "POST"})
     * @param url     absolute request URL
     * @param headers request headers; {@code null} is treated as empty
     * @param body    request body for POST; ignored for GET; may be {@code null}
     */
    Response send(String method, String url, Map<String, String> headers, String body);

    /** HTTP response holder. */
    record Response(int statusCode, String body) {}

    /** Default transport backed by {@link HttpClient}. */
    static HttpTransport jdkDefault() {
        return JdkHttpTransport.INSTANCE;
    }

    final class JdkHttpTransport implements HttpTransport {
        static final JdkHttpTransport INSTANCE = new JdkHttpTransport();

        private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(30))
            .followRedirects(HttpClient.Redirect.NEVER) // the default; F-0073 needs it
            .build();

        /**
         * F-1711: the largest response body read, in bytes. A script may have
         * {@link InputLimits#MAX_SCRIPT_BYTES}. A node's verbose JSON for a
         * spend that creates it again holds about 18 times that: the raw hex,
         * then the hex and the asm of each script.
         */
        static final long MAX_RESPONSE_BYTES = 32L * InputLimits.MAX_SCRIPT_BYTES;
        /** For the whole exchange, body included; the RPC timeout of the other SDKs. */
        static final Duration DEADLINE = Duration.ofMinutes(10);

        private JdkHttpTransport() {}

        @Override
        public Response send(String method, String url, Map<String, String> headers, String body) {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(url));
            if (headers != null) {
                for (Map.Entry<String, String> e : headers.entrySet()) {
                    b.header(e.getKey(), e.getValue());
                }
            }
            String verb = method == null ? "GET" : method.toUpperCase();
            switch (verb) {
                case "GET" -> b.GET();
                case "POST" -> b.POST(body == null
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofString(body));
                default -> throw new ProviderException("Unsupported HTTP method: " + method);
            }
            HttpResponse<String> resp = exchange(
                b.build(), HttpResponse.BodyHandlers.ofString(), MAX_RESPONSE_BYTES, DEADLINE);
            return new Response(resp.statusCode(), resp.body() == null ? "" : resp.body());
        }

        /**
         * Sends {@code request} and reads the whole response, refusing a body
         * above {@code maxBytes} and giving up after {@code deadline}.
         * {@link HttpRequest.Builder#timeout} is not used for the latter: it
         * ends when the response headers arrive.
         */
        static <T> HttpResponse<T> exchange(
            HttpRequest request, HttpResponse.BodyHandler<T> handler, long maxBytes, Duration deadline
        ) {
            String what = "HTTP " + request.method() + " " + request.uri();
            CompletableFuture<HttpResponse<T>> pending = INSTANCE.client.sendAsync(
                request, info -> new LimitedSubscriber<>(handler.apply(info), maxBytes));
            try {
                return pending.get(deadline.toMillis(), TimeUnit.MILLISECONDS);
            } catch (ExecutionException ee) {
                Throwable cause = ee.getCause();
                throw new ProviderException(what + " failed: " + cause.getMessage(), cause);
            } catch (TimeoutException te) {
                pending.cancel(true);
                throw new ProviderException(what + " timed out after " + deadline.toMillis() + " ms", te);
            } catch (InterruptedException ie) {
                pending.cancel(true);
                Thread.currentThread().interrupt();
                throw new ProviderException(what + " interrupted", ie);
            }
        }
    }

    /** Passes a body on to {@code delegate} until it exceeds {@code maxBytes}, then fails it. */
    final class LimitedSubscriber<T> implements HttpResponse.BodySubscriber<T> {
        private final HttpResponse.BodySubscriber<T> delegate;
        private final long maxBytes;
        private long received;
        private boolean refused;
        private Flow.Subscription subscription;

        LimitedSubscriber(HttpResponse.BodySubscriber<T> delegate, long maxBytes) {
            this.delegate = delegate;
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<T> getBody() {
            return delegate.getBody();
        }

        @Override
        public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            delegate.onSubscribe(s);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            if (refused) return;
            for (ByteBuffer b : buffers) received += b.remaining();
            if (received > maxBytes) {
                refused = true;
                subscription.cancel();
                delegate.onError(new IOException("response body exceeds " + maxBytes + " bytes"));
                return;
            }
            delegate.onNext(buffers);
        }

        @Override
        public void onError(Throwable t) {
            if (!refused) delegate.onError(t);
        }

        @Override
        public void onComplete() {
            if (!refused) delegate.onComplete();
        }
    }
}
