package runar.lang.sdk;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-1711: both HTTP readers buffered a response body of any size, and the JDK
 * request timeout ends when the headers arrive, so a server that then sent the
 * body slowly, or never, held the call for ever.
 *
 * <p>Proves, against a loopback server: a body above the limit is refused with
 * and without a Content-Length, a body at the limit is returned whole, and the
 * deadline covers the body.
 * Does not prove: that the default limits suit every provider.
 */
class F1711HttpLimitsTest {

    private static final int LIMIT = 10_000;

    private HttpServer server;
    private ExecutorService pool;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        pool = Executors.newCachedThreadPool();
        server.setExecutor(pool);
        serve("/exact", LIMIT, LIMIT);
        serve("/over", LIMIT + 1, LIMIT + 1);
        serve("/over-chunked", LIMIT + 1, 0);
        server.createContext("/stall", ex -> {
            ex.sendResponseHeaders(200, 10);
            ex.getResponseBody().write('x');
            ex.getResponseBody().flush();
            try {
                Thread.sleep(20_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        server.start();
    }

    private void serve(String path, int bytes, long contentLength) {
        server.createContext(path, ex -> {
            ex.sendResponseHeaders(200, contentLength);
            try (OutputStream out = ex.getResponseBody()) {
                out.write("a".repeat(bytes).getBytes(StandardCharsets.US_ASCII));
            } catch (IOException clientHungUp) {
                // The client stops reading at its limit.
            }
        });
    }

    @AfterEach
    void stop() {
        server.stop(0);
        pool.shutdownNow();
    }

    private HttpResponse<byte[]> get(String path, Duration deadline) {
        HttpRequest req = HttpRequest.newBuilder(
            URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path)).build();
        return HttpTransport.JdkHttpTransport.exchange(
            req, HttpResponse.BodyHandlers.ofByteArray(), LIMIT, deadline);
    }

    @Test
    void aBodyAboveTheLimitIsRefused() {
        for (String path : new String[] {"/over", "/over-chunked"}) {
            ProviderException e = assertThrows(ProviderException.class,
                () -> get(path, Duration.ofSeconds(10)), path);
            assertTrue(e.getMessage().contains("exceeds " + LIMIT + " bytes"), e.getMessage());
        }
    }

    @Test
    void aBodyAtTheLimitIsReturnedWhole() {
        assertEquals(LIMIT, get("/exact", Duration.ofSeconds(10)).body().length);
    }

    @Test
    void theDeadlineCoversTheBody() {
        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            ProviderException e = assertThrows(ProviderException.class,
                () -> get("/stall", Duration.ofMillis(300)));
            assertTrue(e.getMessage().contains("timed out"), e.getMessage());
        });
    }

    @Test
    void theTextTransportStillReadsAResponse() {
        HttpTransport.Response r = HttpTransport.jdkDefault().send(
            "GET", "http://127.0.0.1:" + server.getAddress().getPort() + "/exact", null, null);
        assertEquals(200, r.statusCode());
        assertEquals(LIMIT, r.body().length());
    }
}
