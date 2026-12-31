package runar.lang.sdk;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0073: RPCProvider sent the node's user and password as HTTP Basic, which is
 * not encrypted, to any {@code http://} host.
 *
 * <p>Proves: with the shared URL vectors (conformance/sdk-rpc/url-vectors.json)
 * a refused URL never reaches the transport and an allowed one does, the refusal
 * is not read as "no such output", and the default transport does not follow a
 * redirect. Does not prove anything about TLS itself, or about a DNS or
 * hosts-file override of {@code localhost}.
 */
class F0073RpcPlaintextCredentialsTest {

    private static final Map<String, String> REFUSAL = Map.of(
        "plaintext", "refusing to send RPC credentials over plaintext http to non-loopback host",
        "userinfo", "credentials in the URL",
        "scheme", "unsupported URL scheme");

    @Test
    void sharedUrlVectors() throws Exception {
        Path path = Paths.get(System.getProperty("user.dir"), "..", "..", "conformance", "sdk-rpc", "url-vectors.json");
        List<Object> vectors = Json.asArray(Json.asObject(Json.parse(Files.readString(path))).get("vectors"));
        assertFalse(vectors.isEmpty());
        for (Object o : vectors) {
            Map<String, Object> v = Json.asObject(o);
            String url = Json.asString(v.get("url"));
            boolean creds = (Boolean) v.get("credentials");
            String verdict = Json.asString(v.get("verdict"));
            AtomicInteger sent = new AtomicInteger();
            RPCProvider p = new RPCProvider(url, creds ? "user" : "", creds ? "s3cret" : "", "testnet", false,
                (method, u, headers, body) -> {
                    sent.incrementAndGet();
                    return new HttpTransport.Response(200, "{\"result\":\"00\",\"error\":null}");
                });
            if (verdict.equals("allowed")) {
                assertEquals("00", p.getRawTransaction("00"), url);
                assertEquals(1, sent.get(), url);
            } else {
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> p.getRawTransaction("00"), url);
                assertTrue(e.getMessage().contains(REFUSAL.get(verdict)), url + ": " + e.getMessage());
                assertEquals(0, sent.get(), url);
            }
        }
    }

    // getUtxo maps a node error whose text holds "-5" or "not found" to null.
    @Test
    void refusalIsNotReadAsMissingOutput() {
        RPCProvider p = new RPCProvider("http://node-5.example:8332", "u", "p");
        assertThrows(IllegalArgumentException.class, () -> p.getUtxo("00".repeat(32), 0));
    }

    @Test
    void redirectIsNotFollowed() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            hits.incrementAndGet();
            if (!ex.getRequestURI().getPath().equals("/moved")) {
                ex.getResponseHeaders().add("Location", "/moved");
                ex.sendResponseHeaders(307, -1);
            } else {
                byte[] body = "{\"result\":\"00\",\"error\":null}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, body.length);
                ex.getResponseBody().write(body);
            }
            ex.close();
        });
        server.start();
        try {
            RPCProvider p = new RPCProvider("http://127.0.0.1:" + server.getAddress().getPort(), "u", "p");
            assertThrows(ProviderException.class, () -> p.getRawTransaction("00"));
            assertEquals(1, hits.get());
        } finally {
            server.stop(0);
        }
    }
}
