package runar.lang.sdk;

import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0659: {@link Json#parse} had no nesting limit, so a deeply nested provider
 * response raised a StackOverflowError, an Error that no RuntimeException catch
 * in the providers sees.
 *
 * <p>Proves: nesting above 512 is an ordinary parse error in arrays and
 * objects, and reaches a provider's caller as a ProviderException.
 * Does not prove: anything about the size of a response (F-1711).
 */
class F0659JsonDepthTest {

    private static final int LIMIT = 512;

    private static String arrays(int depth) {
        return "[".repeat(depth) + "]".repeat(depth);
    }

    @Test
    void nestingAboveTheLimitIsAParseError() {
        assertThrows(IllegalArgumentException.class, () -> Json.parse("[".repeat(100_000)));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":".repeat(100_000)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> Json.parse(arrays(LIMIT + 1)));
        assertTrue(e.getMessage().contains("nesting"), e.getMessage());
    }

    @Test
    void nestingAtTheLimitParsesAndSiblingsDoNotCount() {
        assertDoesNotThrow(() -> Json.parse(arrays(LIMIT)));
        List<Object> many = Json.asArray(Json.parse("[" + "[],{},".repeat(LIMIT) + "[]]"));
        assertEquals(2 * LIMIT + 1, many.size());
    }

    @Test
    void providersReportItAsAProviderException() {
        HttpTransport hostile = (method, url, headers, body) ->
            new HttpTransport.Response(200, "[".repeat(100_000));
        assertThrows(ProviderException.class,
            () -> new WhatsOnChainProvider("mainnet", hostile).listUtxos("1Addr"));
        assertThrows(ProviderException.class,
            () -> new GorillaPoolProvider("mainnet", hostile).listUtxos("1Addr"));
        assertThrows(ProviderException.class,
            () -> new RPCProvider("http://localhost:8332", "u", "p", "testnet", false, hostile).listUtxos("1Addr"));
    }
}
