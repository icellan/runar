package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * F-0596: RPCProvider.getUtxo answered from getrawtransaction alone, which still
 * describes outputs that were spent long ago, and defaulted a missing value to 0
 * and a missing script to "". It now asks gettxout (null = spent or unknown) and
 * refuses a reply with no value or no scriptPubKey.hex. Proves this over a fake
 * transport; does not prove it against a live node, and does not change the
 * auto-mine behaviour (broadcast still throws, with the txid, when the
 * confirming mine fails).
 */
class F0596RpcGetUtxoSpentnessTest {

    private static final class FakeTransport implements HttpTransport {
        final List<String> bodies = new ArrayList<>();
        final List<Response> queued = new ArrayList<>();

        FakeTransport queue(String body) {
            queued.add(new Response(200, body));
            return this;
        }

        @Override
        public Response send(String method, String url, Map<String, String> headers, String body) {
            bodies.add(body);
            if (queued.isEmpty()) throw new AssertionError("no canned response for " + body);
            return queued.remove(0);
        }
    }

    private static String ok(String resultJson) {
        return "{\"result\":" + resultJson + ",\"error\":null,\"id\":\"runar-1\"}";
    }

    private static final String ID = "ab".repeat(32);
    private static final String TX = "{\"txid\":\"" + ID + "\",\"vout\":[{\"value\":0.0001,\"n\":0,\"scriptPubKey\":{\"hex\":\"51\"}}]}";
    private static final String GETTXOUT = "{\"bestblock\":\"00\",\"confirmations\":1,\"value\":0.0001,"
        + "\"scriptPubKey\":{\"hex\":\"51\"}}";

    private static RPCProvider provider(FakeTransport t) {
        return new RPCProvider("http://localhost", "u", "p", "testnet", false, t);
    }

    @Test
    void aSpentOutputIsNotAUtxo() {
        FakeTransport t = new FakeTransport().queue(ok(TX)).queue(ok("null"));
        assertNull(provider(t).getUtxo(ID, 0));
    }

    @Test
    void anUnspentOutputIsReturnedAndGettxoutIsAskedAboutTheOutpoint() {
        FakeTransport t = new FakeTransport().queue(ok(TX)).queue(ok(GETTXOUT));
        UTXO u = provider(t).getUtxo(ID, 0);
        assertNotNull(u);
        assertEquals(10_000L, u.satoshis());
        assertEquals("51", u.scriptHex());
        String call = t.bodies.get(1);
        assertTrue(call.contains("\"method\":\"gettxout\""), call);
        assertTrue(call.contains("\"params\":[\"" + "ab".repeat(32) + "\",0,true]"), call);
    }

    @Test
    void anOutputWithNoValueIsRefusedNotReadAsZero() {
        FakeTransport t = new FakeTransport()
            .queue(ok("{\"txid\":\"" + ID + "\",\"vout\":[{\"n\":0,\"scriptPubKey\":{\"hex\":\"51\"}}]}")).queue(ok(GETTXOUT));
        assertThrows(ProviderException.class, () -> provider(t).getUtxo(ID, 0));
    }

    @Test
    void anOutputWithNoScriptIsRefusedNotReadAsEmpty() {
        FakeTransport t = new FakeTransport()
            .queue(ok("{\"txid\":\"" + ID + "\",\"vout\":[{\"value\":0.0001,\"n\":0,\"scriptPubKey\":{}}]}")).queue(ok(GETTXOUT));
        assertThrows(ProviderException.class, () -> provider(t).getUtxo(ID, 0));
    }

    @Test
    void aReplyForADifferentTransactionIsRefused() {
        String other = TX.replace(ID, "cd".repeat(32));
        FakeTransport t = new FakeTransport().queue(ok(other)).queue(ok(GETTXOUT));
        ProviderException e = assertThrows(ProviderException.class, () -> provider(t).getUtxo(ID, 0));
        assertTrue(e.getMessage().contains("reply names txid"), e.getMessage());
    }

    @Test
    void aReplyWithNoTxidIsRefused() {
        String none = TX.replace("\"txid\":\"" + ID + "\",", "");
        FakeTransport t = new FakeTransport().queue(ok(none)).queue(ok(GETTXOUT));
        assertThrows(ProviderException.class, () -> provider(t).getUtxo(ID, 0));
    }

    @Test
    void aGettxoutReplyThatIsNotAnObjectIsRefusedNotReadAsUnspent() {
        FakeTransport t = new FakeTransport().queue(ok(TX)).queue(ok("\"garbage\""));
        ProviderException e = assertThrows(ProviderException.class, () -> provider(t).getUtxo(ID, 0));
        assertTrue(e.getMessage().contains("gettxout"), e.getMessage());
    }

    @Test
    void aReplyWithNoVoutArrayIsRefusedNotReadAsNotFound() {
        FakeTransport t = new FakeTransport().queue(ok("{\"txid\":\"" + ID + "\"}"));
        ProviderException e = assertThrows(ProviderException.class, () -> provider(t).getUtxo(ID, 0));
        assertTrue(e.getMessage().contains("vout array"), e.getMessage());
    }
}
