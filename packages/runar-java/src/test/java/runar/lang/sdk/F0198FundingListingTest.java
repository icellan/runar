package runar.lang.sdk;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0198: the WhatsOnChain and RPC providers returned ordinal and token outputs
 * from listUtxos, and deploy and call spent them as fee inputs.
 *
 * <p>Proves: over the shared vector (conformance/sdk-woc/funding-script-vectors.json)
 * both providers return only the bare P2PKH outputs. The effect on deploy is shown
 * by packages/runar-sdk/src/__tests__/f0198-funding-listing-scripts.test.ts.
 * Does not prove: anything about an ordinal in a bare P2PKH output.
 */
class F0198FundingListingTest {

    @Test
    void listUtxosKeepsBareP2pkhOnly() throws Exception {
        String text = Files.readString(Path.of(System.getProperty("user.dir"),
            "..", "..", "conformance", "sdk-woc", "funding-script-vectors.json"));
        Map<String, Object> v = Json.asObject(Json.parse(text));
        String address = Json.asString(v.get("address"));
        Map<String, Object> raw = Json.asObject(v.get("rawTxHex"));
        List<UTXO> expected = new ArrayList<>();
        for (Object o : Json.asArray(v.get("expected"))) {
            Map<String, Object> e = Json.asObject(o);
            expected.add(new UTXO(Json.asString(e.get("txid")), Json.asInt(e.get("outputIndex")),
                Json.asLong(e.get("satoshis")), Json.asString(e.get("script"))));
        }
        int listed = Json.asArray(v.get("outputs")).size();
        assertTrue(!expected.isEmpty() && expected.size() < listed, "the vector has outputs of both kinds");

        WhatsOnChainProvider woc = new WhatsOnChainProvider("mainnet", (method, url, headers, body) -> {
            if (url.endsWith("/address/" + address + "/unspent")) {
                return new HttpTransport.Response(200, Json.asString(v.get("unspentBody")));
            }
            for (Map.Entry<String, Object> e : raw.entrySet()) {
                if (url.endsWith("/tx/" + e.getKey() + "/hex")) {
                    return new HttpTransport.Response(200, Json.asString(e.getValue()));
                }
            }
            return new HttpTransport.Response(404, "Not Found");
        });
        assertEquals(expected, woc.listUtxos(address));

        // The array text as it stands in the file: JsonWriter has no fractions.
        int start = text.indexOf('[', text.indexOf("\"listunspent\""));
        String listunspent = text.substring(start, text.indexOf("\n  ]", start) + 4);
        RPCProvider rpc = new RPCProvider("http://localhost:8332", "u", "p", "testnet", false,
            (method, url, headers, body) -> new HttpTransport.Response(200,
                "{\"result\":" + listunspent + ",\"error\":null,\"id\":\"x\"}"));
        assertEquals(expected, rpc.listUtxos(address));
    }
}
