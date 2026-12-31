package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * F-0448 follow-up: the tracked state of a FixedArray field. A call whose state
 * the interpreter derives left the compiler's scalar names ({@code grid__0}) in
 * the tracked state next to the grouped {@code grid}, and those won over a
 * grouped value written later by {@code outputs} or {@code newState}.
 *
 * <p>Proves: after each of these the tracked locking script is output 0's, and
 * the next call builds on it. Java matches the shared vector
 * {@code conformance/sdk-call/array-outputs-then-call.json} through call and
 * through prepareCall + finalizeCall; @bsv/sdk Spend accepts every input of it.
 * Does NOT prove: anything for an artifact without ANF, or acceptance by a node.
 * Java has no setState.
 */
class F0448ArrayStateTest {

    /** Returns the real txid of a broadcast, as a node does; MockProvider makes one up. */
    private static final class Node implements Provider {
        final MockProvider inner = new MockProvider("testnet");

        @Override public List<UTXO> listUtxos(String address) { return inner.listUtxos(address); }
        @Override public UTXO getUtxo(String txid, int vout) { return inner.getUtxo(txid, vout); }
        @Override public long getFeeRate() { return inner.getFeeRate(); }
        @Override public String broadcastRaw(String txHex) {
            inner.broadcastRaw(txHex);
            byte[] id = Hash160.doubleSha256(ScriptUtils.hexToBytes(txHex));
            StringBuilder txid = new StringBuilder();
            for (int i = id.length - 1; i >= 0; i--) {
                txid.append(String.format("%02x", id[i]));
            }
            return txid.toString();
        }
    }

    private static UTXO utxo(Object json) {
        Map<String, Object> u = Json.asObject(json);
        return new UTXO((String) u.get("txid"), ((Number) u.get("outputIndex")).intValue(),
            ((Number) u.get("satoshis")).longValue(), (String) u.get("script"));
    }

    private static List<BigInteger> grid(long first) {
        return List.of(BigInteger.valueOf(first), BigInteger.TWO);
    }

    @ParameterizedTest
    @CsvSource({"outputs,false", "outputs,true", "newState,false", "newState,true"})
    void theCallAfterAGivenArrayStateMatchesTheVector(String kind, boolean viaPrepare) throws Exception {
        Map<String, Object> v = Json.asObject(Json.parse(
            Files.readString(Path.of("../../conformance/sdk-call/array-outputs-then-call.json"))));
        LocalSigner signer = new LocalSigner((String) v.get("privKeyHex"));
        Node provider = new Node();
        provider.inner.addKnownOutpoint(utxo(v.get("contractUtxo")));
        RunarContract contract = RunarContract.fromUtxo(
            RunarArtifact.fromJson(JsonWriter.write(v.get("artifact"))), utxo(v.get("contractUtxo")));
        Map<String, Object> given = Map.of("grid", grid(3));
        CallOptions none = new CallOptions(null, null, null);
        CallOptions second = kind.equals("outputs")
            ? none.withOutputs(List.of(new CallOptions.OutputSpec(BigInteger.valueOf(10_000), given)))
            : new CallOptions(given, null, null);

        List<String> steps = List.of("first", "withOutputs", "after");
        for (int i = 0; i < steps.size(); i++) {
            Map<String, Object> want = Json.asObject(v.get(steps.get(i)));
            CallOptions options = i == 1 ? second : none;
            provider.inner.addUtxo(signer.address(), utxo(((List<?>) v.get("fundingUtxos")).get(i)));
            if (viaPrepare) {
                PreparedCall p = contract.prepareCallWithOptions("bump", List.of(), options, provider, signer);
                assertEquals(want.get("preparedTxHex"), p.txHex(), steps.get(i));
                contract.finalizeCall(p, List.of(), provider);
            } else {
                contract.callWithOptions("bump", List.of(), options, provider, signer);
            }
            assertEquals(want.get("broadcastTxHex"), provider.inner.getBroadcastedTxs().get(i), steps.get(i));
            assertEquals(grid(2 + i), contract.state("grid"), steps.get(i));
            assertEquals(contract.currentUtxo().scriptHex(), contract.lockingScript(), steps.get(i));
        }
    }
}
