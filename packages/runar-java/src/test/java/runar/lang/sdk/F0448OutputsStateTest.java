package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * F-0448 (CL-BUG-292): a call with {@code CallOptions.outputs} tracked
 * outputs[0] as the next contract UTXO but left the tracked state at its
 * pre-call value, so the next call was built from a state the chain is no
 * longer at.
 *
 * <p>Proves: after FungibleToken.transfer with two outputs the state is
 * outputs[0]'s, and a follow-up send without options carries that balance;
 * prepareCall alone leaves the state unchanged. Does NOT prove: that a node
 * accepts the transactions (Java ships no ScriptVM), that the caller's outputs
 * match what the method emits, or anything for an artifact without ANF.
 */
class F0448OutputsStateTest {

    @Test
    void stateFollowsTheFirstOutput() throws Exception {
        RunarArtifact artifact;
        try (var in = getClass().getClassLoader().getResourceAsStream("artifacts/token-ft.runar.json")) {
            artifact = RunarArtifact.fromJson(new String(in.readAllBytes()));
        }
        LocalSigner signer = new LocalSigner("00".repeat(31) + "01");
        String owner = ScriptUtils.bytesToHex(signer.pubKey());
        MockProvider provider = new MockProvider();
        for (String txid : List.of("aa", "bb", "cc")) {
            provider.addUtxo(signer.address(), new UTXO(txid.repeat(32), 0, 500_000L,
                ScriptUtils.buildP2PKHScript(signer.address())));
        }
        BigInteger sats = BigInteger.valueOf(2000);
        RunarContract contract = new RunarContract(artifact,
            List.of(owner, BigInteger.valueOf(1000), BigInteger.ZERO, "abcd"));
        contract.deploy(provider, signer, 5000L, signer.address());

        // Move 300 of 1000 to the same owner: continuations of 300 and 700.
        CallOptions options = new CallOptions(null, null, null).withOutputs(List.of(
            new CallOptions.OutputSpec(sats, state(owner, 300)),
            new CallOptions.OutputSpec(sats, state(owner, 700))));
        List<Object> args = Arrays.asList(null, owner, BigInteger.valueOf(300), sats);
        contract.prepareCallWithOptions("transfer", args, options, provider, signer);
        assertEquals(BigInteger.valueOf(1000), contract.state().get("balance"));

        contract.callWithOptions("transfer", args, options, provider, signer);
        assertEquals(BigInteger.valueOf(300), contract.state().get("balance"));
        String afterTransfer = contract.currentUtxo().scriptHex();

        contract.callWithOptions("send", Arrays.asList(null, owner, sats), null, provider, signer);
        assertEquals(BigInteger.valueOf(300), contract.state().get("balance"));
        assertEquals(afterTransfer, contract.currentUtxo().scriptHex(), "send to the same owner keeps 300");
    }

    private static Map<String, Object> state(String owner, long balance) {
        return Map.of("owner", owner, "balance", BigInteger.valueOf(balance), "mergeBalance", BigInteger.ZERO);
    }

    /**
     * Returns the real txid of a broadcast, as a node does. MockProvider makes
     * one up, and the second call spends an output of the first.
     */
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

    /**
     * {@code conformance/sdk-call/outputs-then-call.json}, shared by all seven
     * SDKs and stamped by the TS SDK, whose MockProvider ran the scripts: the
     * same bytes for a call with outputs and for the call after it.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void matchesTheSharedVector(boolean viaPrepare) throws Exception {
        Map<String, Object> v = Json.asObject(Json.parse(
            Files.readString(Path.of("../../conformance/sdk-call/outputs-then-call.json"))));
        LocalSigner signer = new LocalSigner((String) v.get("privKeyHex"));
        Node provider = new Node();
        provider.inner.addKnownOutpoint(utxo(v.get("contractUtxo")));
        RunarContract contract = RunarContract.fromUtxo(
            RunarArtifact.fromJson(JsonWriter.write(v.get("artifact"))), utxo(v.get("contractUtxo")));
        List<CallOptions.OutputSpec> specs = new ArrayList<>();
        for (Object o : (List<?>) v.get("outputs")) {
            Map<String, Object> spec = Json.asObject(o);
            long count = ((Number) Json.asObject(spec.get("state")).get("count")).longValue();
            specs.add(new CallOptions.OutputSpec(BigInteger.valueOf(((Number) spec.get("satoshis")).longValue()),
                Map.of("count", BigInteger.valueOf(count))));
        }
        assertEquals(2, specs.size());

        List<String> sent = new ArrayList<>();
        for (String method : List.of("split", "inc")) {
            Map<String, Object> want = Json.asObject(v.get(method));
            CallOptions options = new CallOptions(null, null, null);
            if (method.equals("split")) {
                options = options.withOutputs(specs);
            } else {
                provider.inner.addUtxo(signer.address(), utxo(v.get("fundingUtxo")));
            }
            if (viaPrepare) {
                PreparedCall p = contract.prepareCallWithOptions(method, List.of(), options, provider, signer);
                assertEquals(want.get("preparedTxHex"), p.txHex());
                contract.finalizeCall(p, List.of(), provider);
            } else {
                contract.callWithOptions(method, List.of(), options, provider, signer);
            }
            sent.add((String) want.get("broadcastTxHex"));
            assertEquals(sent, provider.inner.getBroadcastedTxs());
            assertEquals(BigInteger.valueOf(5 + sent.size()), contract.state().get("count"));
        }
    }
}
