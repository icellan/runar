package runar.lang.sdk;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0262: a method of a contract WITHOUT mutable state whose ABI carries a
 * SigHashPreimage param. The SDK, not the caller, fills it, and pushes the
 * method selector after it.
 *
 * <p>Vector: {@code conformance/sdk-call/preimage-param-call.json}, shared by all
 * seven SDKs and stamped by the TS SDK, whose MockProvider ran the scripts.
 *
 * <p>Proves: Java builds the same broadcast bytes as TS, through call and through
 * prepareCall + finalizeCall, and clears the tracked UTXO. Does not prove
 * acceptance by a node.
 */
class F0262PreimageParamCallTest {

    private static final Path VECTOR = Path.of("../../conformance/sdk-call/preimage-param-call.json");

    private final MockProvider provider = new MockProvider("testnet");
    private LocalSigner signer;
    private Map<String, Object> want;
    private RunarContract contract;
    private String method;
    private final List<Object> args = new ArrayList<>();
    private CallOptions options = new CallOptions(null, null, null);

    private static Map<String, Object> vector() throws Exception {
        return Json.asObject(Json.parse(Files.readString(VECTOR)));
    }

    private static UTXO utxo(Object json) {
        Map<String, Object> u = Json.asObject(json);
        return new UTXO((String) u.get("txid"), ((Number) u.get("outputIndex")).intValue(),
            ((Number) u.get("satoshis")).longValue(), (String) u.get("script"));
    }

    private void load(String name) throws Exception {
        Map<String, Object> v = vector();
        want = Json.asObject(Json.asObject(v.get("cases")).get(name));
        Map<String, Object> entry = Json.asObject(Json.asObject(v.get("contracts")).get((String) want.get("contract")));
        signer = new LocalSigner((String) v.get("privKeyHex"));
        UTXO spent = utxo(entry.get("contractUtxo"));
        provider.addKnownOutpoint(spent);
        if ((Boolean) want.get("funded")) {
            provider.addUtxo(signer.address(), utxo(v.get("fundingUtxo")));
        }
        contract = RunarContract.fromUtxo(RunarArtifact.fromJson(JsonWriter.write(entry.get("artifact"))), spent);
        method = (String) want.get("method");
        for (Object a : (List<?>) want.get("args")) {
            args.add(a == null ? null : BigInteger.valueOf(((Number) a).longValue()));
        }
        if (want.get("terminalOutputs") != null) {
            List<CallOptions.TerminalOutput> outputs = new ArrayList<>();
            for (Object o : (List<?>) want.get("terminalOutputs")) {
                Map<String, Object> t = Json.asObject(o);
                outputs.add(new CallOptions.TerminalOutput(
                    BigInteger.valueOf(((Number) t.get("satoshis")).longValue()), null, (String) t.get("scriptHex")));
            }
            options = new CallOptions(null, outputs, null);
        }
    }

    private void assertBroadcast() {
        assertEquals(List.of((String) want.get("broadcastTxHex")), provider.getBroadcastedTxs());
        assertNull(contract.currentUtxo(), "a spent contract must not be tracked");
    }

    @Test
    void theVectorHoldsThreeCases() throws Exception {
        assertEquals(java.util.Set.of("covenantSpend", "claim", "claimWith"), Json.asObject(vector().get("cases")).keySet());
    }

    @ParameterizedTest
    @ValueSource(strings = {"covenantSpend", "claim", "claimWith"})
    void callMatchesTheSharedVector(String name) throws Exception {
        load(name);
        contract.callWithOptions(method, args, options, provider, signer);
        assertBroadcast();
    }

    @ParameterizedTest
    @ValueSource(strings = {"covenantSpend", "claim", "claimWith"})
    void prepareAndFinalizeMatchTheSharedVector(String name) throws Exception {
        load(name);
        PreparedCall p = contract.prepareCallWithOptions(method, args, options, provider, signer);
        assertEquals(want.get("sighash"), ScriptUtils.bytesToHex(p.sighashes().get(0)));
        String sig = (String) want.get("signature");
        // finalizeCall takes the bare DER signature and appends the sighash byte.
        contract.finalizeCall(p, List.of(ScriptUtils.hexToBytes(sig.substring(0, sig.length() - 2))), provider);
        assertBroadcast();
    }
}
