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
 * F-0901: the spend of an {@code @bindingVariant all} method is built with
 * nVersion 2, every other spend with nVersion 1.
 *
 * <p>Vector: {@code conformance/sdk-call/binding-variant-spend.json}, shared by
 * all seven SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
 *
 * <p>Proves: Java builds the same prepared tx and broadcast tx as TS, through
 * call and through prepareCall + finalizeCall. Does not prove acceptance by a node.
 */
class F0901BindingVariantSpendTest {

    private final MockProvider provider = new MockProvider("testnet");
    private LocalSigner signer;
    private Map<String, Object> want;
    private RunarContract contract;
    private String method;
    private final List<Object> args = new ArrayList<>();
    private CallOptions options = new CallOptions(null, null, null);

    private static Map<String, Object> vector() throws Exception {
        return Json.asObject(Json.parse(Files.readString(
            Path.of("../../conformance/sdk-call/binding-variant-spend.json"))));
    }

    private static UTXO utxo(Object json) {
        Map<String, Object> u = Json.asObject(json);
        return new UTXO((String) u.get("txid"), ((Number) u.get("outputIndex")).intValue(),
            ((Number) u.get("satoshis")).longValue(), (String) u.get("script"));
    }

    private static F0901BindingVariantSpendTest load(String name) throws Exception {
        F0901BindingVariantSpendTest t = new F0901BindingVariantSpendTest();
        Map<String, Object> v = vector();
        t.want = Json.asObject(Json.asObject(v.get("cases")).get(name));
        Map<String, Object> entry = Json.asObject(Json.asObject(v.get("contracts")).get((String) t.want.get("contract")));
        t.signer = new LocalSigner((String) v.get("privKeyHex"));
        UTXO spent = utxo(entry.get("contractUtxo"));
        t.provider.addKnownOutpoint(spent);
        if ((Boolean) t.want.get("funded")) {
            t.provider.addUtxo(t.signer.address(), utxo(v.get("fundingUtxo")));
        }
        t.contract = RunarContract.fromUtxo(
            RunarArtifact.fromJson(JsonWriter.write(Json.asObject(entry.get("artifact")))), spent);
        t.method = (String) t.want.get("method");
        for (Object a : (List<?>) t.want.get("args")) {
            t.args.add(a instanceof Number n ? BigInteger.valueOf(n.longValue()) : null);
        }
        if (t.want.get("terminalOutputs") != null) {
            List<CallOptions.TerminalOutput> outputs = new ArrayList<>();
            for (Object o : (List<?>) t.want.get("terminalOutputs")) {
                Map<String, Object> out = Json.asObject(o);
                outputs.add(new CallOptions.TerminalOutput(
                    BigInteger.valueOf(((Number) out.get("satoshis")).longValue()), null, (String) out.get("scriptHex")));
            }
            t.options = new CallOptions(null, outputs, null);
        }
        return t;
    }

    @Test
    void theVectorHolds9Cases() throws Exception {
        assertEquals(9, Json.asObject(vector().get("cases")).size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"statelessTerminal", "statelessFunded", "statelessSigned", "statelessSignedFunded",
        "statelessStandard", "statelessStandardFunded", "stateful", "statefulStandard", "statefulTerminal"})
    void callAndFinalizeMatchTheSharedVector(String name) throws Exception {
        F0901BindingVariantSpendTest t = load(name);
        PreparedCall p = t.contract.prepareCallWithOptions(t.method, t.args, t.options, t.provider, t.signer);
        assertEquals(t.want.get("preparedTxHex"), p.txHex());
        List<byte[]> sigs = new ArrayList<>();
        for (int i = 0; i < p.sighashes().size(); i++) {
            String sig = (String) t.want.get("signature");
            // finalizeCall takes the bare DER signature and appends the sighash byte.
            sigs.add(ScriptUtils.hexToBytes(sig.substring(0, sig.length() - 2)));
        }
        t.contract.finalizeCall(p, sigs, t.provider);
        assertEquals(List.of((String) t.want.get("broadcastTxHex")), t.provider.getBroadcastedTxs());

        F0901BindingVariantSpendTest direct = load(name);
        direct.contract.callWithOptions(direct.method, direct.args, direct.options, direct.provider, direct.signer);
        assertEquals(List.of((String) direct.want.get("broadcastTxHex")), direct.provider.getBroadcastedTxs());
    }
}
