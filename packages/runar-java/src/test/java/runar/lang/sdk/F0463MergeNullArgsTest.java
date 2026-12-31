package runar.lang.sdk;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0463: null in {@code additionalContractInputArgs}. The SDK signs a Sig slot
 * for each contract input and takes a null PubKey from the signer, not from
 * another param.
 *
 * <p>Vector: {@code conformance/sdk-call/merge-null-args.json}, shared by all
 * seven SDKs and stamped by the TS SDK, whose MockProvider ran the scripts.
 *
 * <p>Proves: Java builds the same broadcast bytes as TS, through call and
 * through prepareCall + finalizeCall. Does not prove: acceptance by a node, nor
 * a null per-input Sig in a slot the primary args set.
 */
class F0463MergeNullArgsTest {

    private final MockProvider provider = new MockProvider("testnet");
    private Map<String, Object> v;
    private LocalSigner signer;
    private RunarContract contract;
    private CallOptions options;

    private UTXO utxo(String name) {
        Map<String, Object> u = Json.asObject(v.get(name));
        return new UTXO((String) u.get("txid"), ((Number) u.get("outputIndex")).intValue(),
            ((Number) u.get("satoshis")).longValue(), (String) u.get("script"));
    }

    private List<Object> args(String name) {
        return new ArrayList<>((List<?>) v.get(name));
    }

    @BeforeEach
    void load() throws Exception {
        v = Json.asObject(Json.parse(Files.readString(Path.of("../../conformance/sdk-call/merge-null-args.json"))));
        signer = new LocalSigner((String) v.get("privKeyHex"));
        provider.addUtxo(signer.address(), utxo("fundingUtxo"));
        provider.addKnownOutpoint(utxo("contractUtxo"));
        provider.addKnownOutpoint(utxo("extraContractUtxo"));
        contract = RunarContract.fromUtxo(
            RunarArtifact.fromJson(JsonWriter.write(v.get("artifact"))), utxo("contractUtxo"));
        options = new CallOptions(Map.of("count", BigInteger.ONE), null, null, null, null,
            null, null, null, List.of(utxo("extraContractUtxo")), List.of(args("extraArgs")));
    }

    private void assertBroadcast() {
        assertEquals(List.of((String) v.get("broadcastTxHex")), provider.getBroadcastedTxs());
    }

    @Test
    void callMatchesTheSharedVector() {
        contract.callWithOptions((String) v.get("method"), args("args"), options, provider, signer);
        assertBroadcast();
    }

    @Test
    void prepareAndFinalizeMatchTheSharedVector() {
        PreparedCall p = contract.prepareCallWithOptions((String) v.get("method"), args("args"), options, provider, signer);
        assertEquals(v.get("sighash"), ScriptUtils.bytesToHex(p.sighashes().get(0)));
        String sig = (String) v.get("signature");
        // finalizeCall takes the bare DER signature and appends the sighash byte.
        contract.finalizeCall(p, List.of(ScriptUtils.hexToBytes(sig.substring(0, sig.length() - 2))), provider);
        assertBroadcast();
    }
}
