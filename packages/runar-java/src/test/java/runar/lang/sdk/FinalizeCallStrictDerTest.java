package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * {@code finalizeCall} takes an empty signature or strict DER (BIP66), and
 * refuses everything else. The verdicts are the cross-SDK vectors in
 * {@code conformance/sdk-der/finalize-vectors.json}, which the TypeScript suite
 * compares with {@code @bsv/sdk} {@code Spend}. This SDK appends the
 * sighash-type byte itself, so the vectors lose their last byte here.
 *
 * <p>Proves: the verdict on every vector; an empty signature is pushed as an
 * empty item; a refused signature broadcasts nothing and leaves the
 * {@code PreparedCall} usable. Does not prove anything about the curve
 * arithmetic, a high S or the sighash type.
 */
class FinalizeCallStrictDerTest {

    private static final String ARTIFACT = """
        {"version":"runar-v0.1.0","contractName":"TwoSigs","script":"51","asm":"",
         "abi":{"constructor":{"params":[]},"methods":[{"name":"spend","isPublic":true,
           "params":[{"name":"a","type":"Sig"},{"name":"b","type":"Sig"}]}]}}""";

    private static byte[] bare(String sigHex) {
        byte[] sig = HexFormat.of().parseHex(sigHex);
        return sig.length == 0 ? sig : Arrays.copyOf(sig, sig.length - 1);
    }

    @TestFactory
    List<DynamicTest> vectors() throws Exception {
        Map<String, Object> doc = Json.asObject(Json.parse(
            Files.readString(Path.of("../../conformance/sdk-der/finalize-vectors.json"))));
        List<?> vectors = (List<?>) doc.get("vectors");
        byte[] good = bare((String) Json.asObject(vectors.get(0)).get("sig"));
        List<DynamicTest> tests = new ArrayList<>();
        for (Object o : vectors) {
            Map<String, Object> v = Json.asObject(o);
            String sigHex = (String) v.get("sig");
            if (!sigHex.matches("(?:[0-9a-fA-F]{2})*")) continue; // not expressible as byte[]
            tests.add(DynamicTest.dynamicTest((String) v.get("id"), () -> {
                LocalSigner signer = new LocalSigner("00".repeat(31) + "0c");
                MockProvider provider = new MockProvider();
                RunarContract contract = new RunarContract(RunarArtifact.fromJson(ARTIFACT), List.of());
                UTXO utxo = new UTXO("ab".repeat(32), 0, 10_000L, contract.lockingScript());
                contract.setCurrentUtxo(utxo);
                provider.addKnownOutpoint(utxo);
                PreparedCall prepared =
                    contract.prepareCall("spend", Arrays.asList(null, null), null, provider, signer);
                byte[] sig = bare(sigHex);
                if ((Boolean) v.get("ok")) {
                    contract.finalizeCall(prepared, List.of(good, sig), provider);
                    String goodPush = ScriptUtils.encodePushData(HexFormat.of().formatHex(good) + "41");
                    String push = sig.length == 0
                        ? "00" : ScriptUtils.encodePushData(HexFormat.of().formatHex(sig) + "41");
                    assertTrue(provider.getBroadcastedTxs().get(0).contains(goodPush + push));
                    return;
                }
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> contract.finalizeCall(prepared, List.of(good, sig), provider));
                assertTrue(e.getMessage().contains("signature for argument 1")
                    && e.getMessage().contains("strict DER"), e.getMessage());
                assertTrue(provider.getBroadcastedTxs().isEmpty());
                contract.finalizeCall(prepared, List.of(good, good), provider);
                assertEquals(1, provider.getBroadcastedTxs().size());
            }));
        }
        assertFalse(tests.isEmpty());
        return tests;
    }
}
