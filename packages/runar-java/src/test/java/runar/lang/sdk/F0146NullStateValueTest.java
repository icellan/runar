package runar.lang.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import runar.lang.sdk.RunarArtifact.FixedArrayMeta;
import runar.lang.sdk.RunarArtifact.StateField;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0146 (AG-BUG-049 part 3): {@link StateSerializer} wrote a missing or
 * {@code null} value of a variable-length state field (ByteString, Sig, any
 * type outside the num2bin / bool / fixed-width-raw tables) as
 * {@code String.valueOf(null)} framed as push data: the six characters
 * {@code 02null}. That is not hex. The locking script carrying it either
 * blew up later with a bare {@link NumberFormatException} ("not a hexadecimal
 * digit: n") when something hex-decoded it, or was handed back to the caller
 * as a "valid" script.
 *
 * <p>Real-compiler repro: the artifact {@code artifacts/f0146-tag-data.runar.json}
 * is TS-compiler output for
 * <pre>
 * class F0146TagData extends StatefulSmartContract {
 *   tag: ByteString = '00';
 *   data: ByteString;
 *   constructor(data: ByteString) { super(data); this.data = data; }
 *   public update(newData: ByteString) { this.data = newData; assert(true); }
 * }
 * </pre>
 * (recipe: {@code compile(src, {fileName: 'F0146TagData.runar.ts'})} from
 * {@code packages/runar-compiler/dist}, bigints written as {@code "<n>n"}).
 * Its {@code stateFields[1]} ({@code data}) has {@code index: 1} while the
 * constructor has one param, so the Java SDK's former index-based ctor-arg
 * lookup left {@code data} absent and {@code lockingScript()} rendered
 * {@code ...6a 0100 02null}. Since F-0182 the artifact carries
 * {@code ctorParamIndex: 0} for {@code data} and the SDK seeds it from
 * constructor argument 0, so the real artifact now deploys
 * {@code ...6a 0100 02cafe}, the bytes TS deploys.
 *
 * <p>Proves: a null / absent value for every state field type, scalar or a
 * FixedArray leaf, is refused with an {@link IllegalArgumentException} naming
 * the field BEFORE any state bytes are returned (the synthetic tests); the
 * real artifact above, with {@code data} seeded through {@code ctorParamIndex}
 * (F-0182), renders the state tail {@code 6a 0100 02cafe} from
 * {@code lockingScript()}, deploys it through {@link RunarContract#deploy}, and
 * is built by {@link TransactionBuilder#buildDeployTransaction} — never
 * {@code 02null} or a raw NumberFormatException; non-null
 * variable-length values (including the legitimate empty ByteString, OP_0)
 * still serialize to the same bytes.
 *
 * <p>Does not prove: that the tag/data contract spends correctly on a node;
 * anything about non-null, non-hex values in the variable-length arm (a
 * non-hex String or a non-String is still stringified, a separate gap); the
 * other AG-BUG-049 parts.
 */
class F0146NullStateValueTest {

    private static final String PRIV =
        "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";

    private static String resource(String name) throws IOException {
        try (InputStream in = F0146NullStateValueTest.class.getClassLoader()
                .getResourceAsStream("artifacts/" + name)) {
            if (in == null) throw new IOException("missing resource " + name);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
        }
    }

    /** The refusal must be the serializer's, naming the field — not a NumberFormatException. */
    private static void assertRefusesMissing(IllegalArgumentException e, String field) {
        assertFalse(e instanceof NumberFormatException,
            "raw NumberFormatException escaped instead of the serializer's refusal: " + e);
        assertTrue(e.getMessage().contains("\"" + field + "\""),
            "message must name field " + field + ": " + e.getMessage());
        assertTrue(e.getMessage().contains("has no value") || e.getMessage().contains("got null")
                || e.getMessage().contains("has no initial value"),
            "message must say the value is missing: " + e.getMessage());
    }

    private static final List<String> ALL_TYPES = List.of(
        "bigint", "int", "RabinSig", "RabinPubKey", "bool", "boolean",
        "PubKey", "Addr", "Ripemd160", "Sha256", "Point", "P256Point", "P384Point",
        "ByteString", "Sig", "SigHashPreimage");

    @Test
    void explicitNullIsRefusedForEveryStateFieldType() {
        for (String type : ALL_TYPES) {
            List<StateField> fields = List.of(new StateField("f_" + type, type, 0, null, null));
            Map<String, Object> values = new HashMap<>();
            values.put("f_" + type, null);
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> StateSerializer.serialize(fields, values), type + ": null must be refused");
            assertRefusesMissing(e, "f_" + type);
        }
    }

    @Test
    void absentValueIsRefusedForEveryStateFieldType() {
        for (String type : ALL_TYPES) {
            List<StateField> fields = List.of(new StateField("f_" + type, type, 0, null, null));
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> StateSerializer.serialize(fields, Map.of()), type + ": absent must be refused");
            assertRefusesMissing(e, "f_" + type);
        }
    }

    @Test
    void absentByteStringAfterPresentFieldIsRefusedNotFramedAsNull() {
        // The 02null shape exactly: a present field followed by a missing ByteString.
        List<StateField> fields = List.of(
            new StateField("tag", "ByteString", 0, "00", null),
            new StateField("data", "ByteString", 1, null, null));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> StateSerializer.serialize(fields, Map.of("tag", "00")));
        assertRefusesMissing(e, "data");
    }

    @Test
    void missingFixedArrayByteStringLeafIsRefused() {
        FixedArrayMeta fa = new FixedArrayMeta("ByteString", 2, List.of("arr__0", "arr__1"));
        List<StateField> fields = List.of(
            new StateField("arr", "FixedArray<ByteString, 2>", 0, null, fa));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> StateSerializer.serialize(fields, Map.of("arr__0", "ab")));
        assertRefusesMissing(e, "arr__1");
    }

    @Test
    void nonNullVariableLengthValuesSerializeUnchanged() {
        List<StateField> fields = List.of(
            new StateField("a", "ByteString", 0, null, null),
            new StateField("b", "ByteString", 1, null, null),
            new StateField("c", "Sig", 2, null, null),
            new StateField("n", "bigint", 3, null, null));
        Map<String, Object> values = Map.of(
            "a", "", "b", "deadbeef", "c", "30" + "11".repeat(70), "n", BigInteger.valueOf(5));
        // Empty ByteString is a legitimate value: OP_0, not a refusal.
        assertEquals("00" + "04deadbeef" + "47" + "30" + "11".repeat(70) + "05" + "00".repeat(7),
            StateSerializer.serialize(fields, values));
    }

    /** F-0182: {@code data} is seeded from argument 0, so the state tail is {@code 6a 0100 02cafe}, never {@code 02null}. */
    @Test
    void realArtifactLockingScriptRendersSeededStateTail() throws IOException {
        RunarArtifact artifact = RunarArtifact.fromJson(resource("f0146-tag-data.runar.json"));
        RunarContract c = new RunarContract(artifact, List.of("cafe"));
        String script = c.lockingScript();
        assertTrue(script.endsWith("6a" + "0100" + "02cafe"),
            "lockingScript() must end with the state tail 6a 0100 02cafe: ..." + script.substring(Math.max(0, script.length() - 20)));
        assertFalse(script.contains("null"), "lockingScript() must not contain 02null");
    }

    /** F-0182: {@link RunarContract#deploy} puts the seeded tail {@code 6a 0100 02cafe} on the deployed output. */
    @Test
    void realArtifactRunarContractDeployCarriesSeededStateTail() throws IOException {
        RunarArtifact artifact = RunarArtifact.fromJson(resource("f0146-tag-data.runar.json"));
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        provider.addUtxo(signer.address(), new UTXO("ab".repeat(32), 0, 1_000_000L,
            ScriptUtils.buildP2PKHScript(signer.address())));
        RunarContract c = new RunarContract(artifact, List.of("cafe"));
        RunarContract.DeployOutcome out = c.deploy(provider, signer, 10_000L, null);
        assertTrue(out.deployedUtxo().scriptHex().endsWith("6a" + "0100" + "02cafe"),
            "deployed output must carry the state tail 6a 0100 02cafe");
        assertTrue(out.rawTxHex().contains("6a" + "0100" + "02cafe"), "broadcast tx must carry the seeded state");
    }

    /**
     * F-0182: the deploy builder (whose F-0145 guard used to refuse this
     * artifact, "has no initial value") now derives {@code data} from
     * {@code ctorParamIndex} and builds the deploy with the seeded tail.
     */
    @Test
    void realArtifactDeployBuilderSucceedsWithSeededState() throws IOException {
        RunarArtifact artifact = RunarArtifact.fromJson(resource("f0146-tag-data.runar.json"));
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        provider.addUtxo(signer.address(), new UTXO("ab".repeat(32), 0, 1_000_000L,
            ScriptUtils.buildP2PKHScript(signer.address())));
        TransactionBuilder.DeployResult r = TransactionBuilder.buildDeployTransaction(
            artifact, List.of("cafe"), provider, signer, 10_000L, null);
        assertTrue(r.lockingScriptHex().endsWith("6a" + "0100" + "02cafe"),
            "deploy builder must render the state tail 6a 0100 02cafe");
        assertTrue(r.txHex().contains(r.lockingScriptHex()), "the built tx must carry that locking script");
    }
}
