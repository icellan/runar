package runar.lang.sdk;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * F-0162 (CL-BUG-019 / sdk-b-003 / crypto-070): a constructor or method arg
 * for a numeric (bigint / int / RabinSig / RabinPubKey) or boolean param must
 * be a native Java number / Boolean. {@code encodeConstructorArg} dispatches
 * on the value: a String is hex push data, except that it parsed a decimal
 * String for {@code int}/{@code bigint} only, so the same "800001" was 800001
 * for a bigint deadline but the bytes 80 00 01 for a RabinPubKey modulus, and
 * null became the text "null". Strings are now refused for those params in
 * every tier, never parsed.
 *
 * <p>Proves: the constructor refuses a String / null / Double / byte[] for
 * those params (scalar and FixedArray leaf) with
 * {@link InvalidConstructorArgException} naming the param; call refuses a
 * String / null numeric method arg; native Long / Integer / BigInteger /
 * Boolean still encode as before (800001 -> 0301350c); fromUtxo still restores.
 * Does NOT prove: ByteString-family method-arg hex validation (out of scope),
 * bool/int cross-typing (byte-identical, left alone), on-chain execution.
 */
class F0162TypedNumericArgsTest {

    private static final String PK = "02" + "11".repeat(32);
    private static final String PRIV =
        "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";

    private static RunarArtifact artifact(String type, String methodType) {
        return RunarArtifact.fromJson(
            "{\"version\":\"runar-v0.1.0\",\"compilerVersion\":\"0.1.0\",\"contractName\":\"Price\","
                + "\"abi\":{\"constructor\":{\"params\":[{\"name\":\"deadline\",\"type\":\"" + type + "\"},"
                + "{\"name\":\"owner\",\"type\":\"PubKey\"}]},"
                + "\"methods\":[{\"name\":\"unlock\",\"params\":[{\"name\":\"x\",\"type\":\"" + methodType
                + "\"}],\"isPublic\":true}]},"
                + "\"script\":\"00006d7551\",\"asm\":\"\",\"stateFields\":[],"
                + "\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0},{\"paramIndex\":1,\"byteOffset\":1}]}");
    }

    private static List<Object> args(Object... a) {
        return new ArrayList<>(Arrays.asList(a));
    }

    @Test
    void itemAssertion800001NeverBakes03800001() {
        for (String type : List.of("bigint", "RabinPubKey")) {
            String script;
            try {
                script = new RunarContract(artifact(type, "bigint"), args("800001", PK)).lockingScript();
            } catch (InvalidConstructorArgException e) {
                assertTrue(e.getMessage().contains(
                    "constructor arg 'deadline' (" + type + ") of Price must be an integer"), e.getMessage());
                continue;
            }
            assertFalse(script.contains("03800001"), type + " baked the wrong constant: " + script);
            fail(type + ": want refusal, got " + script);
        }
    }

    @Test
    void nonNativeNumericCtorArgIsRefused() {
        for (String type : List.of("bigint", "RabinPubKey", "RabinSig")) {
            for (Object arg : Arrays.asList("800001", "0c3501", null, 1.5, new byte[] {1})) {
                InvalidConstructorArgException e = assertThrows(InvalidConstructorArgException.class,
                    () -> new RunarContract(artifact(type, "bigint"), args(arg, PK)), type + " " + arg);
                assertTrue(e.getMessage().contains(
                    "constructor arg 'deadline' (" + type + ") of Price must be an integer"), e.getMessage());
            }
        }
        for (Object arg : Arrays.asList("true", "01", null)) {
            InvalidConstructorArgException e = assertThrows(InvalidConstructorArgException.class,
                () -> new RunarContract(artifact("boolean", "bigint"), args(arg, PK)));
            assertTrue(e.getMessage().contains(
                "constructor arg 'deadline' (boolean) of Price must be a boolean"), e.getMessage());
        }
    }

    @Test
    void fixedArrayStringLeafIsRefused() {
        RunarArtifact a = RunarArtifact.fromJson(
            "{\"version\":\"runar-v0.1.0\",\"compilerVersion\":\"0.1.0\",\"contractName\":\"Fa\","
                + "\"abi\":{\"constructor\":{\"params\":[{\"name\":\"xs\",\"type\":\"FixedArray<bigint, 2>\","
                + "\"fixedArray\":{\"elementType\":\"bigint\",\"length\":2,\"syntheticNames\":[\"xs__0\",\"xs__1\"]}}]},"
                + "\"methods\":[]},"
                + "\"script\":\"00006d51\",\"asm\":\"\",\"stateFields\":[],"
                + "\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}]}");
        InvalidConstructorArgException e = assertThrows(InvalidConstructorArgException.class,
            () -> new RunarContract(a, args(List.of(1L, "2"))));
        assertTrue(e.getMessage().contains(
            "constructor arg 'xs' (FixedArray<bigint, 2>) of Fa must be an integer"), e.getMessage());
        new RunarContract(a, args(List.of(1L, 2L)));
    }

    @Test
    void nativeValuesEncodeAsBefore() {
        String tail = "21" + PK + "6d7551";
        for (Object v : List.of(800001L, 800001, BigInteger.valueOf(800001))) {
            assertEquals("0301350c" + tail, new RunarContract(artifact("bigint", "bigint"), args(v, PK)).lockingScript());
            assertEquals("0301350c" + tail,
                new RunarContract(artifact("RabinPubKey", "bigint"), args(v, PK)).lockingScript());
        }
        assertEquals("51" + tail, new RunarContract(artifact("boolean", "bigint"), args(true, PK)).lockingScript());
    }

    @Test
    void fromUtxoStillRestores() {
        String script = new RunarContract(artifact("RabinPubKey", "bigint"), args(800001L, PK)).lockingScript();
        RunarContract r = RunarContract.fromUtxo(artifact("RabinPubKey", "bigint"),
            new UTXO("bb".repeat(32), 0, 1000L, script));
        assertEquals(script, r.lockingScript());
    }

    private static Object[] deployed(String methodType) {
        LocalSigner signer = new LocalSigner(PRIV);
        MockProvider provider = new MockProvider();
        provider.addUtxo(signer.address(),
            new UTXO("ff".repeat(32), 0, 100_000L, ScriptUtils.buildP2PKHScript(signer.address())));
        RunarContract c = new RunarContract(artifact("bigint", methodType), args(800001L, PK));
        c.deploy(provider, signer, 50_000L, signer.address());
        return new Object[] {c, provider, signer};
    }

    @Test
    void nonNativeMethodArgIsRefused() {
        for (Object arg : Arrays.asList("1000", null)) {
            Object[] d = deployed("bigint");
            RunarContract c = (RunarContract) d[0];
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> c.call("unlock", args(arg), null, (MockProvider) d[1], (LocalSigner) d[2]), String.valueOf(arg));
            assertTrue(e.getMessage().contains("method 'unlock' arg 'x' (bigint) must be an integer"), e.getMessage());
        }
        Object[] d = deployed("boolean");
        RunarContract c = (RunarContract) d[0];
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> c.call("unlock", args("01"), null, (MockProvider) d[1], (LocalSigner) d[2]));
        assertTrue(e.getMessage().contains("method 'unlock' arg 'x' (boolean) must be a boolean"), e.getMessage());

        Object[] ok = deployed("bigint");
        ((RunarContract) ok[0]).call("unlock", args(1000L), null, (MockProvider) ok[1], (LocalSigner) ok[2]);
    }

    /**
     * F-0162 residual: a null for a non-auto param in a merge's per-input
     * args ({@code additionalContractInputArgs}) was not resolved and reached
     * the same fallback. The MergeCounter vector's {@code increment} ABI gets
     * one extra user param, {@code note: Addr}.
     */
    @Test
    @SuppressWarnings("unchecked")
    void additionalContractInputArgsRefusesNullForNonAutoParam() throws Exception {
        java.nio.file.Path p = java.nio.file.Paths.get(System.getProperty("user.dir"), "..", "..", "conformance",
            "sdk-call", "stateful-merge-prepared.json");
        java.util.Map<String, Object> v = (java.util.Map<String, Object>) Json.parse(java.nio.file.Files.readString(p));
        java.util.Map<String, Object> art = (java.util.Map<String, Object>) v.get("artifact");
        for (Object mo : (List<Object>) ((java.util.Map<String, Object>) art.get("abi")).get("methods")) {
            java.util.Map<String, Object> m = (java.util.Map<String, Object>) mo;
            if ("increment".equals(m.get("name"))) {
                java.util.Map<String, Object> note = new java.util.LinkedHashMap<>();
                note.put("name", "note");
                note.put("type", "Addr");
                ((List<Object>) m.get("params")).add(1, note);
            }
        }
        java.lang.reflect.Method fromMap = RunarArtifact.class.getDeclaredMethod("fromMap", java.util.Map.class);
        fromMap.setAccessible(true);
        RunarArtifact artifact = (RunarArtifact) fromMap.invoke(null, art);
        java.util.function.Function<Object, UTXO> u = o -> {
            java.util.Map<String, Object> m = (java.util.Map<String, Object>) o;
            return new UTXO((String) m.get("txid"), ((Number) m.get("outputIndex")).intValue(),
                ((Number) m.get("satoshis")).longValue(), (String) m.get("script"));
        };
        LocalSigner signer = new LocalSigner((String) v.get("privKeyHex"));
        MockProvider provider = new MockProvider();
        provider.addUtxo(signer.address(), u.apply(v.get("fundingUtxo")));
        provider.addKnownOutpoint(u.apply(v.get("contractUtxo")));
        provider.addKnownOutpoint(u.apply(v.get("extraContractUtxo")));
        RunarContract c = RunarContract.fromUtxo(artifact, u.apply(v.get("contractUtxo")));
        CallOptions options = new CallOptions(java.util.Map.of("count", BigInteger.ONE), null, null, null, null,
            null, null, null, List.of(u.apply(v.get("extraContractUtxo"))), List.of(args(null, null)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> c.callWithOptions("increment", args(null, "11".repeat(20)), options, provider, signer));
        assertTrue(e.getMessage().contains("method 'increment' arg 'note' (Addr) must not be null"), e.getMessage());
    }
}
