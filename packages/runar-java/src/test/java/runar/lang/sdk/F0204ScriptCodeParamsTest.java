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
 * F-0204 / F-0250: the artifact's {@code scriptCodeParams} says which part of the
 * locking script each Sig and SigHashPreimage param is checked against.
 *
 * <p>Vector: {@code conformance/sdk-call/script-code-params.json}, shared by all
 * seven SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
 *
 * <p>Proves: Java builds the same prepared tx, sighash and broadcast tx as TS,
 * through call and through prepareCall + finalizeCall; refuses with the same
 * text, broadcasting nothing, when no single digest covers the params, unless
 * the caller passes the signatures; still returns the old sighash for an
 * artifact without the field; and behaves as before the field for a method whose
 * script part depends on the branch taken. With Sigs on exclusive paths that
 * cover different parts, both ways give each Sig its own part. Does not prove acceptance by a node.
 */
class F0204ScriptCodeParamsTest {

    private static final Path VECTOR = Path.of("../../conformance/sdk-call/script-code-params.json");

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

    private void load(String name, boolean withField) throws Exception {
        Map<String, Object> v = vector();
        want = Json.asObject(Json.asObject(v.get("cases")).get(name));
        Map<String, Object> entry = Json.asObject(Json.asObject(v.get("contracts")).get((String) want.get("contract")));
        signer = new LocalSigner((String) v.get("privKeyHex"));
        Map<String, Object> artifact = new java.util.LinkedHashMap<>(Json.asObject(entry.get("artifact")));
        if (!withField) artifact.remove("scriptCodeParams");
        UTXO spent = utxo(entry.get("contractUtxo"));
        provider.addKnownOutpoint(spent);
        if ((Boolean) want.get("funded")) {
            provider.addUtxo(signer.address(), utxo(v.get("fundingUtxo")));
        }
        contract = RunarContract.fromUtxo(RunarArtifact.fromJson(JsonWriter.write(artifact)), spent);
        method = (String) want.get("method");
        for (Object a : (List<?>) want.get("args")) {
            args.add(a instanceof Number n ? (Object) BigInteger.valueOf(n.longValue()) : a);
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

    private PreparedCall prepare() {
        return contract.prepareCallWithOptions(method, args, options, provider, signer);
    }

    @Test
    void theVectorHolds39Cases() throws Exception {
        assertEquals(39, Json.asObject(vector().get("cases")).size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"sigFirst", "sigFirstFunded", "preimageFirst", "preimageFirstFunded", "noSeparatorMethod",
        "separatorAfterPlainMethod", "separatorAfterPlainMethodFunded", "secondSeparator", "secondSeparatorFunded",
        "signatureOnlyMethod", "multiSigBefore", "multiSigAfter", "branchPreimage", "besideBranchMethod",
        "bothSidesOneSupplied", "bothPreimagesSupplied", "missingSeparatorPreimageSupplied",
        "armsFirst", "armsSecond", "armBeforeSupplied", "otherArmBeforeSupplied", "unknownPaths", "onePartOnly"})
    void callAndFinalizeMatchTheSharedVector(String name) throws Exception {
        load(name, true);
        PreparedCall p = prepare();
        assertEquals(want.get("preparedTxHex"), p.txHex());
        List<byte[]> sigs = new ArrayList<>();
        List<?> perSig = (List<?>) want.get("perSig");
        if (perSig != null) assertEquals(perSig.size(), p.sighashes().size());
        for (byte[] sighash : p.sighashes()) {
            // Sigs that cover different parts have a sighash each.
            Map<String, Object> own = perSig == null ? want : Json.asObject(perSig.get(sigs.size()));
            assertEquals(own.get("sighash"), ScriptUtils.bytesToHex(sighash));
            String sig = (String) own.get("signature");
            // finalizeCall takes the bare DER signature and appends the sighash byte.
            sigs.add(ScriptUtils.hexToBytes(sig.substring(0, sig.length() - 2)));
        }
        contract.finalizeCall(p, sigs, provider);
        assertEquals(List.of((String) want.get("broadcastTxHex")), provider.getBroadcastedTxs());

        F0204ScriptCodeParamsTest direct = new F0204ScriptCodeParamsTest();
        direct.load(name, true);
        direct.contract.callWithOptions(direct.method, direct.args, direct.options, direct.provider, direct.signer);
        assertEquals(List.of((String) want.get("broadcastTxHex")), direct.provider.getBroadcastedTxs());
    }

    /** Java signs the part after the separator on both paths, call() included; the other SDKs' call() does not. */
    @ParameterizedTest
    @ValueSource(strings = {"branchOrders", "branchPreimageSig", "branchSigBefore", "branchSigAfter",
        "branchOneNullSig", "branchOneArm"})
    void aBranchDependentMethodBehavesAsBefore(String name) throws Exception {
        load(name, true);
        Map<String, Object> part = Json.asObject(want.get("afterSeparator"));
        PreparedCall p = prepare();
        assertEquals(want.get("preparedTxHex"), p.txHex());
        String sig = (String) Json.asObject(want.get((String) want.get("accepted"))).get("signature");
        List<byte[]> sigs = new ArrayList<>();
        for (byte[] sighash : p.sighashes()) {
            assertEquals(part.get("sighash"), ScriptUtils.bytesToHex(sighash));
            sigs.add(ScriptUtils.hexToBytes(sig.substring(0, sig.length() - 2)));
        }
        contract.finalizeCall(p, sigs, provider);
        assertEquals(List.of((String) want.get("broadcastTxHex")), provider.getBroadcastedTxs());

        F0204ScriptCodeParamsTest direct = new F0204ScriptCodeParamsTest();
        direct.load(name, true);
        direct.contract.callWithOptions(direct.method, direct.args, direct.options, direct.provider, direct.signer);
        String sent = direct.provider.getBroadcastedTxs().get(0);
        assertEquals("afterSeparator".equals(want.get("accepted")), sent.equals(want.get("broadcastTxHex")));
        assertTrue(sent.contains((String) part.get("signature")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"bothSides", "bothSidesFunded", "missingSeparator", "preimageWithoutSeparator",
        "bothPreimagesNull", "armsAllNull", "noArmBeforeSupplied", "multiSigOneSupplied"})
    void aCallNoSingleDigestCoversIsRefused(String name) throws Exception {
        load(name, true);
        assertEquals(want.get("refused"),
            assertThrows(IllegalArgumentException.class, this::prepare).getMessage());
        assertEquals(want.get("refused"), assertThrows(IllegalArgumentException.class,
            () -> contract.callWithOptions(method, args, options, provider, signer)).getMessage());
        assertEquals(List.of(), provider.getBroadcastedTxs());
    }

    /** Java replaces every preimage param of a stateless method once it supplies one, so it cannot keep the caller's. */
    @ParameterizedTest
    @ValueSource(strings = {"firstPreimageSupplied", "secondPreimageSupplied"})
    void onePreimageOfTwoIsRefused(String name) throws Exception {
        F0204ScriptCodeParamsTest bothNull = new F0204ScriptCodeParamsTest();
        bothNull.load("bothPreimagesNull", true);
        Object text = bothNull.want.get("refused");
        load(name, true);
        assertEquals(text, assertThrows(IllegalArgumentException.class, this::prepare).getMessage());
        assertEquals(text, assertThrows(IllegalArgumentException.class,
            () -> contract.callWithOptions(method, args, options, provider, signer)).getMessage());
        assertEquals(List.of(), provider.getBroadcastedTxs());
    }

    @Test
    void signaturesPassedByTheCallerNeedNoSingleDigest() throws Exception {
        load("bothSides", true);
        String sig = "30" + "00".repeat(71);
        args.set(0, sig);
        args.set(1, sig);
        assertEquals(List.of(), prepare().sigIndices());
    }

    @ParameterizedTest
    @ValueSource(strings = {"sigFirst", "sigFirstFunded", "preimageFirst", "preimageFirstFunded"})
    void anArtifactWithoutTheFieldBehavesAsBefore(String name) throws Exception {
        load(name, false);
        assertEquals(want.get("legacySighash"), ScriptUtils.bytesToHex(prepare().sighashes().get(0)));
    }
}
