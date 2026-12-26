package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * F-0456 (CL-BUG-358): FungibleToken.transfer emits two {@code addOutput}
 * continuations when it transfers part of the balance. Called without
 * {@code CallOptions.outputs}, the SDK built ONE continuation at the spent
 * input's value; the covenant's hashOutputs commits to both, so the node
 * rejects the spend with an opaque script error.
 *
 * <p>Proves: call and prepareCall refuse it and name CallOptions.outputs, with
 * and without newState; nothing is signed or broadcast; the tracked state is
 * unchanged. Controls: with outputs both continuations are built, and a
 * transfer of the whole balance (one continuation) still works without them.
 * Does NOT prove: that a node accepts the control transactions (Java ships no
 * ScriptVM), or that the caller's outputs match what the method emits.
 */
class F0456TwoContinuationsRefusedTest {

    private static final String OWNER = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    private static final String RECIPIENT = "02" + "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    /** Counts the signatures it is asked for. */
    private static final class CountingSigner implements Signer {
        final Signer inner = new LocalSigner("00".repeat(31) + "01");
        int signed;

        @Override public byte[] sign(byte[] sighash, String key) {
            signed++;
            return inner.sign(sighash, key);
        }
        @Override public byte[] pubKey() { return inner.pubKey(); }
        @Override public String address() { return inner.address(); }
    }

    private final CountingSigner signer = new CountingSigner();
    private final MockProvider provider = new MockProvider();

    private RunarContract deployed() throws Exception {
        RunarArtifact artifact;
        try (var in = getClass().getClassLoader().getResourceAsStream("artifacts/token-ft.runar.json")) {
            artifact = RunarArtifact.fromJson(new String(in.readAllBytes()));
        }
        for (String txid : List.of("aa", "bb")) {
            provider.addUtxo(signer.address(), new UTXO(txid.repeat(32), 0, 500_000L,
                ScriptUtils.buildP2PKHScript(signer.address())));
        }
        RunarContract contract = new RunarContract(artifact,
            List.of("02" + OWNER, BigInteger.valueOf(1000), BigInteger.ZERO, "abcd"));
        contract.deploy(provider, signer, 5000L, signer.address());
        signer.signed = 0;
        return contract;
    }

    /** transfer(sig, to, amount, outputSatoshis = 2000) with an auto-signed sig. */
    private static List<Object> transfer(long amount) {
        List<Object> args = new ArrayList<>();
        args.add(null);
        args.add(RECIPIENT);
        args.add(BigInteger.valueOf(amount));
        args.add(BigInteger.valueOf(2000));
        return args;
    }

    private static Map<String, Object> state(String owner, long balance) {
        return Map.of("owner", owner, "balance", BigInteger.valueOf(balance), "mergeBalance", BigInteger.ZERO);
    }

    private void assertRefused(CallOptions options) throws Exception {
        RunarContract contract = deployed();
        Map<String, Object> before = Map.copyOf(contract.state());
        for (var attempt : List.<org.junit.jupiter.api.function.Executable>of(
                () -> contract.callWithOptions("transfer", transfer(300), options, provider, signer),
                () -> contract.prepareCallWithOptions("transfer", transfer(300), options, provider, signer))) {
            RuntimeException e = assertThrows(RuntimeException.class, attempt);
            assertTrue(e.getMessage().contains("2 state continuations")
                && e.getMessage().contains("CallOptions.outputs"), e.toString());
        }
        assertEquals(0, signer.signed, "refused before signing");
        assertEquals(1, provider.getBroadcastedTxs().size(), "only the deploy was broadcast");
        assertEquals(before, contract.state());
    }

    @Test
    void twoContinuationsWithoutOutputsAreRefused() throws Exception {
        assertRefused(null);
    }

    @Test
    void newStateDoesNotBypassTheRefusal() throws Exception {
        assertRefused(new CallOptions(state(RECIPIENT, 300), null, null));
    }

    @Test
    void controlExplicitOutputsStillBuildBothContinuations() throws Exception {
        RunarContract contract = deployed();
        CallOptions options = new CallOptions(null, null, null).withOutputs(List.of(
            new CallOptions.OutputSpec(BigInteger.valueOf(2000), state(RECIPIENT, 300)),
            new CallOptions.OutputSpec(BigInteger.valueOf(2000), state("02" + OWNER, 700))));
        contract.callWithOptions("transfer", transfer(300), options, provider, signer);
        RawTx tx = RawTxParser.parse(provider.getBroadcastedTxs().get(1));
        assertEquals(3, tx.outputs.size(), "two continuations and change");
        assertEquals(2000L, tx.outputs.get(0).satoshis);
        assertEquals(2000L, tx.outputs.get(1).satoshis);
    }

    @Test
    void controlOneContinuationStillNeedsNoOutputs() throws Exception {
        RunarContract contract = deployed();
        contract.callWithOptions("transfer", transfer(1000), null, provider, signer);
        assertEquals(2, RawTxParser.parse(provider.getBroadcastedTxs().get(1)).outputs.size());
        assertEquals(RECIPIENT, contract.state().get("owner"));
    }
}
