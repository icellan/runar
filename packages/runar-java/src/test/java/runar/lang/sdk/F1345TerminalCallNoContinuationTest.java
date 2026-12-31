package runar.lang.sdk;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-1345 (CL-DOC-113): a terminal stateful method (ABI {@code isTerminal: true})
 * called WITHOUT {@code terminalOutputs} must not re-create the contract. Before
 * the fix the SDK put the unchanged contract script and its whole value back at
 * output 0, so a {@code burn} reported success and burned nothing. Now no
 * continuation is built and the contract value returns to the caller as change.
 *
 * <p>Vector: {@code conformance/sdk-call/terminal-call.json}, shared by all seven
 * SDKs and stamped by the TS SDK, whose MockProvider ran the scripts.
 *
 * <p>Proves: Java builds the same broadcast bytes as TS, prepareCall +
 * finalizeCall agree with call, the tracked UTXO is cleared, options that
 * describe a continuation are refused, a spend whose value cannot pay the fee is
 * refused, and an artifact without the flag stays on its old path. Does not
 * prove acceptance by a node.
 */
class F1345TerminalCallNoContinuationTest {

    private static final String P2PKH = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";
    private static final List<Object> ARGS = Arrays.asList((Object) null);

    private final LocalSigner signer = new LocalSigner("00".repeat(31) + "01");
    private final MockProvider provider = new MockProvider("testnet");
    private String lock;

    private static final Path VECTOR = Path.of("../../conformance/sdk-call/terminal-call.json");

    private static Map<String, Object> vectorCase(String name) throws Exception {
        return Json.asObject(Json.asObject(Json.parse(Files.readString(VECTOR))).get(name));
    }

    private RunarContract contract(long satoshis, boolean funded, boolean keepFlag) throws Exception {
        String raw = Files.readString(VECTOR);
        if (!keepFlag) {
            String stripped = raw.replaceAll("\"isTerminal\"\\s*:\\s*true", "\"isTerminal\": false");
            assertNotEquals(raw, stripped);
            raw = stripped;
        }
        Map<String, Object> base = Json.asObject(Json.parse(raw));
        lock = (String) Json.asObject(base.get("contractUtxo")).get("script");
        RunarArtifact artifact = RunarArtifact.fromJson(JsonWriter.write(base.get("artifact")));
        UTXO utxo = new UTXO("11".repeat(32), 0, satoshis, lock);
        provider.addKnownOutpoint(utxo);
        if (funded) {
            provider.addUtxo(signer.address(), new UTXO("22".repeat(32), 1, 50_000L, P2PKH));
        }
        return RunarContract.fromUtxo(artifact, utxo);
    }

    private static final CallOptions NO_OPTIONS = new CallOptions(null, null, null);

    @ParameterizedTest
    @ValueSource(strings = {"funded", "unfunded"})
    void callMatchesTheSharedVectorAndClearsTheUtxo(String name) throws Exception {
        Map<String, Object> v = vectorCase(name);
        RunarContract c = contract(10_000L, name.equals("funded"), true);
        c.callWithOptions("burn", ARGS, NO_OPTIONS, provider, signer);
        assertEquals(List.of((String) v.get("broadcastTxHex")), provider.getBroadcastedTxs());
        assertNull(c.currentUtxo(), "a burned contract must not be tracked");
    }

    @ParameterizedTest
    @ValueSource(strings = {"funded", "unfunded"})
    void prepareAndFinalizeMatchTheSharedVector(String name) throws Exception {
        Map<String, Object> v = vectorCase(name);
        RunarContract c = contract(10_000L, name.equals("funded"), true);
        PreparedCall p = c.prepareCallWithOptions("burn", ARGS, NO_OPTIONS, provider, signer);
        assertEquals(v.get("sighash"), ScriptUtils.bytesToHex(p.sighashes().get(0)));
        c.finalizeCall(p, List.of(signer.sign(p.sighashes().get(0), null)), provider);
        assertEquals(List.of((String) v.get("broadcastTxHex")), provider.getBroadcastedTxs());
        assertNull(c.currentUtxo(), "a burned contract must not be tracked");
    }

    @Test
    void unfundedBurnReturnsTheContractValueAsTheOnlyOutput() throws Exception {
        RunarContract c = contract(10_000L, false, true);
        String tx = c.callWithOptions("burn", ARGS, NO_OPTIONS, provider, signer).rawTxHex();
        // output count 01 || 8-byte value || 19 || P2PKH || locktime
        String tail = tx.substring(tx.length() - (2 + 16 + 2 + P2PKH.length() + 8));
        assertEquals("01", tail.substring(0, 2));
        assertEquals("19" + P2PKH + "00000000", tail.substring(18));
        assertNull(c.currentUtxo());
    }

    @Test
    void refusesWhenTheValueCannotPayTheFee() throws Exception {
        RunarContract c = contract(1L, false, true);
        IllegalStateException e = assertThrows(IllegalStateException.class,
            () -> c.callWithOptions("burn", ARGS, NO_OPTIONS, provider, signer));
        assertTrue(e.getMessage().contains("insufficient funds"), e.getMessage());
        assertTrue(provider.getBroadcastedTxs().isEmpty());
        assertNotNull(c.currentUtxo());
    }

    @Test
    void refusesOptionsThatDescribeAContinuation() throws Exception {
        RunarContract c = contract(10_000L, true, true);
        Map<String, Object> state = Map.of("data", "aabbcc");
        for (List<CallOptions.TerminalOutput> terminal : Arrays.asList(
                null, List.of(new CallOptions.TerminalOutput(BigInteger.valueOf(9_000), null, P2PKH)))) {
            CallOptions base = new CallOptions(null, terminal, null);
            Map<String, CallOptions> cases = Map.of(
                "CallOptions.outputs",
                base.withOutputs(List.of(new CallOptions.OutputSpec(BigInteger.ONE, state))),
                "CallOptions.newState", new CallOptions(state, terminal, null),
                "CallOptions.satoshis", base.withSatoshis(7_000L));
            cases.forEach((name, opts) -> {
                for (boolean prepare : new boolean[] {false, true}) {
                    IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> {
                        if (prepare) c.prepareCallWithOptions("burn", ARGS, opts, provider, signer);
                        else c.callWithOptions("burn", ARGS, opts, provider, signer);
                    }, name);
                    assertTrue(e.getMessage().contains("'burn' is terminal")
                        && e.getMessage().contains(name), e.getMessage());
                }
            });
        }
        assertTrue(provider.getBroadcastedTxs().isEmpty());
    }

    @Test
    void controlWithoutTheFlagTheContinuationIsStillBuilt() throws Exception {
        RunarContract c = contract(10_000L, true, false);
        c.callWithOptions("burn", ARGS, NO_OPTIONS, provider, signer);
        assertEquals(lock, c.currentUtxo().scriptHex());
        assertEquals(10_000L, c.currentUtxo().satoshis());
    }
}
