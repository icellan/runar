package runar.lang.sdk;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0598: the stateful branch of {@link TransactionBuilder#buildCallTransaction}
 * writes the continuation output only. It has no funding input and no change
 * output, so an input value above {@code newContractSatoshis} went to the miner
 * with no error, and an amount above the input gave a transaction no node takes.
 *
 * <p>Proves: both are refused, the fee bound is the one of a terminal call
 * (F-0071), and the accepted layouts are unchanged.
 * Does not prove: that a node accepts the result; the unlocking script here is
 * a placeholder.
 */
class F0598LegacyCallBuilderFeeTest {

    private static final String PRIV =
        "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";

    private static TransactionBuilder.CallResult build(long inputSats, long newSats) throws Exception {
        RunarArtifact artifact;
        try (var in = F0598LegacyCallBuilderFeeTest.class.getClassLoader()
                .getResourceAsStream("artifacts/stateful-counter.runar.json")) {
            artifact = RunarArtifact.fromJson(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        String script = new RunarContract(artifact, List.of(BigInteger.ZERO)).lockingScript();
        return TransactionBuilder.buildCallTransaction(
            artifact, new UTXO("ab".repeat(32), 0, inputSats, script), "51",
            Map.of("count", BigInteger.ONE, "_spentOutpointHash", "00".repeat(32)), newSats, new MockProvider(), new LocalSigner(PRIV), null);
    }

    @Test
    void surplusAboveTheFeeBoundIsRefused() {
        IllegalArgumentException e =
            assertThrows(IllegalArgumentException.class, () -> build(1_000_000L, 10_000L));
        assertTrue(e.getMessage().contains("990000 sats as miner fee"), e.getMessage());
    }

    @Test
    void theBoundIsTheTerminalFeeBound() throws Exception {
        long floor = FeeEstimator.TERMINAL_FEE_FLOOR_SATS;
        RawTx tx = RawTxParser.parse(build(10_000L + floor, 10_000L).txHex());
        assertEquals(1, tx.outputs.size());
        assertEquals(10_000L, tx.outputs.get(0).satoshis);
        assertThrows(IllegalArgumentException.class, () -> build(10_000L + floor + 1, 10_000L));
    }

    @Test
    void outputAboveTheInputIsRefused() {
        IllegalStateException e =
            assertThrows(IllegalStateException.class, () -> build(10_000L, 10_001L));
        assertTrue(e.getMessage().contains("insufficient"), e.getMessage());
    }

    @Test
    void carryingTheWholeValueForwardStillBuilds() throws Exception {
        RawTx tx = RawTxParser.parse(build(1_000_000L, 0L).txHex());
        assertEquals(1, tx.outputs.size());
        assertEquals(1_000_000L, tx.outputs.get(0).satoshis);
    }
}
