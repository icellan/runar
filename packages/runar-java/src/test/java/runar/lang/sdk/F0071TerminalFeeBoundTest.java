package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * F-0071: a terminal call with terminalOutputs has no change output, so every
 * satoshi the outputs do not take is miner fee. The SDK refuses a fee above
 * max(50_000, 10 x estimate) unless the caller sets allowHighFee. All seven SDKs
 * use the same rule; the numbers below appear in the test of each tier.
 */
class F0071TerminalFeeBoundTest {

    private static final String SMALL = "76a914" + "bb".repeat(20) + "88ac";
    /** One 60,000-byte output: 60,062 bytes in total, so 6,007 sats at 100 sat/KB. */
    private static final String BIG = "6a" + "00".repeat(59_999);
    private static final String ARTIFACT = "{\"version\":\"runar-v0.1.0\",\"contractName\":\"Escrow\",\"script\":\"51\","
        + "\"abi\":{\"constructor\":{\"params\":[]},"
        + "\"methods\":[{\"name\":\"settle\",\"params\":[],\"isPublic\":true}]}}";

    private static void check(boolean refused, String name, long contractSats, String script, long payout,
                              long feeRate, Long feeCoin, List<Long> funding, boolean allowHighFee) {
        LocalSigner signer = new LocalSigner("00".repeat(31) + "03");
        MockProvider provider = new MockProvider();
        provider.setFeeRate(feeRate);
        RunarContract contract = RunarContract.fromUtxo(
            RunarArtifact.fromJson(ARTIFACT), new UTXO("d0".repeat(32), 0, contractSats, "51"));
        List<UTXO> coins = new java.util.ArrayList<>();
        for (long sats : funding) coins.add(new UTXO("fd".repeat(32), coins.size(), sats, SMALL));
        CallOptions opts = new CallOptions(
            null, List.of(new CallOptions.TerminalOutput(BigInteger.valueOf(payout), null, script)), coins)
            .withFeeUtxo(feeCoin == null ? null : new UTXO("fe".repeat(32), 0, feeCoin, SMALL))
            // A later wither must keep the flag.
            .withAllowHighFee(allowHighFee).withLocktime(null);
        if (!refused) {
            PreparedCall p = contract.prepareCallWithOptions("settle", List.of(), opts, provider, signer);
            assertTrue(p.txHex().contains(script), name);
            return;
        }
        String prepared = assertThrows(IllegalArgumentException.class, () ->
            contract.prepareCallWithOptions("settle", List.of(), opts, provider, signer), name).getMessage();
        assertTrue(prepared.contains("allowHighFee"), prepared);
        String called = assertThrows(IllegalArgumentException.class, () ->
            contract.callWithOptions("settle", List.of(), opts, provider, signer), name).getMessage();
        assertTrue(called.contains("allowHighFee"), called);
        assertTrue(provider.getBroadcastedTxs().isEmpty(), name);
    }

    @Test
    void feeFloor() {
        check(false, "the floor", 51_000, SMALL, 1_000, 100, null, List.of(), false);
        check(true, "more than the floor", 51_001, SMALL, 1_000, 100, null, List.of(), false);
        check(false, "a fee coin at the floor", 50_000, SMALL, 50_000, 100, 50_000L, List.of(), false);
        check(true, "a fee coin above the floor", 50_000, SMALL, 50_000, 100, 50_001L, List.of(), false);
        check(false, "funding coins the outputs use", 50_000, SMALL, 77_000, 100, 7_000L, List.of(20_000L), false);
        check(true, "surplus funding coins", 50_000, SMALL, 1, 100, null, List.of(20_000L, 7_000L), false);
    }

    @Test
    void tenTimesTheEstimate() {
        for (long rate : new long[] {100, 0, 1}) {
            check(false, "the bound at rate " + rate, 60_071, BIG, 1, rate, null, List.of(), false);
            check(true, "above the bound at rate " + rate, 60_072, BIG, 1, rate, null, List.of(), false);
        }
        check(false, "the bound at rate 500", 300_311, BIG, 1, 500, null, List.of(), false);
        check(true, "above the bound at rate 500", 300_312, BIG, 1, 500, null, List.of(), false);
    }

    @Test
    void overrideAndDust() {
        check(false, "any fee with allowHighFee", 5_000_000, SMALL, 1_000, 100, null, List.of(), true);
        check(false, "a dust call", 1, SMALL, 1, 100, null, List.of(), false);
        check(false, "a dust call with a fee coin", 1, SMALL, 1, 100, 20L, List.of(), false);
    }
}
