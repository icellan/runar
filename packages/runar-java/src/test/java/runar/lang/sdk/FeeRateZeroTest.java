package runar.lang.sdk;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.math.BigInteger;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Fee rate 0 is a valid rate and a negative rate is refused, as in the
 * TypeScript SDK (user decision 2026-12-28).
 *
 * <p>Test proves: 0 gives fee 0 in the estimators, the coin selection, both
 * call builders and deploy; a negative rate is an IllegalArgumentException from
 * all of those and from a terminal call, with nothing broadcast.
 *
 * <p>Test does not prove: that a miner accepts a transaction without a fee.
 */
class FeeRateZeroTest {

    private static final String SCRIPT = "76a914" + "ff".repeat(20) + "88ac";
    private static final LocalSigner SIGNER = new LocalSigner("00".repeat(31) + "03");
    private static final RunarArtifact ARTIFACT = RunarArtifact.fromJson(
        "{\"version\":\"runar-v0.1.0\",\"contractName\":\"Escrow\",\"script\":\"51\","
            + "\"abi\":{\"constructor\":{\"params\":[]},"
            + "\"methods\":[{\"name\":\"settle\",\"params\":[],\"isPublic\":true}]}}");

    private static UTXO coin(String script) {
        return new UTXO("ab".repeat(32), 0, 100_000, script);
    }

    private static MockProvider provider(long rate) {
        MockProvider p = new MockProvider();
        p.setFeeRate(rate);
        p.addUtxo(SIGNER.address(), coin(ScriptUtils.buildP2PKHScript(SIGNER.address())));
        return p;
    }

    private static TransactionBuilder.CallTxResult call(long rate) {
        return TransactionBuilder.buildCallTransactionFull(
            coin("51"), "51", "51", 60_000, List.of(), List.of(), SIGNER.address(), rate);
    }

    private static TransactionBuilder.CallTxResult orderedCall(long rate) {
        return TransactionBuilder.buildCallTransactionFullOrdered(
            coin("51"), "51", List.of(new TransactionBuilder.ContractOutput(60_000, "51")), List.of(), List.of(),
            SIGNER.address(), rate, 0);
    }

    private static void refused(Executable e) {
        String message = assertThrows(IllegalArgumentException.class, e).getMessage();
        assertTrue(message.contains("invalid fee rate"), message);
    }

    @Test
    void rateZeroIsUsed() {
        assertEquals(0, FeeEstimator.estimateDeployFee(1, 25, 0));
        assertEquals(0, FeeEstimator.estimateCallFee(1, 0, 1, new int[] {25}, true, 0));
        assertEquals(1, UtxoSelector.selectLargestFirst(List.of(coin(SCRIPT), coin(SCRIPT)), 100_000, 25, 0).size());
        assertEquals(40_000, call(0).changeAmount());
        assertEquals(40_000, orderedCall(0).changeAmount());

        MockProvider p = provider(0);
        new RunarContract(ARTIFACT, List.of()).deploy(p, SIGNER, 100_000, null);
        assertEquals(1, p.getBroadcastedTxs().size());
    }

    @Test
    void aNegativeRateIsRefused() {
        refused(() -> FeeEstimator.estimateDeployFee(1, 25, -1));
        refused(() -> FeeEstimator.estimateCallFee(1, 0, 1, new int[] {25}, true, -1));
        refused(() -> UtxoSelector.selectLargestFirst(List.of(coin(SCRIPT)), 1, 25, -1));
        refused(() -> call(-1));
        refused(() -> orderedCall(-1));

        MockProvider p = provider(-1);
        refused(() -> new RunarContract(ARTIFACT, List.of()).deploy(p, SIGNER, 50_000, null));
        RunarContract c = RunarContract.fromUtxo(ARTIFACT, new UTXO("d0".repeat(32), 0, 60_000, "51"));
        CallOptions terminal = new CallOptions(
            null, List.of(new CallOptions.TerminalOutput(BigInteger.ONE, null, SCRIPT)), List.of());
        refused(() -> c.callWithOptions("settle", List.of(), terminal, p, SIGNER));
        assertTrue(p.getBroadcastedTxs().isEmpty());
    }
}
