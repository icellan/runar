package runar.lang.sdk;

/**
 * Actual-script-size-aware fee estimation. Parity with Go
 * {@code EstimateDeployFee} / fee math inside {@code BuildCallTransaction}.
 *
 * <p>Fee rate is satoshis per 1000 bytes. BSV default is 100. 0 is a valid rate;
 * a negative one is an {@link IllegalArgumentException}.
 */
public final class FeeEstimator {

    /** P2PKH input: prevTxid(32)+index(4)+scriptSig(~107)+sequence(4)+varint(1). */
    public static final int P2PKH_INPUT_SIZE = 148;
    /** P2PKH output: satoshis(8)+varint(1)+script(25). */
    public static final int P2PKH_OUTPUT_SIZE = 34;
    /** version(4)+input varint(1)+output varint(1)+locktime(4). */
    public static final int TX_OVERHEAD = 10;
    public static final long DEFAULT_FEE_RATE = 100L;

    private FeeEstimator() {}

    /** {@code ceil(txSize * feeRate / 1000)}. */
    private static long feeForSize(long txSize, long feeRate) {
        requireFeeRate(feeRate);
        return (txSize * feeRate + 999) / 1000;
    }

    /** Refuses a negative fee rate; 0 is a valid rate. */
    static void requireFeeRate(long feeRate) {
        if (feeRate < 0) {
            throw new IllegalArgumentException(
                "invalid fee rate " + feeRate + ": expected a non-negative number of sats/KB");
        }
    }

    /**
     * Estimates the total fee for a contract deployment tx with N P2PKH
     * inputs, a contract output of the given locking-script length, and
     * a P2PKH change output.
     */
    public static long estimateDeployFee(int numInputs, int lockingScriptByteLen, long feeRate) {
        long inputsSize = (long) numInputs * P2PKH_INPUT_SIZE;
        long contractOutputSize = 8L + varIntByteSize(lockingScriptByteLen) + lockingScriptByteLen;
        long txSize = TX_OVERHEAD + inputsSize + contractOutputSize + P2PKH_OUTPUT_SIZE;
        return feeForSize(txSize, feeRate);
    }

    /** What a terminal call may always burn as fee (F-0071). */
    public static final long TERMINAL_FEE_FLOOR_SATS = 50_000L;
    /** Above the floor, a terminal call may pay this many times the estimated fee (F-0071). */
    static final long TERMINAL_FEE_MULTIPLE = 10L;

    /**
     * The highest fee a terminal call with terminalOutputs may pay without
     * {@link CallOptions#allowHighFee} (F-0071). Identical in all seven SDKs:
     * {@code max(50_000, 10 * ceil(txSizeBytes * max(feeRate, 100) / 1000))}.
     *
     * <p>The estimate is the one the builders use (size times sat/KB). A
     * provider rate below the 100 sat/KB default does not lower the bound, so a
     * caller who pays the default rate for a large script is never refused.
     */
    public static long terminalFeeBound(int txSizeBytes, long feeRate) {
        requireFeeRate(feeRate);
        long estimate = (txSizeBytes * Math.max(feeRate, DEFAULT_FEE_RATE) + 999) / 1000;
        return Math.max(TERMINAL_FEE_FLOOR_SATS, TERMINAL_FEE_MULTIPLE * estimate);
    }

    /** Size of a Bitcoin varint encoding of {@code n}. */
    public static int varIntByteSize(long n) {
        if (n < 0xfdL) return 1;
        if (n <= 0xffffL) return 3;
        if (n <= 0xffffffffL) return 5;
        return 9;
    }

    /** Estimates fee for a call tx with actual-size inputs and outputs. */
    public static long estimateCallFee(
        int contractInputScriptLen,
        int extraContractInputsScriptLen,
        int p2pkhFundingInputs,
        int[] contractOutputScriptLens,
        boolean withChange,
        long feeRate
    ) {
        long inputsSize = 0;
        inputsSize += 32 + 4 + varIntByteSize(contractInputScriptLen) + contractInputScriptLen + 4L;
        inputsSize += extraContractInputsScriptLen; // already-computed total
        inputsSize += (long) p2pkhFundingInputs * P2PKH_INPUT_SIZE;

        long outputsSize = 0;
        for (int len : contractOutputScriptLens) {
            outputsSize += 8L + varIntByteSize(len) + len;
        }
        if (withChange) outputsSize += P2PKH_OUTPUT_SIZE;

        long txSize = TX_OVERHEAD + inputsSize + outputsSize;
        return feeForSize(txSize, feeRate);
    }
}
