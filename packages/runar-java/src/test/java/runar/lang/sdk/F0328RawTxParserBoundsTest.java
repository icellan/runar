package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0328 (CL-BUG-361 / R04269, AG-BUG-079): {@link RawTxParser} narrowed every
 * varint with {@code (int)} and multiplied script lengths by 2 in int
 * arithmetic, with no bounds check of its own:
 * <ul>
 *   <li>an input count of 2^32 narrowed to 0, so a transaction with inputs
 *       parsed as having none;</li>
 *   <li>a script length of 2^31 became {@code Integer.MIN_VALUE * 2 == 0}, so
 *       the script was read as empty and the following bytes were misread;</li>
 *   <li>bytes after the locktime were ignored.</li>
 * </ul>
 * Proves: each of these, plus a u64::MAX script length and a truncated tx, is
 * refused with IllegalArgumentException, and a well-formed tx still round-trips
 * through {@link RawTx#toHex()}.
 * Does not prove: anything about the Go/TS/Zig tiers, whose parsers are upstream
 * SDKs.
 */
class F0328RawTxParserBoundsTest {

    private static String goodTx() {
        RawTx tx = new RawTx();
        tx.version = 1;
        tx.locktime = 0;
        tx.addInput("11".repeat(32), 0, "");
        tx.addOutput(1_000L, "51");
        return tx.toHex();
    }

    @Test
    void hostileLengthsAndTrailingBytesAreRefused() {
        String in = "00".repeat(32) + "00000000";
        String[] hostile = {
            // input count 2^32 (narrowed to 0 before)
            "01000000" + "ff0000000001000000" + "00" + "00000000",
            // scriptSig length 2^31 (int * 2 == 0 before)
            "01000000" + "01" + in + "fe00000080" + "ffffffff" + "01" + "e803000000000000" + "0151" + "00000000",
            // scriptSig length u64::MAX
            "01000000" + "01" + in + "ff" + "ff".repeat(8),
            // trailing byte after the locktime
            goodTx() + "00",
            // truncated
            goodTx().substring(0, goodTx().length() - 2),
        };
        for (String hex : hostile) {
            assertThrows(IllegalArgumentException.class, () -> RawTxParser.parse(hex), hex);
        }
    }

    @Test
    void wellFormedTxStillRoundTrips() {
        String hex = goodTx();
        assertEquals(hex, RawTxParser.parse(hex).toHex());
    }
}
