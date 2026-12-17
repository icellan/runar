package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * X-0043: {@link RunarContract#subscriptAfterCodeSep} (the Java tier's
 * OP_PUSH_TX scriptCode trim, used by every signing path and by
 * {@link SimulatedSpend}) accepted any in-range codeSeparatorIndex, whether or
 * not the byte there is an OP_CODESEPARATOR. A wrong but in-range index
 * produced a preimage over a scriptCode the node never computes. The index
 * must now be one of the separators {@link RunarContract#findCodesepOffsets}
 * finds, so a 0xab byte inside push data does not count.
 *
 * <p>Proves: a non-separator opcode and a 0xab inside push data are refused; a
 * real separator is accepted and the bytes after it are returned.
 *
 * <p>Does not prove: anything about the callers that compute the index. An
 * index on the last byte still returns "" here (R-178 pins that) and is
 * refused later by {@link OpPushTx#preimage} with the empty-subscript message.
 */
class X0043CodeSepIsSeparatorTest {

    @Test
    void aNonSeparatorOpcodeIsRefused() {
        // P2PKH: byte 0 is OP_DUP (0x76), byte 2 is the push length 0x14.
        String p2pkh = "76a914" + "00".repeat(20) + "88ac";
        for (int idx : new int[] {0, 2}) {
            IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class,
                () -> RunarContract.subscriptAfterCodeSep(p2pkh, idx),
                "index " + idx + " (not a separator) was accepted");
            assertTrue(e.getMessage().contains("is not an OP_CODESEPARATOR"), e.getMessage());
        }
    }

    @Test
    void aSeparatorByteInsidePushDataIsRefused() {
        // 01 ab = push one byte 0xab; byte 1 is 0xab but it is data.
        IllegalArgumentException e = assertThrows(
            IllegalArgumentException.class,
            () -> RunarContract.subscriptAfterCodeSep("01ab51", 1));
        assertTrue(e.getMessage().contains("is not an OP_CODESEPARATOR"), e.getMessage());
    }

    @Test
    void aRealSeparatorIsAccepted() {
        // 51 ab 51: OP_1 OP_CODESEPARATOR OP_1; the scriptCode is the trailing "51".
        assertEquals("51", RunarContract.subscriptAfterCodeSep("51ab51", 1));
    }
}
