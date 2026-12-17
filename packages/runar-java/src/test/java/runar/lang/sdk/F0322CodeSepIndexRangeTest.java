package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0322 (CL-BUG-238, AG-BUG-079): {@link RunarContract#subscriptAfterCodeSep}
 * computed {@code (codeSepIdx + 1) * 2} before range-checking it. For
 * {@code Integer.MAX_VALUE} that wraps to 0, the "past the end" check passes and
 * the UNTRIMMED subscript is returned as the scriptCode; a negative index
 * throws StringIndexOutOfBoundsException instead of a clear refusal.
 *
 * <p>Proves: both are refused with IllegalArgumentException naming
 * codeSeparatorIndex; an in-range index still trims. Does not prove: that the
 * byte at an in-range index is OP_CODESEPARATOR (0xab). That check is NOT
 * added: other tiers pin preimages built at in-range non-0xab offsets, so it
 * needs a user decision.
 */
class F0322CodeSepIndexRangeTest {

    @Test
    void outOfDomainIndexIsRefused() {
        for (int idx : new int[] {Integer.MAX_VALUE, Integer.MAX_VALUE - 1, -1, -2, Integer.MIN_VALUE}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> RunarContract.subscriptAfterCodeSep("ab51", idx), "codeSepIdx " + idx);
            assertTrue(e.getMessage().contains("codeSeparatorIndex"), e.getMessage());
        }
    }

    @Test
    void inRangeIndexStillTrims() {
        assertEquals("51", RunarContract.subscriptAfterCodeSep("ab51", 0));
    }
}
