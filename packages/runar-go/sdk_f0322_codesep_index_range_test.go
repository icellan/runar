package runar

import (
	"math"
	"strings"
	"testing"
)

// F-0322 (CL-BUG-238, AG-BUG-079): codeSeparatorIndex was range-checked only
// as `(idx+1)*2 > len(subscript)`. An index below -1 was silently treated as
// "no separator" (the untrimmed subscript was signed), and math.MaxInt
// overflowed the arithmetic to trimPos 0, so the check passed and the
// UNTRIMMED subscript was signed for an offset that is not in the script.
//
// Proves: an index below -1 and an index whose arithmetic would overflow are
// refused by both entry points, naming codeSeparatorIndex, with no panic.
// Does not prove: that the byte at an in-range index is OP_CODESEPARATOR
// (0xab). That check is NOT added here: existing tests pin preimages built at
// in-range offsets that are not 0xab (TestR178_InRangeCodeSeparatorIndexStillTrims).
func TestF0322_OutOfDomainCodeSeparatorIndexIsRefused(t *testing.T) {
	for _, idx := range []int{-2, -100, math.MinInt, math.MaxInt, math.MaxInt - 1} {
		err := f0321NoPanic(t, "sign", func() error {
			_, _, e := ComputeOpPushTxWithSigHash(f0321TxHex, 0, "ab51", 1000, idx, 0x41)
			return e
		})
		if err == nil {
			t.Errorf("codeSeparatorIndex %d was accepted", idx)
		} else if !strings.Contains(err.Error(), "codeSeparatorIndex") {
			t.Errorf("codeSeparatorIndex %d: refusal must name it; got: %v", idx, err)
		}
		err = f0321NoPanic(t, "preimage", func() error {
			_, e := ComputeOpPushTxPreimageWithSigHash(f0321TxHex, 0, "ab51", 1000, idx, 0x41)
			return e
		})
		if err == nil {
			t.Errorf("preimage path: codeSeparatorIndex %d was accepted", idx)
		}
	}
	// -1 (none) and an in-range index still work.
	for _, idx := range []int{-1, 0} {
		if _, _, err := ComputeOpPushTxWithSigHash(f0321TxHex, 0, "ab51", 1000, idx, 0x41); err != nil {
			t.Errorf("codeSeparatorIndex %d must still be accepted: %v", idx, err)
		}
	}
}
