package runar

import (
	"strings"
	"testing"
)

// F-0321 (CL-BUG-238, AG-BUG-079): the OP_PUSH_TX preimage builder checked only
// inputIndex >= len(inputs). A negative inputIndex reached tx.Inputs[-1] and
// PANICKED the caller's process; a negative satoshis value was cast to uint64
// and committed as 2^64-1 sats; and a sighash type without the FORKID bit
// (0x01) or above one byte (0x141, silently masked to 0x41) was signed anyway.
//
// Proves: each hostile argument is refused with an error by both the signing
// entry point and the preimage-only entry point, with no panic, and the
// default / FORKID types the SDK actually uses still build.
// Does not prove: anything about codeSeparatorIndex validation (F-0322) or
// raw-tx parser hardening (F-0328); the parser here is go-sdk's.
const f0321TxHex = "01000000" +
	"01" +
	"1111111111111111111111111111111111111111111111111111111111111111" +
	"00000000" +
	"00" +
	"ffffffff" +
	"01" +
	"e803000000000000" +
	"0151" +
	"00000000"

func f0321NoPanic(t *testing.T, name string, f func() error) error {
	t.Helper()
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s: panicked instead of returning an error: %v", name, r)
			}
		}()
		err = f()
	}()
	return err
}

func TestF0321_HostileOpPushTxArgumentsAreRefused(t *testing.T) {
	cases := []struct {
		name    string
		idx     int
		sats    int64
		sigHash int
		mustSay string
	}{
		{"negative inputIndex", -1, 1000, 0x41, "input index"},
		{"negative satoshis", 0, -1, 0x41, "satoshis"},
		{"sighash without FORKID (0x01)", 0, 1000, 0x01, "sighash"},
		{"sighash above one byte (0x141)", 0, 1000, 0x141, "sighash"},
		{"negative sighash", 0, 1000, -1, "sighash"},
	}
	for _, c := range cases {
		err := f0321NoPanic(t, c.name+" (sign)", func() error {
			_, _, e := ComputeOpPushTxWithSigHash(f0321TxHex, c.idx, "51", c.sats, -1, c.sigHash)
			return e
		})
		if err == nil {
			t.Errorf("%s: ComputeOpPushTxWithSigHash accepted it", c.name)
		} else if !strings.Contains(strings.ToLower(err.Error()), c.mustSay) {
			t.Errorf("%s: refusal must name %q; got: %v", c.name, c.mustSay, err)
		}
		err = f0321NoPanic(t, c.name+" (preimage)", func() error {
			_, e := ComputeOpPushTxPreimageWithSigHash(f0321TxHex, c.idx, "51", c.sats, -1, c.sigHash)
			return e
		})
		if err == nil {
			t.Errorf("%s: ComputeOpPushTxPreimageWithSigHash accepted it", c.name)
		}
	}

	// The types the SDK really builds under still work (0 = default ALL|FORKID).
	for _, st := range []int{0, 0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3} {
		if _, _, err := ComputeOpPushTxWithSigHash(f0321TxHex, 0, "51", 1000, -1, st); err != nil {
			t.Errorf("sighash 0x%x must still be accepted: %v", st, err)
		}
	}
}
