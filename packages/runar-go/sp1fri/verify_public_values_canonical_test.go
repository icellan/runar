package sp1fri

import (
	"fmt"
	"strings"
	"testing"
)

// TestVerifyRefusesNonCanonicalPublicValues pins F-0067: every public value
// handed to Verify / VerifyWithConfig must be a canonical KoalaBear element
// (0 <= v < KbPrime).
//
// Attack: the transcript (DuplexChallenger -> Poseidon2) and the AIR lift
// (Ext4FromBase) both work mod p, so v and v+p are the same field element.
// Before the fix the genuine minimal-guest proof for (0, 1, 21) was ALSO
// accepted for (0, 1, 21+p), (p, 1, 21) and (0, 1+p, 21). An off-chain
// consumer that reads the claimed outputs as u32 would then be shown an
// accepted proof for a value that was never proven.
//
// What this proves:
//   - every value in [p, 2^32) (p, p+1, the aliases of the honest values,
//     2^32-1) at every one of the three public-value positions is refused,
//     and refused by the canonical-range gate (error names the index), not
//     by some later accidental check;
//   - 0 and p-1 pass the gate (p-1 then fails later on the OOD check because
//     it is the wrong value for this proof, which is the expected rejection
//     point for a canonical-but-wrong value);
//   - the honest (0, 1, 21) still verifies, and canonical wrong values
//     (0, 1, 22) and (1, 1, 21) are still rejected.
//
// What this does not prove: anything about the on-chain covenant's handling
// of the public-values ByteString (that is a separate script-side gate), and
// nothing about the evm-guest fixture beyond its shared VerifyWithConfig path.
// Public values are typed []uint32, so widths above 32 bits cannot reach
// Verify at all; 2^32-1 is the widest representable input.
func TestVerifyRefusesNonCanonicalPublicValues(t *testing.T) {
	honest := []uint32{0, 1, 21}

	// Non-vacuity control: the honest vector verifies.
	if err := Verify(loadMinimalGuestProof(t), honest); err != nil {
		t.Fatalf("Verify rejected the honest minimal-guest public values: %v", err)
	}

	nonCanonical := []uint32{
		KbPrime,
		KbPrime + 1,
		0xFFFFFFFF,
	}
	for idx := 0; idx < 3; idx++ {
		// The exact alias of the honest value at this position (v + p).
		aliases := append([]uint32{honest[idx] + KbPrime}, nonCanonical...)
		for _, bad := range aliases {
			pis := append([]uint32(nil), honest...)
			pis[idx] = bad
			name := fmt.Sprintf("pv[%d]=%d", idx, bad)
			t.Run(name, func(t *testing.T) {
				err := Verify(loadMinimalGuestProof(t), pis)
				if err == nil {
					t.Fatalf("Verify ACCEPTED non-canonical public values %v "+
						"(%d >= KbPrime aliases %d)", pis, bad, uint64(bad)-uint64(KbPrime))
				}
				want := fmt.Sprintf("public value [%d]", idx)
				if !strings.Contains(err.Error(), "non-canonical") || !strings.Contains(err.Error(), want) {
					t.Fatalf("rejected at the wrong point: want a non-canonical %q error, got: %v", want, err)
				}
				// VerifyWithConfig is the public entry point Verify delegates to;
				// it must refuse the same input on its own.
				if err := VerifyWithConfig(loadMinimalGuestProof(t), pis, minimalGuestConfig); err == nil {
					t.Fatalf("VerifyWithConfig ACCEPTED non-canonical public values %v", pis)
				}
			})
		}
	}

	// Canonical boundary values pass the gate. p-1 and 0 are canonical but
	// wrong for this proof, so they must be rejected later — never by the gate.
	for _, pis := range [][]uint32{
		{KbPrime - 1, 1, 21},
		{0, KbPrime - 1, 21},
		{0, 1, KbPrime - 1},
		{0, 0, 21},
		{0, 1, 0},
	} {
		err := Verify(loadMinimalGuestProof(t), pis)
		if err == nil {
			t.Fatalf("Verify accepted canonical-but-wrong public values %v", pis)
		}
		if strings.Contains(err.Error(), "non-canonical") {
			t.Fatalf("canonical public values %v refused by the canonical-range gate: %v", pis, err)
		}
	}

	// Canonical wrong values are still rejected (pre-existing behaviour).
	for _, pis := range [][]uint32{{0, 1, 22}, {1, 1, 21}} {
		if err := Verify(loadMinimalGuestProof(t), pis); err == nil {
			t.Fatalf("Verify accepted wrong public values %v", pis)
		}
	}
}
