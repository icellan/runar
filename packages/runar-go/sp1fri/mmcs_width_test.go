package sp1fri

import (
	"strings"
	"testing"
)

// F-0019: VerifyBatch took a per-matrix Width in Dimensions and never compared
// it with the row it was handed. Matrices of the same height are hashed into
// one leaf as the plain concatenation of their rows, so the digest does not
// record where one row ends and the next begins. A prover could therefore
// move that boundary: the commitment to A (width 3) and B (width 2) also
// opens as A = 4 values, B = 1 value, and a caller that trusts the declared
// widths reads a column of B out of a position the commitment bound to A.
//
// The batch here is A (3 x 2) and B (2 x 2), same height, committed jointly:
//
//	leaf_i = H(A[i] || B[i])   i in 0..2
//	root   = C(leaf_0, leaf_1)
//
// What these tests prove: for that batch and the honest single-root
// commitment, VerifyBatch rejects an opening whose rows are the honest rows
// with the A/B boundary moved one element either way (same leaf preimage, so
// the digest check alone accepts it), rejects it on the width check and not on
// an incidental digest mismatch, and still accepts the honest opening at both
// indices.
//
// What they do not prove: that sp1fri.Verify / VerifyWithConfig were
// exploitable through this. They were not: openInput compared every opened
// row against the verifier-pinned evaluation count after VerifyBatch returned,
// and the FRI commit-phase caller builds its row at a fixed length. The defect
// was in the exported VerifyBatch contract, where a declared Width was
// silently ignored. Nothing here covers the proof-depth, cap-size or
// unbound-matrix checks; those are F-0011's (mmcs_shape_test.go).

func f0019Batch() (a, b [][]uint32, dims []Dimensions, commit []KbDigest, proof func(int) []KbDigest) {
	a = [][]uint32{{1, 2, 3}, {4, 5, 6}}
	b = [][]uint32{{21, 22}, {23, 24}}
	dims = []Dimensions{{Width: 3, Height: 2}, {Width: 2, Height: 2}}
	var leaves [2][8]uint32
	for i := range leaves {
		leaves[i] = Poseidon2HashSlice(append(append([]uint32{}, a[i]...), b[i]...))
	}
	commit = []KbDigest{f0011Mont(Poseidon2Compress(leaves[0], leaves[1]))}
	proof = func(index int) []KbDigest { return []KbDigest{f0011Mont(leaves[index^1])} }
	return
}

// Positive control: the width check does not reject what a real prover sends.
func TestVerifyBatchAcceptsHonestSameHeightOpening(t *testing.T) {
	a, b, dims, commit, proof := f0019Batch()
	for index := 0; index < 2; index++ {
		opened := [][]uint32{a[index], b[index]}
		if err := VerifyBatch(commit, dims, uint64(index), opened, proof(index)); err != nil {
			t.Errorf("honest opening at index %d rejected: %v", index, err)
		}
	}
}

// Same leaf preimage, boundary between A's row and B's row moved by one.
func TestVerifyBatchRejectsShiftedRowBoundary(t *testing.T) {
	a, b, dims, commit, proof := f0019Batch()
	const index = 1
	flat := append(append([]uint32{}, a[index]...), b[index]...)

	for _, split := range []int{4, 2} { // A one too wide; A one too narrow
		opened := [][]uint32{flat[:split], flat[split:]}
		err := VerifyBatch(commit, dims, index, opened, proof(index))
		if err == nil {
			t.Errorf("split %d/%d: VerifyBatch ACCEPTED rows %v for declared widths 3/2",
				split, len(flat)-split, opened)
			continue
		}
		if !strings.Contains(err.Error(), "width") {
			t.Errorf("split %d/%d: rejected, but not by the width check: %v", split, len(flat)-split, err)
		}
	}
}
