package sp1fri

import (
	"strings"
	"testing"
)

// F-0011: VerifyBatch hashed exactly as many levels as the proof supplied and
// then indexed the cap with whatever index bits were left. Nothing tied the
// proof depth to the tree height, nothing pinned the cap to the single root
// the SP1 v6.0.2 config uses (cap height 0), and nothing checked that every
// matrix of the batch had been hashed in. The commitment is PROVER-authored,
// so each case below builds a commitment the prover is free to send and shows
// the verifier accepting an opening shape the config does not allow.
//
// The batch is two matrices committed jointly: A (height 4) and B (height 2).
// Honest tree, as Plonky3's MerkleTreeMmcs builds it:
//
//	leaf_i  = H(A[i])                      i in 0..4
//	node_j  = C(C(leaf_2j, leaf_2j+1), H(B[j]))   j in 0..2   (B injected here)
//	root    = C(node_0, node_1)
//
// What these tests prove: for that batch, VerifyBatch rejects (a) a cap wider
// than one digest with an empty proof, under which B's row is never hashed and
// the same commitment opens B to two different rows, (b) a two-digest cap with
// a proof one level short, (c) a proof one sibling longer than the tree, and
// still accepts the honest opening at every index. Each rejection is asserted
// on the specific shape error, not on an incidental digest mismatch.
//
// What they do not prove: that VerifyBatch is sound against digest-level
// forgeries (Poseidon2 collision resistance is assumed); anything about row
// widths, which VerifyBatch still does not check (callers pass Width 0 and
// check widths themselves); the maxHeight == 1 edge (depth 0), which is only
// reasoned about, not exercised; or that Verify/VerifyWithConfig were
// exploitable — both batches they pass are single-height, where a wide cap is
// still a binding vector commitment.

func f0011Mont(d [8]uint32) KbDigest {
	var out KbDigest
	for i, v := range d {
		out[i] = KbFromCanonical(v)
	}
	return out
}

type f0011Tree struct {
	a, b   [][]uint32
	leaves [4][8]uint32
	lower  [2][8]uint32 // C(leaf_2j, leaf_2j+1), before B is injected
	nodes  [2][8]uint32
	root   [8]uint32
	dims   []Dimensions
}

func f0011Build() *f0011Tree {
	tr := &f0011Tree{
		a:    [][]uint32{{1, 2, 3}, {4, 5, 6}, {7, 8, 9}, {10, 11, 12}},
		b:    [][]uint32{{21, 22}, {23, 24}},
		dims: []Dimensions{{Width: 3, Height: 4}, {Width: 2, Height: 2}},
	}
	for i := range tr.leaves {
		tr.leaves[i] = Poseidon2HashSlice(tr.a[i])
	}
	for j := range tr.nodes {
		tr.lower[j] = Poseidon2Compress(tr.leaves[2*j], tr.leaves[2*j+1])
		tr.nodes[j] = Poseidon2Compress(tr.lower[j], Poseidon2HashSlice(tr.b[j]))
	}
	tr.root = Poseidon2Compress(tr.nodes[0], tr.nodes[1])
	return tr
}

// honestProof returns the sibling path for row `index` of A.
func (tr *f0011Tree) honestProof(index int) []KbDigest {
	return []KbDigest{f0011Mont(tr.leaves[index^1]), f0011Mont(tr.nodes[(index>>1)^1])}
}

func f0011MustRejectShape(t *testing.T, label string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: VerifyBatch ACCEPTED an opening whose shape the config does not allow", label)
		return
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("%s: rejected, but not by the shape check (want %q): %v", label, want, err)
	}
}

// Positive control: the honest opening verifies at every index, so the shape
// checks do not reject what a real prover sends.
func TestVerifyBatchAcceptsHonestMixedHeightOpening(t *testing.T) {
	tr := f0011Build()
	commit := []KbDigest{f0011Mont(tr.root)}
	for index := 0; index < 4; index++ {
		opened := [][]uint32{tr.a[index], tr.b[index>>1]}
		if err := VerifyBatch(commit, tr.dims, uint64(index), opened, tr.honestProof(index)); err != nil {
			t.Errorf("honest opening at index %d rejected: %v", index, err)
		}
	}
}

// The prover sends the four leaf digests as the "cap" and an empty proof. The
// loop runs zero times, so B is never hashed: the same commitment and index
// accept two different rows for B. The commitment does not bind B at all.
func TestVerifyBatchRejectsOversizedCapWithEmptyProof(t *testing.T) {
	tr := f0011Build()
	commit := make([]KbDigest, 4)
	for i := range commit {
		commit[i] = f0011Mont(tr.leaves[i])
	}
	const index = 2
	for _, bRow := range [][]uint32{tr.b[1], {999, 1000}} {
		opened := [][]uint32{tr.a[index], bRow}
		err := VerifyBatch(commit, tr.dims, index, opened, nil)
		f0011MustRejectShape(t, "4-digest cap, empty proof", err, "single-root cap")
	}
}

// Same commit shape the config pins (one digest), but the proof is empty and
// one level short: neither may reach the digest comparison.
func TestVerifyBatchRejectsTruncatedProof(t *testing.T) {
	tr := f0011Build()
	const index = 3
	opened := [][]uint32{tr.a[index], tr.b[index>>1]}
	root := []KbDigest{f0011Mont(tr.root)}

	f0011MustRejectShape(t, "empty proof",
		VerifyBatch(root, tr.dims, index, opened, nil), "proof depth")
	f0011MustRejectShape(t, "proof one level short",
		VerifyBatch(root, tr.dims, index, opened, tr.honestProof(index)[:1]), "proof depth")

	// Two-digest cap = the two nodes under the root, proof one level short.
	// Accepted before the fix: one level is hashed, B is injected, and the
	// leftover index bit selects the cap entry.
	cap2 := []KbDigest{f0011Mont(tr.nodes[0]), f0011Mont(tr.nodes[1])}
	f0011MustRejectShape(t, "2-digest cap, proof one level short",
		VerifyBatch(cap2, tr.dims, index, opened, tr.honestProof(index)[:1]), "single-root cap")
}

// The prover commits to C(root, X) and appends X to the path: a tree one level
// taller than the tallest matrix. Accepted before the fix.
func TestVerifyBatchRejectsExtraSibling(t *testing.T) {
	tr := f0011Build()
	x := Poseidon2HashSlice([]uint32{42})
	commit := []KbDigest{f0011Mont(Poseidon2Compress(tr.root, x))}
	const index = 1
	opened := [][]uint32{tr.a[index], tr.b[index>>1]}
	proof := append(tr.honestProof(index), f0011Mont(x))
	f0011MustRejectShape(t, "one extra sibling",
		VerifyBatch(commit, tr.dims, index, opened, proof), "proof depth")
}
