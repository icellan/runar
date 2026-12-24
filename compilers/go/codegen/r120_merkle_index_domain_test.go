package codegen

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"testing"
)

// ---------------------------------------------------------------------------
// R-120 -- the Merkle index was a completely unbounded witness, and the proof
// remainder was dropped without ever being looked at.
//
// `emitMerkleRoot` unrolls `depth` levels and reads bit i of the index at level
// i. Bits at or above `depth` are never consulted; the index is then simply
// dropped. So for depth 4, `index`, `index + 16`, `index + 4096` and a NEGATIVE
// index all walk the identical path and produce the identical root. Measured on
// the go-sdk interpreter before the gate landed, at depth 2:
//
//	merkleRoot(idx=1)    -> 5306f72f...6ee0f336
//	merkleRoot(idx=5)    -> 5306f72f...6ee0f336
//	merkleRoot(idx=1025) -> 5306f72f...6ee0f336
//	merkleRoot(idx=-1)   -> 5306f72f...6ee0f336
//
// A contract that authenticates "leaf L sits at position i of the tree rooted
// at R" therefore authenticates nothing about i beyond its low `depth` bits:
// one accepted proof is simultaneously a proof for every index congruent to it
// mod 2^depth. Where the index is the thing being committed to -- a UTXO set
// slot, a nullifier position, a FRI query index -- that is the whole property.
//
// The proof blob had the same shape of hole. Each level OP_SPLITs 32 bytes off
// the front; whatever is left over after the last level is dropped unexamined,
// so a proof of 32*depth + k bytes is accepted for every k >= 0 and yields the
// same root as the correctly-sized one. Measured, depth 2: proof lengths 64,
// 65, 96 and 128 all returned 5306f72f...6ee0f336.
//
// Two gates, both aborting -- `merkleRootSha256` / `merkleRootHash256` are
// VALUE builtins, and the policy CL-BUG-095 set (predicates clamp and flag,
// value producers OP_VERIFY) puts them on the aborting side:
//
//	prologue:  OP_DUP <0> <2^depth> OP_WITHIN OP_VERIFY   -- index in domain
//	epilogue:  OP_SIZE <0> OP_NUMEQUALVERIFY              -- proof fully consumed
//
// A SHORT proof already aborted inside OP_SPLIT ("n is larger than length of
// array"), so only the over-long direction needed closing.
// ---------------------------------------------------------------------------

// merkleRootRef is the off-chain reference: the same walk the emitted script
// performs, so a control that accepts is proved to compute the RIGHT root and
// not merely to run without error.
func merkleRootRef(leaf []byte, proof []byte, index int64, depth int, double bool) []byte {
	cur := append([]byte{}, leaf...)
	for i := 0; i < depth; i++ {
		sib := proof[i*32 : (i+1)*32]
		var buf []byte
		if (index>>uint(i))&1 == 1 {
			buf = append(append([]byte{}, sib...), cur...)
		} else {
			buf = append(append([]byte{}, cur...), sib...)
		}
		h := sha256.Sum256(buf)
		if double {
			h = sha256.Sum256(h[:])
		}
		cur = h[:]
	}
	return cur
}

type merkleVariant struct {
	name   string
	emit   func(func(StackOp), int)
	double bool
}

var merkleVariants = []merkleVariant{
	{"sha256", EmitMerkleRootSha256, false},
	{"hash256", EmitMerkleRootHash256, true},
}

// runMerkle builds `push leaf, push proof, push index, <merkle>, push want,
// OP_EQUAL` and returns whether the script ACCEPTED. Classification is by the
// interpreter's error, never by prose.
func runMerkle(t *testing.T, v merkleVariant, depth int, leaf, proof []byte, index *big.Int, want []byte) bool {
	t.Helper()
	ops := []StackOp{
		{Op: "push", Value: PushValue{Kind: "bytes", Bytes: leaf}},
		{Op: "push", Value: PushValue{Kind: "bytes", Bytes: proof}},
		{Op: "push", Value: PushValue{Kind: "bigint", BigInt: index}},
	}
	ops = append(ops, gatherOps(func(e func(StackOp)) { v.emit(e, depth) })...)
	ops = append(ops,
		StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: want}},
		StackOp{Op: "opcode", Code: "OP_EQUAL"},
	)
	return BuildAndExecuteOps(ops) == nil
}

func merkleInputs(depth int) (leaf []byte, proof []byte) {
	leaf = make([]byte, 32)
	leaf[31] = 0xaa
	proof = make([]byte, 32*depth)
	for i := 0; i < depth; i++ {
		proof[i*32+31] = byte(i + 1)
	}
	return
}

// TestR120_MerkleIndexOutOfDomainIsRejected -- the finding itself. An index
// carrying any bit at or above `depth` must not verify.
func TestR120_MerkleIndexOutOfDomainIsRejected(t *testing.T) {
	const depth = 3
	leaf, proof := merkleInputs(depth)

	for _, v := range merkleVariants {
		t.Run(v.name, func(t *testing.T) {
			for _, idx := range []int64{1, 3, 5, 7} {
				want := merkleRootRef(leaf, proof, idx, depth, v.double)

				// CONTROL WITH TEETH: the legitimate index must still verify,
				// against the independently computed root.
				if !runMerkle(t, v, depth, leaf, proof, big.NewInt(idx), want) {
					t.Fatalf("control: index %d must still verify against root %s",
						idx, hex.EncodeToString(want))
				}

				// The attack: the same index with a high bit set. Before the
				// gate every one of these returned the SAME root.
				for _, add := range []int64{8, 16, 1024, 1 << 40} {
					alias := idx + add
					if runMerkle(t, v, depth, leaf, proof, big.NewInt(alias), want) {
						t.Errorf("index %d (= %d + 2^k) verified against the root of index %d",
							alias, idx, idx)
					}
				}
			}

			// A negative index is out of domain on the other side. OP_WITHIN's
			// lower bound is what catches it.
			want0 := merkleRootRef(leaf, proof, 0, depth, v.double)
			for _, neg := range []int64{-1, -8, -1024} {
				if runMerkle(t, v, depth, leaf, proof, big.NewInt(neg), want0) {
					t.Errorf("negative index %d verified", neg)
				}
			}
		})
	}
}

// TestR120_MerkleIndexDomainBoundIsExact -- the bound is 2^depth, pinned on
// both sides, so an over-strict gate reddens here.
func TestR120_MerkleIndexDomainBoundIsExact(t *testing.T) {
	for _, depth := range []int{1, 2, 4} {
		leaf, proof := merkleInputs(depth)
		maxIdx := int64(1)<<uint(depth) - 1

		// Every index in [0, 2^depth) must verify against its own root.
		for idx := int64(0); idx <= maxIdx; idx++ {
			want := merkleRootRef(leaf, proof, idx, depth, false)
			if !runMerkle(t, merkleVariants[0], depth, leaf, proof, big.NewInt(idx), want) {
				t.Errorf("depth %d: in-domain index %d was rejected", depth, idx)
			}
		}
		// 2^depth itself is the first rejected value.
		want0 := merkleRootRef(leaf, proof, 0, depth, false)
		if runMerkle(t, merkleVariants[0], depth, leaf, proof, big.NewInt(1<<uint(depth)), want0) {
			t.Errorf("depth %d: index 2^depth was accepted", depth)
		}
	}
}

// TestR120_MerkleOverlongProofIsRejected -- the leftover-proof drop. A proof
// blob longer than 32*depth used to be accepted with the surplus discarded.
func TestR120_MerkleOverlongProofIsRejected(t *testing.T) {
	const depth = 3
	leaf, proof := merkleInputs(depth)

	for _, v := range merkleVariants {
		t.Run(v.name, func(t *testing.T) {
			want := merkleRootRef(leaf, proof, 5, depth, v.double)

			// CONTROL: the exactly-sized proof verifies.
			if !runMerkle(t, v, depth, leaf, proof, big.NewInt(5), want) {
				t.Fatalf("control: exact-length proof must verify")
			}

			for _, extra := range []int{1, 2, 31, 32, 64, 97} {
				long := append(append([]byte{}, proof...), make([]byte, extra)...)
				if runMerkle(t, v, depth, leaf, long, big.NewInt(5), want) {
					t.Errorf("proof of %d bytes (%d too many) verified", len(long), extra)
				}
			}

			// A SHORT proof was already rejected by OP_SPLIT; pin that it stays
			// rejected rather than becoming an accept.
			for _, missing := range []int{1, 32} {
				short := proof[:len(proof)-missing]
				if runMerkle(t, v, depth, leaf, short, big.NewInt(5), want) {
					t.Errorf("proof of %d bytes (%d too few) verified", len(short), missing)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// F-0938 -- leaf shape and proof-length attacks on merkleRootSha256 / Hash256.
//
// The R-120 tests above cover index aliasing, negative indices and over-long
// proofs. The Merkle script does not check the leaf's length and consumes
// exactly `depth` 32-byte siblings, so these presentations of an INTERIOR node
// as a leaf must be refused by the root comparison or by OP_SPLIT:
//
//   - N(4,5) as the leaf with the two-level proof that really leads from it to
//     the root, spent at depth 3 (the proof is 64 bytes, depth 3 needs 96:
//     OP_SPLIT aborts), and with that proof zero-padded to 96 bytes (the walk
//     completes and the root does not match);
//   - the 64-byte concatenation L4||L5 as the leaf;
//   - 31-byte, 33-byte and empty leaves;
//   - a right-length proof at the wrong position.
//
// Proves: each is rejected, and a real depth-3 leaf proof against the same tree
// still verifies (teeth, against the independently computed root). Does NOT
// prove a leaf-length gate exists: the non-32-byte leaf rows are rejected by
// the root mismatch, not by a length check (F-0938 breadth finding 8).
// ---------------------------------------------------------------------------
func TestF0938_MerkleInteriorNodeAndLeafShapeRejected(t *testing.T) {
	const depth = 3
	hashPair := func(l, r []byte, double bool) []byte {
		h := sha256.Sum256(append(append([]byte{}, l...), r...))
		if double {
			h = sha256.Sum256(h[:])
		}
		return h[:]
	}

	for _, v := range merkleVariants {
		t.Run(v.name, func(t *testing.T) {
			var leaves [8][]byte
			for i := range leaves {
				leaves[i] = make([]byte, 32)
				leaves[i][31] = byte(0x10 + i)
			}
			n01 := hashPair(leaves[0], leaves[1], v.double)
			n23 := hashPair(leaves[2], leaves[3], v.double)
			n45 := hashPair(leaves[4], leaves[5], v.double)
			n67 := hashPair(leaves[6], leaves[7], v.double)
			n03 := hashPair(n01, n23, v.double)
			n47 := hashPair(n45, n67, v.double)
			root := hashPair(n03, n47, v.double)

			cat := func(parts ...[]byte) []byte {
				var out []byte
				for _, p := range parts {
					out = append(out, p...)
				}
				return out
			}

			// CONTROL WITH TEETH: L4 at index 4 with its real 3-level proof.
			proof4 := cat(leaves[5], n67, n03)
			if !runMerkle(t, v, depth, leaves[4], proof4, big.NewInt(4), root) {
				t.Fatalf("control: the genuine proof of leaf 4 must verify against the root")
			}
			// ... and the reference agrees (the tree above is the tree walked).
			if got := merkleRootRef(leaves[4], proof4, 4, depth, v.double); string(got) != string(root) {
				t.Fatalf("test tree is wrong: reference root %x != %x", got, root)
			}

			// N(4,5) is a genuine interior node: sitting at level 1, position 2,
			// it walks to the root with the 2-sibling proof [N(6,7), N(0..3)].
			short := cat(n67, n03)
			if got := merkleRootRef2(n45, short, 2, v.double); string(got) != string(root) {
				t.Fatalf("test tree is wrong: interior walk %x != %x", got, root)
			}
			if runMerkle(t, v, depth, n45, short, big.NewInt(2), root) {
				t.Errorf("N(4,5) as a leaf with a 2-level (64-byte) proof verified at depth 3")
			}
			padded := cat(short, make([]byte, 32))
			for _, idx := range []int64{2, 4, 0, 6} {
				if runMerkle(t, v, depth, n45, padded, big.NewInt(idx), root) {
					t.Errorf("N(4,5) as a leaf with a zero-padded proof verified at index %d", idx)
				}
			}

			for name, leaf := range map[string][]byte{
				"64-byte L4||L5": cat(leaves[4], leaves[5]),
				"31-byte leaf":   leaves[4][:31],
				"33-byte leaf":   cat(leaves[4], []byte{0}),
				"empty leaf":     {},
			} {
				if runMerkle(t, v, depth, leaf, proof4, big.NewInt(4), root) {
					t.Errorf("%s verified with leaf 4's proof", name)
				}
			}

			// Right leaf, right proof, wrong position.
			for _, idx := range []int64{0, 1, 2, 3, 5, 6, 7} {
				if runMerkle(t, v, depth, leaves[4], proof4, big.NewInt(idx), root) {
					t.Errorf("leaf 4 verified at wrong index %d", idx)
				}
			}
		})
	}
}

// merkleRootRef2 walks a proof of any length (merkleRootRef fixes it to depth).
func merkleRootRef2(leaf, proof []byte, index int64, double bool) []byte {
	return merkleRootRef(leaf, proof, index, len(proof)/32, double)
}
