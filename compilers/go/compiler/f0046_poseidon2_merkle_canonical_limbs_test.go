package compiler_test

import (
	"fmt"
	"math/big"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// ---------------------------------------------------------------------------
// F-0046 (CL-BUG-028) — merkleRootPoseidon2KB must accept only CANONICAL
// KoalaBear limbs, 0 <= x < p, for the leaf and every sibling.
//
// The first thing EmitPoseidon2KBCompress does with its 16 inputs is the
// external MDS: unreduced adds followed by a reduction mod p. Without a range
// gate, every integer congruent to a limb — v + p, v - p, v + 2^32·p, or -1 for
// p - 1 — yields the SAME root. That is not a membership forgery (the root is
// unchanged), it is leaf-value aliasing: one Merkle leaf has infinitely many
// accepted integer spellings, and the integer the contract then holds in
// l0..l7 is attacker-chosen within the residue class. A contract that uses a
// limb as a value (an amount checked against a bound, a nullifier written to
// state, an output value) is exposed. R-119 rejects exactly this aliasing for
// the field builtins (codegen/babybear.go), and Plonky3 Merkle leaves are field
// elements, canonical by type.
//
// Construction. Each case keeps the HONEST expected root and replaces exactly
// one limb (leaf or sibling) with a non-canonical integer congruent to it mod p.
// The reference root of the canonical inputs is therefore still the correct
// answer for the aliased inputs, so an ungated script ACCEPTS them; the fixed
// script must REJECT. Controls first: the honest spend (with a limb of p - 1
// and a limb of 0, the two edges of the canonical range) must be accepted, or
// a rejection proves nothing.
//
// What this proves: in the Go tier (the reference for this Go-scoped family),
// a depth-2 merkleRootPoseidon2KB verifier executed by the go-sdk interpreter
// rejects every one of +p, -p, +2^32·p on each of the 24 limb positions, plus
// -1 standing for p - 1 and p standing for 0 (the off-by-one edge of the
// upper bound), while accepting the canonical spelling of the same opening.
// The other tiers' --ir lowerings are held to Go's bytes by
// conformance/go-only-parity (F-092 leg), not by this test.
//
// What this does NOT prove: anything about verifySP1FRI or the FiatShamir-KB
// sponge (EmitObserve), whose internal Poseidon2 calls are not gated by this
// change; nor that the Merkle index is canonical (that is R-120's gate, tested
// elsewhere); nor depths other than 2.
// ---------------------------------------------------------------------------

func TestMerkleRootPoseidon2KB_RejectsNonCanonicalLimbs_F0046(t *testing.T) {
	const depth = 2
	p := koalaBearP
	// leaf limb 0 = p - 1 and leaf limb 1 = 0 put both edges of [0, p) into
	// the honest spend, so the -1 and p aliases below have a canonical twin.
	leaf := [8]int64{p - 1, 0, 3, 4, 5, 6, 7, 8}
	proof := []int64{11, 12, 13, 14, 15, 16, 17, 18, 21, 22, 23, 24, 25, 26, 27, 28}
	const index = int64(2)

	lock := compileP2KBRootBinding(t, depth)
	root := runar.MerkleRootPoseidon2KB(leaf, proof, index, depth)

	// Control: discover the root encoding the script accepts for the honest,
	// canonical spend (same encoding-agnostic pattern as the R-056 test).
	var expected *big.Int
	for _, enc := range candidateRootEncodings() {
		if err := p2kbSpend(t, lock, leaf, proof, index, enc.fn(root)); err == nil {
			expected = enc.fn(root)
			t.Logf("honest canonical spend ACCEPTED under encoding %q", enc.name)
			break
		}
	}
	if expected == nil {
		t.Fatal("the honest canonical spend was rejected under every candidate encoding — " +
			"the verifier rejects a correct opening, so a rejection below proves nothing")
	}

	type alias struct {
		name string
		f    func(v int64) (int64, bool) // ok=false: not applicable to v
	}
	aliases := []alias{
		{"v+p", func(v int64) (int64, bool) { return v + p, true }},
		{"v-p", func(v int64) (int64, bool) { return v - p, true }},
		{"v+2^32*p", func(v int64) (int64, bool) { return v + (int64(1)<<32)*p, true }},
		{"-1_for_p-1", func(v int64) (int64, bool) { return -1, v == p-1 }},
		{"p_for_0", func(v int64) (int64, bool) { return p, v == 0 }},
	}

	tried := 0
	for pos := 0; pos < 8+8*depth; pos++ {
		for _, a := range aliases {
			l := leaf
			pr := append([]int64(nil), proof...)
			var where string
			var orig int64
			if pos < 8 {
				orig = l[pos]
				where = fmt.Sprintf("leaf[%d]", pos)
			} else {
				orig = pr[pos-8]
				where = fmt.Sprintf("sibling%d[%d]", (pos-8)/8, (pos-8)%8)
			}
			bad, ok := a.f(orig)
			if !ok {
				continue
			}
			// Sanity: the substitute really is an alias of the canonical limb,
			// so the honest root is still the mathematically correct answer.
			if ((bad%p)+p)%p != orig {
				t.Fatalf("test bug: %s %s=%d is not congruent to %d", where, a.name, bad, orig)
			}
			if pos < 8 {
				l[pos] = bad
			} else {
				pr[pos-8] = bad
			}
			tried++
			if err := p2kbSpend(t, lock, l, pr, index, expected); err == nil {
				t.Errorf("SECURITY FAILURE: %s replaced by non-canonical %d (%s of %d) was "+
					"ACCEPTED against the honest root — leaf-value aliasing (F-0046)",
					where, bad, a.name, orig)
			}
		}
	}
	if tried != (8+8*depth)*3+2 {
		t.Fatalf("expected %d alias spends, ran %d", (8+8*depth)*3+2, tried)
	}
	t.Logf("%d non-canonical alias spends exercised", tried)
}
