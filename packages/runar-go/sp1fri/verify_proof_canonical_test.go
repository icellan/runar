package sp1fri

import (
	"errors"
	"testing"
)

// F-0136 (dispatcher follow-up to AG-BUG-040): proof-side KoalaBear words must
// be canonical Montgomery words (< p).
//
// DecodeProof already refuses any wire word >= p (decodeKbElement), but Verify
// takes an exported *Proof, and Canonical() reduces mod p, so a caller that
// builds or edits a Proof in memory could hand Verify the word w+p in place of
// w and have it accepted. On HEAD 1cb330e76 that was the case for a final-poly
// coefficient, an input opened value, an OOD opened value, a digest word and
// the query PoW witness: Verify returned nil for each.
//
// What this proves: each of those aliased proofs is now refused with
// ErrNonCanonicalProofElement, and the public-values gate returns the typed
// ErrNonCanonicalPublicValue; the honest proof still verifies.
//
// What it does not prove: that aliasing ever produced a false statement (it
// does not: every consumer, including the unlocking-script builder, reduces
// through Canonical()); it closes proof-representation malleability only.
// Non-minimal varint encodings on the wire are a separate, unaddressed
// malleability.

func bumpKb(x *KbElement) bool {
	if uint64(*x)+uint64(KbPrime) > 0xffffffff {
		return false
	}
	*x += KbElement(KbPrime)
	return true
}

func bumpExt4s(es []KbExt4) bool {
	for i := range es {
		for j := 0; j < 4; j++ {
			if bumpKb(&es[i][j]) {
				return true
			}
		}
	}
	return false
}

func TestVerifyRefusesNonCanonicalProofWords(t *testing.T) {
	pis := []uint32{0, 1, 21}
	if err := Verify(loadMinimalGuestProof(t), pis); err != nil {
		t.Fatalf("honest minimal-guest proof rejected: %v", err)
	}
	cases := []struct {
		name string
		f    func(p *Proof) bool
	}{
		{"final_poly", func(p *Proof) bool { return bumpExt4s(p.OpeningProof.FinalPoly) }},
		{"trace_local", func(p *Proof) bool { return bumpExt4s(p.OpenedValues.TraceLocal) }},
		{"input opened value", func(p *Proof) bool {
			r := p.OpeningProof.QueryProofs[0].InputProof[0].OpenedValues[0]
			for i := range r {
				if bumpKb(&r[i]) {
					return true
				}
			}
			return false
		}},
		{"trace commitment digest", func(p *Proof) bool {
			for j := 0; j < 8; j++ {
				if bumpKb(&p.Commitments.Trace[0][j]) {
					return true
				}
			}
			return false
		}},
		{"query pow witness", func(p *Proof) bool { return bumpKb(&p.OpeningProof.QueryPowWitness) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := loadMinimalGuestProof(t)
			if !c.f(p) {
				t.Fatalf("no word in %s leaves room for +p", c.name)
			}
			err := Verify(p, pis)
			if err == nil {
				t.Fatalf("Verify ACCEPTED a proof whose %s word is w+p", c.name)
			}
			if !errors.Is(err, ErrNonCanonicalProofElement) {
				t.Fatalf("expected ErrNonCanonicalProofElement, got: %v", err)
			}
		})
	}
}

func TestVerifyNonCanonicalPublicValueIsTyped(t *testing.T) {
	err := Verify(loadMinimalGuestProof(t), []uint32{0, 1, KbPrime})
	if !errors.Is(err, ErrNonCanonicalPublicValue) {
		t.Fatalf("expected ErrNonCanonicalPublicValue, got: %v", err)
	}
}
