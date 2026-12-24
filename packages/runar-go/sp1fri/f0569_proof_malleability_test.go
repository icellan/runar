package sp1fri

import (
	"errors"
	"testing"
)

// F-0569: two proof-byte-string malleability gaps.
//
//  1. The wire format carries Commitments.Random, OpenedValues.Random and
//     OpenedValues.Preprocessed{Local,Next}, but the verifier pins is_zk off
//     and no preprocessed trace and never reads them, so a proof with any of
//     them set verified identically to the one without (a different byte
//     string for the same statement). Verify now refuses them.
//  2. ReadVarintU64 accepted overlong (non-minimal) LEB128 and silently
//     dropped the overflow bits of a 10th byte, so many byte strings decoded
//     to one value. Both are now refused.
//
// What this proves: each adversarial proof is refused, and the honest proof
// (whose varints are minimal) still verifies. What it does not prove: that no
// other free encoding choice exists in the wire format (e.g. the unread
// CommitPhase fields are all consumed by the verifier; a full audit of every
// field was not performed).

func roundTrip(t *testing.T, p *Proof) *Proof {
	t.Helper()
	bs, err := EncodeProof(p)
	if err != nil {
		t.Fatalf("EncodeProof: %v", err)
	}
	q, err := DecodeProof(bs)
	if err != nil {
		t.Fatalf("DecodeProof of re-encoded proof: %v", err)
	}
	return q
}

func TestF0569_VerifyRefusesUnusedOptionalProofFields(t *testing.T) {
	pis := []uint32{0, 1, 21}
	if err := Verify(roundTrip(t, loadMinimalGuestProof(t)), pis); err != nil {
		t.Fatalf("honest proof rejected: %v", err)
	}
	cases := map[string]func(p *Proof){
		"Commitments.Random": func(p *Proof) {
			c := MerkleCap{KbDigest{}}
			p.Commitments.Random = &c
		},
		"OpenedValues.Random": func(p *Proof) {
			v := []KbExt4{{}}
			p.OpenedValues.Random = &v
		},
		"OpenedValues.PreprocessedLocal": func(p *Proof) {
			v := []KbExt4{{}}
			p.OpenedValues.PreprocessedLocal = &v
		},
		"OpenedValues.PreprocessedNext": func(p *Proof) {
			v := []KbExt4{{}}
			p.OpenedValues.PreprocessedNext = &v
		},
		"empty Random (Some of an empty vec)": func(p *Proof) {
			v := []KbExt4{}
			p.OpenedValues.Random = &v
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := loadMinimalGuestProof(t)
			mutate(p)
			// The decoder must still read it (so the bytes exist on the wire),
			// and the verifier must refuse it.
			err := Verify(roundTrip(t, p), pis)
			if err == nil {
				t.Fatalf("Verify accepted a proof with %s set", name)
			}
			if !errors.Is(err, ErrInvalidProofShape) {
				t.Fatalf("want ErrInvalidProofShape, got %v", err)
			}
		})
	}
}

func TestF0569_ReadVarintU64_Canonical(t *testing.T) {
	ok := []struct {
		name string
		in   []byte
		want uint64
	}{
		{"zero", []byte{0x00}, 0},
		{"0x7f", []byte{0x7f}, 0x7f},
		{"0x80", []byte{0x80, 0x01}, 0x80},
		{"0x3fff", []byte{0xff, 0x7f}, 0x3fff},
		{"max u64", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, ^uint64(0)},
	}
	for _, c := range ok {
		t.Run("ok/"+c.name, func(t *testing.T) {
			got, err := NewPostcardReader(c.in).ReadVarintU64()
			if err != nil || got != c.want {
				t.Fatalf("got (%d, %v) want %d", got, err, c.want)
			}
		})
	}
	bad := []struct {
		name string
		in   []byte
	}{
		{"overlong zero", []byte{0x80, 0x00}},
		{"overlong one", []byte{0x81, 0x00}},
		{"overlong 0x7f", []byte{0xff, 0x00}},
		{"overlong three bytes", []byte{0x81, 0x80, 0x00}},
		{"10th byte overflow (0x02)", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02}},
		{"10th byte overflow (0x7f)", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}},
		{"10th byte zero is overlong", []byte{0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}},
		{"11 continuation bytes", []byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}},
	}
	for _, c := range bad {
		t.Run("bad/"+c.name, func(t *testing.T) {
			if got, err := NewPostcardReader(c.in).ReadVarintU64(); err == nil {
				t.Fatalf("expected error, got %d", got)
			}
		})
	}
}

// An honest proof whose leading degree_bits varint is re-encoded overlong
// carries the same value but different bytes; DecodeProof must refuse it.
func TestF0569_DecodeProofRefusesOverlongVarint(t *testing.T) {
	bs, err := EncodeProof(loadMinimalGuestProof(t))
	if err != nil {
		t.Fatal(err)
	}
	if bs[0]&0x80 != 0 {
		t.Fatalf("fixture shape changed: leading varint is multi-byte")
	}
	mutated := append([]byte{bs[0] | 0x80, 0x00}, bs[1:]...)
	if _, err := DecodeProof(mutated); err == nil {
		t.Fatalf("DecodeProof accepted an overlong degree_bits varint")
	}
}
