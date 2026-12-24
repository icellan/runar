package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// PostQuantumSLHDSANaiveInsecure.runar.go is a pedagogical artifact that shows
// the broken pattern of verifying a free post-quantum signature against a free
// message — anyone observing one valid spend can reuse the (msg, sig) pair (or
// substitute any other pair they hold) and the script still verifies. The
// correct hybrid pattern lives in examples/go/sphincs-wallet.
//
// Insecure is not the same as vacuous. The port used to carry `//go:build
// ignore` and this suite could only run the Rúnar frontend; the tag was there
// because the file imported the module path `"runar"`, which resolves to
// nothing. With the import corrected the contract builds as Go.
//
// What each row proves (F-1275). The accept row spends a signature produced
// from a real SLH-DSA-SHA2-128s keypair (SLHKeygen / SLHSign), so a verifier
// that always refuses fails it. The refuse rows spend the SAME key with a
// tampered signature, a signature over a different message, and a garbage
// signature, and each must be refused by the contract's own assertion, so a
// verifier that always accepts, or a refusal that is really an unrelated panic,
// fails them. Together they separate real verification from a stub. They do not
// prove FIPS 205 conformance: that is what the known-answer tests in
// packages/runar-go are for.

func TestPostQuantumSLHDSANaiveInsecure_Compile(t *testing.T) {
	if err := runar.CompileCheck("PostQuantumSLHDSANaiveInsecure.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended: refused is true only for the
// contract assertion, unrelated carries any other panic value (F-1275).
func refusalOf(fn func()) (refused bool, unrelated any) {
	defer func() {
		if r := recover(); r != nil {
			if r == assertionFailed {
				refused = true
			} else {
				unrelated = r
			}
		}
	}()
	fn()
	return false, nil
}

// The helper itself: an unrelated panic must not be classed as a refusal.
func TestRefusalOf_ClassifiesPanics(t *testing.T) {
	if refused, unrelated := refusalOf(func() { panic("index out of range") }); refused || unrelated != "index out of range" {
		t.Fatalf("an unrelated panic must not count as a refusal: refused=%v unrelated=%v", refused, unrelated)
	}
	if refused, unrelated := refusalOf(func() { runar.Assert(false) }); !refused || unrelated != nil {
		t.Fatalf("runar.Assert(false) must count as a refusal: refused=%v unrelated=%v", refused, unrelated)
	}
	if refused, unrelated := refusalOf(func() {}); refused || unrelated != nil {
		t.Fatalf("a normal return is neither: refused=%v unrelated=%v", refused, unrelated)
	}
}

// slhdsaFixture derives a deterministic 128s keypair and a signature over msg.
func slhdsaFixture() (c *PostQuantumSLHDSANaiveInsecure, msg, sig []byte) {
	const n = 16 // SLH-DSA-SHA2-128s: n = 16, seed = 3n bytes
	seed := make([]byte, 3*n)
	for i := range seed {
		seed[i] = byte(i)
	}
	kp := runar.SLHKeygen(runar.SLH_SHA2_128s, seed)
	msg = []byte("naive slhdsa spend")
	return &PostQuantumSLHDSANaiveInsecure{Pubkey: runar.ByteString(kp.PK)},
		msg, runar.SLHSign(runar.SLH_SHA2_128s, msg, kp.SK)
}

func TestPostQuantumSLHDSANaiveInsecure_AcceptsAValidSignature(t *testing.T) {
	c, msg, sig := slhdsaFixture()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a valid SLH-DSA signature was REFUSED (%v)", r)
		}
	}()
	c.Spend(runar.ByteString(msg), runar.ByteString(sig))
}

func TestPostQuantumSLHDSANaiveInsecure_RefusesGarbageSignature(t *testing.T) {
	// The key is the established valid one, so a refusal cannot be a rejected key;
	// the rows below are an all-zero signature of the wrong length, an all-zero
	// one of the right length, a tampered valid signature and a valid signature
	// over a different message.
	c, msg, sig := slhdsaFixture()
	tampered := append([]byte{}, sig...)
	tampered[len(tampered)/2] ^= 0xff

	for _, k := range []struct {
		name     string
		msg, sig []byte
	}{
		{"all-zero 64-byte signature", []byte("message"), make([]byte, 64)},
		{"all-zero signature of the right length", msg, make([]byte, len(sig))},
		{"tampered signature", msg, tampered},
		{"signature over a different message", []byte("a different message"), sig},
	} {
		t.Run(k.name, func(t *testing.T) {
			refused, unrelated := refusalOf(func() {
				c.Spend(runar.ByteString(k.msg), runar.ByteString(k.sig))
			})
			if unrelated != nil {
				t.Fatalf("expected the contract assertion failure, got an unrelated panic: %v", unrelated)
			}
			if !refused {
				t.Fatal("the SLH-DSA verifier ACCEPTED it — it is not verifying anything")
			}
		})
	}
}
