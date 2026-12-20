package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

func TestPostQuantumSLHDSANaiveInsecure192s_Compile(t *testing.T) {
	if err := runar.CompileCheck("PostQuantumSLHDSANaiveInsecure192s.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended: refused is true only for the
// contract assertion, unrelated carries any other panic value (F-1277).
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

// slhdsaFixture derives a deterministic keypair for this parameter set (n = 24,
// so the seed is 3n bytes and the public key 2n bytes) and a signature over msg.
// The key is therefore valid for the set: a refusal below cannot be a rejected key.
func slhdsaFixture() (c *PostQuantumSLHDSANaiveInsecure192s, msg, sig []byte) {
	const n = 24
	seed := make([]byte, 3*n)
	for i := range seed {
		seed[i] = byte(i)
	}
	kp := runar.SLHKeygen(runar.SLH_SHA2_192s, seed)
	if len(kp.PK) != 2*n {
		panic("fixture error: the public key is not 2n bytes")
	}
	msg = []byte("naive slhdsa spend")
	return &PostQuantumSLHDSANaiveInsecure192s{Pubkey: runar.ByteString(kp.PK)},
		msg, runar.SLHSign(runar.SLH_SHA2_192s, msg, kp.SK)
}

// The port is INSECURE by design -- it verifies a free signature over a free
// message, so any observed (msg, sig) pair replays. What it must NOT be is
// VACUOUS. runar.VerifySLHDSA_SHA2_192s is a real SLH-DSA verifier (SHA-256-only
// variant, not FIPS 205, #137), not a stub like VerifySP1FRI.
//
// What each row proves (F-1277). The accept row spends a signature produced
// from a valid key for this set, so a verifier that always refuses fails it. The
// refuse rows use the SAME valid key, so a refusal is a signature refusal and not
// a key refusal (the zero-filled 32-byte key the previous version used was not
// even the right length for this set), and each must be the contract's own
// assertion: an unrelated panic fails the row.
func TestPostQuantumSLHDSANaiveInsecure192s_AcceptsAValidSignature(t *testing.T) {
	c, msg, sig := slhdsaFixture()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a valid SLH-DSA signature was REFUSED (%v)", r)
		}
	}()
	c.Spend(runar.ByteString(msg), runar.ByteString(sig))
}

func TestPostQuantumSLHDSANaiveInsecure192s_RefusesGarbageSignature(t *testing.T) {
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
				t.Fatal("the PQ verifier ACCEPTED it -- it is not verifying anything")
			}
		})
	}
}
