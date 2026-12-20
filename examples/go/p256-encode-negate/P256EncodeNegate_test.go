package contract

import (
	"math/big"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// P256Point is x[32] || y[32], big-endian, no prefix byte.
const P256EncodeNegateCoordLen = 32

func TestP256EncodeNegate_Compile(t *testing.T) {
	if err := runar.CompileCheck("P256EncodeNegate.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

func TestP256EncodeNegate_NegateAndEncode(t *testing.T) {
	// Derived, not hard-coded, so the test cannot drift away from the SDK's
	// own encoding.
	p := runar.P256MulGen(big.NewInt(7))
	if !runar.P256OnCurve(p) {
		t.Fatal("P256MulGen(7) is not on the curve")
	}
	n := runar.P256Negate(p)

	px, py := string(p)[:P256EncodeNegateCoordLen], string(p)[P256EncodeNegateCoordLen:]
	nx, ny := string(n)[:P256EncodeNegateCoordLen], string(n)[P256EncodeNegateCoordLen:]

	// Negation flips Y and fixes X. A "negate" that returned its input, or
	// that negated X instead, passes a test that only checks OnCurve.
	if n == p {
		t.Fatal("P256Negate returned its input")
	}
	if nx != px {
		t.Fatal("P256Negate changed X")
	}
	if ny == py {
		t.Fatal("P256Negate left Y unchanged")
	}
	if !runar.P256OnCurve(n) {
		t.Fatal("P256Negate produced a point off the curve")
	}
	if runar.P256Negate(n) != p {
		t.Fatal("P256Negate is not an involution")
	}

	mustAccept(t, "CheckNegate on the real negation", func() {
		(&P256EncodeNegate{}).CheckNegate(p, n)
	})
	mustRefuse(t, "CheckNegate against the un-negated point", func() {
		(&P256EncodeNegate{}).CheckNegate(p, p)
	})

	enc := runar.P256EncodeCompressed(n)
	if len(enc) != P256EncodeNegateCoordLen+1 {
		t.Fatalf("compressed encoding is %d bytes, want %d", len(enc), P256EncodeNegateCoordLen+1)
	}
	mustAccept(t, "CheckEncode on the real encoding", func() {
		(&P256EncodeNegate{}).CheckEncode(n, enc)
	})
	pEnc := runar.P256EncodeCompressed(p)
	if pEnc == enc {
		t.Fatal("fixture error: P and -P must compress differently")
	}
	mustRefuse(t, "CheckEncode against the other point's encoding", func() {
		(&P256EncodeNegate{}).CheckEncode(n, pEnc)
	})

	// The compound method must agree with the two steps run separately.
	mustAccept(t, "CheckNegateThenEncode", func() {
		(&P256EncodeNegate{ExpectedCompressed: enc}).CheckNegateThenEncode(p)
	})
	skipped := &P256EncodeNegate{ExpectedCompressed: pEnc}
	mustRefuse(t, "CheckNegateThenEncode skipped the negation", func() {
		skipped.CheckNegateThenEncode(p)
	})
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended: refused is true only for the
// contract assertion, unrelated carries any other panic value (F-1269).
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

// mustRefuse requires fn to be refused by the contract's own assertion. The
// callbacks passed to it contain ONLY the contract call: every expected value is
// built before it, so a fixture fault panics the test instead of satisfying it,
// and an unrelated panic inside the method (a malformed point, a bad length)
// fails it instead of counting as a rejection.
func mustRefuse(t *testing.T, what string, fn func()) {
	t.Helper()
	refused, unrelated := refusalOf(fn)
	if unrelated != nil {
		t.Fatalf("%s: expected the contract assertion failure, got an unrelated panic: %v", what, unrelated)
	}
	if !refused {
		t.Fatalf("%s: the contract ACCEPTED where it must refuse", what)
	}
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

func mustAccept(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s: the contract REFUSED (%v)", what, r)
		}
	}()
	fn()
}
