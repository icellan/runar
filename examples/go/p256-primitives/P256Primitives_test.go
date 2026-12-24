package contract

import (
	"math/big"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// P256Primitives.runar.go used to carry `//go:build ignore`: `Verify(k
// runar.Bigint, …)` could not hand an int64 to runar.P256Mul, which takes the
// *big.Int a 256-bit scalar needs. So this file ran the compile check and
// nothing else — the Rúnar half of what a .runar.go port is for, without the
// Go half.
//
// The scalar parameters are `runar.BigintBig` now, both names lower to the
// same `bigint` primitive, and the contract runs. Every scalar below is
// 256 bits: a test that passed small ones would not distinguish this from
// the state it replaced.

func TestP256Primitives_Compile(t *testing.T) {
	if err := runar.CompileCheck("P256Primitives.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

// wideScalar is a 256-bit scalar below the curve order. Written out rather
// than derived so it cannot quietly become small.
func wideScalar(t *testing.T) *big.Int {
	t.Helper()
	k, ok := new(big.Int).SetString("7E2B0C5F9A1D3E4B6C8F0A2D4E6B8C1F3A5D7E9B0C2F4A6D8E0B2C4F6A8D0E2B", 16)
	if !ok {
		t.Fatal("bad scalar literal")
	}
	if k.BitLen() <= 64 {
		t.Fatalf("the scalar is %d bits — an int64 parameter would have taken it", k.BitLen())
	}
	return k
}

func TestP256Primitives_VerifyMulGen(t *testing.T) {
	k := wideScalar(t)
	c := &P256Primitives{ExpectedPoint: runar.P256MulGen(k)}
	c.VerifyMulGen(k)
}

func TestP256Primitives_VerifyMulGen_WrongScalarIsRefused(t *testing.T) {
	k := wideScalar(t)
	c := &P256Primitives{ExpectedPoint: runar.P256MulGen(k)}
	kPlusOne := new(big.Int).Add(k, big.NewInt(1))
	// Outside the refusal boundary (F-1269): (k+1)G is on the curve and differs
	// from the expected point, so the on-curve assertion passes and only the
	// equality assertion can refuse.
	wrong := runar.P256MulGen(kPlusOne)
	if !runar.P256OnCurve(wrong) || wrong == c.ExpectedPoint {
		t.Fatal("fixture error: (k+1)G must be a different on-curve point")
	}
	mustRefuse(t, "VerifyMulGen with k+1", func() {
		c.VerifyMulGen(kPlusOne)
	})
}

func TestP256Primitives_Verify(t *testing.T) {
	k := wideScalar(t)
	base := runar.P256MulGen(big.NewInt(7))
	c := &P256Primitives{ExpectedPoint: runar.P256Mul(base, k)}
	c.Verify(k, base)
	other := runar.P256MulGen(big.NewInt(8))
	if wrong := runar.P256Mul(other, k); !runar.P256OnCurve(wrong) || wrong == c.ExpectedPoint {
		t.Fatal("fixture error: k*(8G) must be a different on-curve point")
	}
	mustRefuse(t, "Verify against another base point", func() {
		c.Verify(k, other)
	})
}

func TestP256Primitives_VerifyAdd(t *testing.T) {
	a := runar.P256MulGen(wideScalar(t))
	b := runar.P256MulGen(big.NewInt(3))
	c := &P256Primitives{ExpectedPoint: runar.P256Add(a, b)}
	c.VerifyAdd(a, b)
	otherAddend := runar.P256MulGen(big.NewInt(4))
	if wrong := runar.P256Add(a, otherAddend); !runar.P256OnCurve(wrong) || wrong == c.ExpectedPoint {
		t.Fatal("fixture error: a + 4G must be a different on-curve point")
	}
	mustRefuse(t, "VerifyAdd with a different addend", func() {
		c.VerifyAdd(a, otherAddend)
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
