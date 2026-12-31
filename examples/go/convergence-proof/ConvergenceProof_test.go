package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// The owner of every contract in this file, and her signature.
var (
	owner    = runar.Alice.PubKey
	ownerSig = runar.SignTestMessage(runar.Alice.PrivKey)
)

func TestConvergenceProof_ValidDelta(t *testing.T) {
	token := int64(42)
	oA := int64(100)
	oB := int64(37)

	rA := runar.EcMulGen(token + oA)
	rB := runar.EcMulGen(token + oB)
	deltaO := oA - oB

	c := &ConvergenceProof{RA: rA, RB: rB, Owner: owner}
	c.ProveConvergence(ownerSig, deltaO) // should not panic
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended. refused is true only when fn
// panicked with the contract assertion (runar.Assert); unrelated carries any
// other panic value (an index error, a nil dereference, a fixture helper
// panic) so that callers can fail on it instead of counting it as a rejection
// (F-1251). Both are zero when fn returned normally.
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

// mustRefuse requires fn to be refused by the contract's own assertion.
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

// coordinatesDiffer reports whether R_A - R_B and delta*G disagree in X, i.e.
// whether the contract's first coordinate comparison is the one that fails.
// It is evaluated OUTSIDE the refusal boundary so that a fixture fault panics
// the test instead of satisfying it.
func coordinatesDiffer(rA, rB runar.Point, delta int64) bool {
	diff := runar.EcAdd(rA, runar.EcNegate(rB))
	expected := runar.EcMulGen(delta)
	return !runar.BigintBigEqual(runar.EcPointX(diff), runar.EcPointX(expected))
}

func TestConvergenceProof_WrongDelta(t *testing.T) {
	token := int64(42)
	oA := int64(100)
	oB := int64(37)

	rA := runar.EcMulGen(token + oA)
	rB := runar.EcMulGen(token + oB)
	wrongDelta := oA - oB + 1

	// Fixture checks, outside the refusal boundary: both committed points are
	// on the curve, so the on-curve assertions pass and only the coordinate
	// comparison can refuse.
	if !runar.EcOnCurve(rA) || !runar.EcOnCurve(rB) {
		t.Fatal("fixture error: committed points must be on the curve")
	}
	if !coordinatesDiffer(rA, rB, wrongDelta) {
		t.Fatal("fixture error: a wrong delta must change the expected point")
	}

	c := &ConvergenceProof{RA: rA, RB: rB, Owner: owner}
	mustRefuse(t, "wrong delta", func() { c.ProveConvergence(ownerSig, wrongDelta) })
}

func TestConvergenceProof_DifferentTokens(t *testing.T) {
	tokenA := int64(42)
	tokenB := int64(99)
	oA := int64(100)
	oB := int64(37)

	rA := runar.EcMulGen(tokenA + oA)
	rB := runar.EcMulGen(tokenB + oB)
	deltaO := oA - oB

	if !runar.EcOnCurve(rA) || !runar.EcOnCurve(rB) {
		t.Fatal("fixture error: committed points must be on the curve")
	}
	if !coordinatesDiffer(rA, rB, deltaO) {
		t.Fatal("fixture error: different tokens must not cancel in the subtraction")
	}

	c := &ConvergenceProof{RA: rA, RB: rB, Owner: owner}
	mustRefuse(t, "different tokens", func() { c.ProveConvergence(ownerSig, deltaO) })
}

func TestConvergenceProof_LargerScalars(t *testing.T) {
	token := int64(1234567890)
	oA := int64(987654321)
	oB := int64(111111111)

	rA := runar.EcMulGen(token + oA)
	rB := runar.EcMulGen(token + oB)
	deltaO := oA - oB

	c := &ConvergenceProof{RA: rA, RB: rB, Owner: owner}
	c.ProveConvergence(ownerSig, deltaO)
}

func TestConvergenceProof_Compile(t *testing.T) {
	if err := runar.CompileCheck("ConvergenceProof.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

// F-0201: the delta is valid; only the signature is by another key.
func TestConvergenceProof_WrongSigner(t *testing.T) {
	c := &ConvergenceProof{RA: runar.EcMulGen(142), RB: runar.EcMulGen(79), Owner: owner}
	c.ProveConvergence(ownerSig, 63) // control
	mustRefuse(t, "signed by Bob", func() {
		c.ProveConvergence(runar.SignTestMessage(runar.Bob.PrivKey), 63)
	})
}
