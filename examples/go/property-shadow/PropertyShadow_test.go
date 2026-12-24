package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// N-016: the locals `Target` / `Count` shadow the fields only as bare names;
// `c.Target` / `c.Count` still read the fields. These native rows are the
// source-semantics half; the compiled script is spent on the @bsv/sdk engine
// by conformance/witnesses/real-crypto/property-shadow.json.

func TestPropertyShadow_Compile(t *testing.T) {
	if err := runar.CompileCheck("PropertyShadow.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

func TestPropertyShadow_BumpReadsTheFields(t *testing.T) {
	c := &PropertyShadow{Target: 10, Count: 4}
	c.Bump(9)
	if c.Count != 13 {
		t.Fatalf("count = %d, want 4 + 9 = 13", c.Count)
	}
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended: refused is true only for the
// contract assertion, unrelated carries any other panic value (F-1284).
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

// F-1284: a bare recover() == nil accepts any panic. Bump(5) must be refused by
// the contract's own assertion (the guard `n + 1 == Target`, 6 != 10), the
// refused call must leave Count alone, and the neighbouring valid Bump(9) on the
// same contract must succeed, so the refusal is the guard and not the call shape.
func TestPropertyShadow_WrongNRefused(t *testing.T) {
	c := &PropertyShadow{Target: 10, Count: 4}
	refused, unrelated := refusalOf(func() { c.Bump(5) })
	if unrelated != nil {
		t.Fatalf("expected the contract assertion failure, got an unrelated panic: %v", unrelated)
	}
	if !refused {
		t.Fatal("bump(5) with target 10 must refuse (5 + 1 != 10)")
	}
	if c.Count != 4 {
		t.Fatalf("a refused Bump changed Count to %d", c.Count)
	}
	c.Bump(9)
	if c.Count != 13 {
		t.Fatalf("the neighbouring valid Bump(9) gave Count %d, want 13", c.Count)
	}
}
