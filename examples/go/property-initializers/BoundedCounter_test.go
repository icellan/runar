package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// NOTE: Contracts with property initializers define an init() method that sets
// default values (e.g., Count = 0, Active = true). In native Go tests, you must
// call init() after constructing the struct to apply these defaults. At compile
// time, the Rúnar compiler bakes these defaults directly into the Bitcoin Script.

func TestBoundedCounter_DefaultInitializers(t *testing.T) {
	c := &BoundedCounter{MaxCount: 10}
	// Call init() to apply property initializer defaults
	c.init()
	if c.Count != 0 {
		t.Errorf("expected Count=0, got %d", c.Count)
	}
	if c.Active != true {
		t.Errorf("expected Active=true, got %v", c.Active)
	}
	c.Increment(1)
	if c.Count != 1 {
		t.Errorf("expected Count=1 after increment, got %d", c.Count)
	}
}

func TestBoundedCounter_Increment(t *testing.T) {
	c := &BoundedCounter{MaxCount: 10}
	c.init()
	c.Increment(3)
	if c.Count != 3 {
		t.Errorf("expected Count=3, got %d", c.Count)
	}
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended: refused is true only for the
// contract assertion, unrelated carries any other panic value (F-1283).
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

// F-1283: construction and init() happen, and are checked, BEFORE the refusal
// boundary, and only the Increment call is inside it. With Active true, the
// `Assert(c.Active)` guard passes, so the bound assertion is the only one that
// can refuse.
func TestBoundedCounter_RejectsIncrementBeyondMax(t *testing.T) {
	c := &BoundedCounter{MaxCount: 5}
	c.init()
	if c.Count != 0 || !c.Active {
		t.Fatalf("fixture error: init() left Count=%d Active=%v", c.Count, c.Active)
	}
	refused, unrelated := refusalOf(func() { c.Increment(6) })
	if unrelated != nil {
		t.Fatalf("expected the contract assertion failure, got an unrelated panic: %v", unrelated)
	}
	if !refused {
		t.Fatal("expected the bound assertion to refuse an increment beyond the maximum")
	}
}

// An increment that lands exactly on the bound is accepted and the next one is
// refused by the bound assertion, so the refusal is the `<=` comparison and not
// an earlier guard or the setup. (The native Go struct keeps the over-bound
// Count after the panic, unlike a script, so Count is not asserted afterwards.)
func TestBoundedCounter_ExactBoundSucceedsThenNextIncrementIsRefused(t *testing.T) {
	c := &BoundedCounter{MaxCount: 5}
	c.init()
	if c.Count != 0 || !c.Active {
		t.Fatalf("fixture error: init() left Count=%d Active=%v", c.Count, c.Active)
	}
	c.Increment(5)
	if c.Count != 5 {
		t.Fatalf("an increment to exactly the bound gave Count=%d, want 5", c.Count)
	}
	refused, unrelated := refusalOf(func() { c.Increment(1) })
	if unrelated != nil {
		t.Fatalf("expected the contract assertion failure, got an unrelated panic: %v", unrelated)
	}
	if !refused {
		t.Fatal("the increment past the exact bound was ACCEPTED")
	}
}

func TestBoundedCounter_Reset(t *testing.T) {
	c := &BoundedCounter{MaxCount: 10}
	c.init()
	c.Increment(7)
	if c.Count != 7 {
		t.Errorf("expected Count=7, got %d", c.Count)
	}
	c.Reset()
	if c.Count != 0 {
		t.Errorf("expected Count=0, got %d", c.Count)
	}
}

func TestBoundedCounter_Compile(t *testing.T) {
	if err := runar.CompileCheck("BoundedCounter.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
