package contract

import (
	"testing"
	runar "github.com/icellan/runar/packages/runar-go"
)

func ownerSig() runar.Sig { return runar.SignTestMessage(runar.Alice.PrivKey) }

func newContract() *FunctionPatterns {
	return &FunctionPatterns{
		Owner:   runar.Alice.PubKey,
		Balance: 10000,
	}
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended: refused is true only for the
// contract assertion, unrelated carries any other panic value (F-1258).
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

// mustRefuse requires fn to be refused by the contract's own assertion; an
// unrelated panic (index error, nil dereference, a fixture helper) fails the test.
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

// requireOwnerSigValid proves, OUTSIDE the refusal boundary, that the owner
// check inside requireOwner passes, so the only assertions left that can fire
// in Deposit/Withdraw are the amount and balance guards (F-1258).
func requireOwnerSigValid(t *testing.T, c *FunctionPatterns, sig runar.Sig) {
	t.Helper()
	if !runar.CheckSig(sig, c.Owner) {
		t.Fatal("fixture error: the owner signature does not verify")
	}
}

// ---------------------------------------------------------------------------
// Public method: Deposit
// ---------------------------------------------------------------------------

func TestDeposit(t *testing.T) {
	c := newContract()
	c.Deposit(ownerSig(), 500)
	if c.Balance != 10500 {
		t.Errorf("expected 10500, got %d", c.Balance)
	}
}

func TestDeposit_Multiple(t *testing.T) {
	c := newContract()
	c.Deposit(ownerSig(), 100)
	c.Deposit(ownerSig(), 200)
	c.Deposit(ownerSig(), 300)
	if c.Balance != 10600 {
		t.Errorf("expected 10600, got %d", c.Balance)
	}
}

// F-1258: with a valid owner signature the only assertion that can refuse a
// non-positive deposit is amount > 0, and a refused call leaves the balance
// untouched. A neighbouring valid deposit through the same contract is accepted.
func TestDeposit_RejectsZero(t *testing.T) {
	c, sig := newContract(), ownerSig()
	requireOwnerSigValid(t, c, sig)
	mustRefuse(t, "zero deposit", func() { c.Deposit(sig, 0) })
	if c.Balance != 10000 {
		t.Fatalf("a refused deposit changed the balance to %d", c.Balance)
	}
	c.Deposit(sig, 1)
	if c.Balance != 10001 {
		t.Fatalf("the neighbouring valid deposit gave %d, want 10001", c.Balance)
	}
}

func TestDeposit_RejectsNegative(t *testing.T) {
	c, sig := newContract(), ownerSig()
	requireOwnerSigValid(t, c, sig)
	mustRefuse(t, "negative deposit", func() { c.Deposit(sig, -100) })
	if c.Balance != 10000 {
		t.Fatalf("a refused deposit changed the balance to %d", c.Balance)
	}
	c.Deposit(sig, 1)
	if c.Balance != 10001 {
		t.Fatalf("the neighbouring valid deposit gave %d, want 10001", c.Balance)
	}
}

// ---------------------------------------------------------------------------
// Public method: Withdraw (uses private method + built-in)
// ---------------------------------------------------------------------------

func TestWithdraw_NoFee(t *testing.T) {
	c := newContract()
	c.Withdraw(ownerSig(), 3000, 0) // 0 bps = no fee
	if c.Balance != 7000 {
		t.Errorf("expected 7000, got %d", c.Balance)
	}
}

func TestWithdraw_WithFee(t *testing.T) {
	c := newContract()
	// Withdraw 1000 with 500 bps (5%) fee = 50, total deducted = 1050
	c.Withdraw(ownerSig(), 1000, 500)
	if c.Balance != 8950 {
		t.Errorf("expected 8950, got %d", c.Balance)
	}
}

func TestWithdraw_FullBalance(t *testing.T) {
	c := newContract()
	c.Withdraw(ownerSig(), 10000, 0)
	if c.Balance != 0 {
		t.Errorf("expected 0, got %d", c.Balance)
	}
}

// F-1258: amount > 0 holds and the owner signature verifies, so the
// total <= balance guard is the one that refuses; the balance is unchanged.
func TestWithdraw_InsufficientBalance(t *testing.T) {
	c, sig := newContract(), ownerSig()
	requireOwnerSigValid(t, c, sig)
	mustRefuse(t, "withdraw 20000 from 10000", func() { c.Withdraw(sig, 20000, 0) })
	if c.Balance != 10000 {
		t.Fatalf("a refused withdrawal changed the balance to %d", c.Balance)
	}
	c.Withdraw(sig, 10000, 0) // the neighbouring valid call: the full balance
	if c.Balance != 0 {
		t.Fatalf("the neighbouring valid withdrawal gave %d, want 0", c.Balance)
	}
}

func TestWithdraw_FeeExceedsBalance(t *testing.T) {
	c, sig := newContract(), ownerSig()
	requireOwnerSigValid(t, c, sig)
	// 10000 balance, withdraw 10000 with 100 bps fee = 100 -> total 10100 > 10000.
	// The amount alone fits the balance (10000 <= 10000), so only the fee can
	// push the total over: this is the fee-sensitive overdraft.
	if fee := runar.PercentOf(10000, 100); fee != 100 || 10000+fee <= c.Balance {
		t.Fatalf("fixture error: fee %d does not push the total over the balance", fee)
	}
	mustRefuse(t, "withdraw 10000 at 100 bps from 10000", func() { c.Withdraw(sig, 10000, 100) })
	if c.Balance != 10000 {
		t.Fatalf("a refused withdrawal changed the balance to %d", c.Balance)
	}
	c.Withdraw(sig, 9900, 100) // neighbouring valid call: 9900 + 99 = 9999 <= 10000
	if c.Balance != 1 {
		t.Fatalf("the neighbouring valid withdrawal gave %d, want 1", c.Balance)
	}
}

// ---------------------------------------------------------------------------
// Public method: Scale (uses standalone helper)
// ---------------------------------------------------------------------------

func TestScale_Double(t *testing.T) {
	c := newContract()
	c.Scale(ownerSig(), 2, 1) // * 2/1 = double
	if c.Balance != 20000 {
		t.Errorf("expected 20000, got %d", c.Balance)
	}
}

func TestScale_Half(t *testing.T) {
	c := newContract()
	c.Scale(ownerSig(), 1, 2) // * 1/2 = half
	if c.Balance != 5000 {
		t.Errorf("expected 5000, got %d", c.Balance)
	}
}

func TestScale_ThreeQuarters(t *testing.T) {
	c := newContract()
	c.Scale(ownerSig(), 3, 4) // * 3/4 = 7500
	if c.Balance != 7500 {
		t.Errorf("expected 7500, got %d", c.Balance)
	}
}

// ---------------------------------------------------------------------------
// Public method: Normalize (uses composed standalone helpers)
// ---------------------------------------------------------------------------

func TestNormalize_ClampsAndRounds(t *testing.T) {
	c := newContract()
	// Balance=10000, clamp to [0, 8000], round down to step=1000 -> 8000
	c.Normalize(ownerSig(), 0, 8000, 1000)
	if c.Balance != 8000 {
		t.Errorf("expected 8000, got %d", c.Balance)
	}
}

func TestNormalize_RoundsDown(t *testing.T) {
	c := &FunctionPatterns{Owner: runar.Alice.PubKey, Balance: 7777}
	// Clamp to [0, 10000] (no effect), round down to step=1000 -> 7000
	c.Normalize(ownerSig(), 0, 10000, 1000)
	if c.Balance != 7000 {
		t.Errorf("expected 7000, got %d", c.Balance)
	}
}

func TestNormalize_ClampsUp(t *testing.T) {
	c := &FunctionPatterns{Owner: runar.Alice.PubKey, Balance: 50}
	// Clamp to [1000, 10000] -> 1000, round down to step=500 -> 1000
	c.Normalize(ownerSig(), 1000, 10000, 500)
	if c.Balance != 1000 {
		t.Errorf("expected 1000, got %d", c.Balance)
	}
}

// ---------------------------------------------------------------------------
// Standalone helpers — unit tests
// ---------------------------------------------------------------------------

func TestScaleValue(t *testing.T) {
	if v := scaleValue(1000, 3, 4); v != 750 {
		t.Errorf("scaleValue(1000, 3, 4) = %d, want 750", v)
	}
	if v := scaleValue(100, 1, 3); v != 33 {
		t.Errorf("scaleValue(100, 1, 3) = %d, want 33", v)
	}
}

func TestClampValue(t *testing.T) {
	if v := clampValue(5, 10, 100); v != 10 {
		t.Errorf("clampValue(5, 10, 100) = %d, want 10", v)
	}
	if v := clampValue(200, 10, 100); v != 100 {
		t.Errorf("clampValue(200, 10, 100) = %d, want 100", v)
	}
	if v := clampValue(50, 10, 100); v != 50 {
		t.Errorf("clampValue(50, 10, 100) = %d, want 50", v)
	}
}

func TestRoundDown(t *testing.T) {
	if v := roundDown(7777, 1000); v != 7000 {
		t.Errorf("roundDown(7777, 1000) = %d, want 7000", v)
	}
	if v := roundDown(5000, 1000); v != 5000 {
		t.Errorf("roundDown(5000, 1000) = %d, want 5000", v)
	}
	if v := roundDown(999, 500); v != 500 {
		t.Errorf("roundDown(999, 500) = %d, want 500", v)
	}
}

// ---------------------------------------------------------------------------
// Composition: multi-step workflows
// ---------------------------------------------------------------------------

func TestDepositThenWithdrawWithFee(t *testing.T) {
	c := newContract()
	c.Deposit(ownerSig(), 5000)    // 10000 + 5000 = 15000
	c.Withdraw(ownerSig(), 5000, 200) // 2% fee = 100, total = 5100 -> 9900
	if c.Balance != 9900 {
		t.Errorf("expected 9900, got %d", c.Balance)
	}
}

func TestScaleThenNormalize(t *testing.T) {
	c := newContract()
	c.Scale(ownerSig(), 3, 4)                   // 10000 * 3/4 = 7500
	c.Normalize(ownerSig(), 0, 10000, 1000) // clamp [0,10000] (no effect), round to 1000 -> 7000
	if c.Balance != 7000 {
		t.Errorf("expected 7000, got %d", c.Balance)
	}
}

// ---------------------------------------------------------------------------
// Rúnar compile check
// ---------------------------------------------------------------------------

func TestFunctionPatterns_Compile(t *testing.T) {
	if err := runar.CompileCheck("FunctionPatterns.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
