runar::native_contract! {
    #[path = "FunctionPatterns.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::*;

fn alice_sig() -> Sig {
    ALICE.sign_test_message()
}

fn make(balance: Bigint) -> FunctionPatterns {
    FunctionPatterns {
        owner: ALICE.pub_key.to_vec(),
        balance,
    }
}

/// Runs `f` and returns None when it returned, or the panic text when it
/// panicked. F-1258: a bare #[should_panic] only says that SOMETHING panicked
/// and cannot look at the contract afterwards, so a rejection test could not
/// show which guard fired or that the balance survived the refusal.
fn panic_text<F: FnOnce()>(f: F) -> Option<String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(()) => None,
        Err(e) => Some(
            e.downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default(),
        ),
    }
}

/// The text assert!(expr) panics with: names the expression that failed.
fn assert_text(expr: &str) -> String {
    format!("assertion failed: {expr}")
}

// ---------------------------------------------------------------------------
// Public method: deposit
// ---------------------------------------------------------------------------

#[test]
fn test_deposit() {
    let mut c = make(10000);
    c.deposit(&alice_sig(), 500);
    assert_eq!(c.balance, 10500);
}

#[test]
fn test_deposit_multiple() {
    let mut c = make(10000);
    c.deposit(&alice_sig(), 100);
    c.deposit(&alice_sig(), 200);
    c.deposit(&alice_sig(), 300);
    assert_eq!(c.balance, 10600);
}

// With a valid owner signature the only assertion that can refuse a
// non-positive deposit is `amount > 0`; the refusal leaves the balance untouched
// and a neighbouring valid deposit through the same contract is accepted.
#[test]
fn test_deposit_rejects_zero() {
    let mut c = make(10000);
    let sig = alice_sig();
    assert!(check_sig(&sig, &c.owner), "fixture: owner signature must verify");
    let msg = panic_text(|| c.deposit(&sig, 0)).expect("a zero deposit was ACCEPTED");
    assert_eq!(msg, assert_text("amount > 0"));
    assert_eq!(c.balance, 10000, "a refused deposit changed the balance");
    c.deposit(&sig, 1);
    assert_eq!(c.balance, 10001);
}

#[test]
fn test_deposit_rejects_negative() {
    let mut c = make(10000);
    let sig = alice_sig();
    assert!(check_sig(&sig, &c.owner), "fixture: owner signature must verify");
    let msg = panic_text(|| c.deposit(&sig, -100)).expect("a negative deposit was ACCEPTED");
    assert_eq!(msg, assert_text("amount > 0"));
    assert_eq!(c.balance, 10000, "a refused deposit changed the balance");
    c.deposit(&sig, 1);
    assert_eq!(c.balance, 10001);
}

// ---------------------------------------------------------------------------
// Public method: withdraw (private method + built-in)
// ---------------------------------------------------------------------------

#[test]
fn test_withdraw_no_fee() {
    let mut c = make(10000);
    c.withdraw(&alice_sig(), 3000, 0);
    assert_eq!(c.balance, 7000);
}

#[test]
fn test_withdraw_with_fee() {
    let mut c = make(10000);
    // 1000 + 5% fee (50) = 1050
    c.withdraw(&alice_sig(), 1000, 500);
    assert_eq!(c.balance, 8950);
}

#[test]
fn test_withdraw_full_balance() {
    let mut c = make(10000);
    c.withdraw(&alice_sig(), 10000, 0);
    assert_eq!(c.balance, 0);
}

// amount > 0 holds and the owner signature verifies, so the `total <= balance`
// guard is the one that refuses; the balance is unchanged afterwards.
#[test]
fn test_withdraw_insufficient() {
    let mut c = make(10000);
    let sig = alice_sig();
    assert!(check_sig(&sig, &c.owner), "fixture: owner signature must verify");
    let msg = panic_text(|| c.withdraw(&sig, 20000, 0)).expect("an overdraft was ACCEPTED");
    assert_eq!(msg, assert_text("total <= self.balance"));
    assert_eq!(c.balance, 10000, "a refused withdrawal changed the balance");
    c.withdraw(&sig, 10000, 0); // neighbouring valid call: the full balance
    assert_eq!(c.balance, 0);
}

#[test]
fn test_withdraw_fee_exceeds_balance() {
    // 10000 - (10000 + 1% fee of 100 = 10100) -> fail. The amount alone fits
    // the balance, so only the fee can push the total over: a fee-sensitive overdraft.
    let mut c = make(10000);
    let sig = alice_sig();
    assert!(check_sig(&sig, &c.owner), "fixture: owner signature must verify");
    let fee = percent_of(10000, 100);
    assert!(fee == 100 && 10000 + fee > c.balance, "fixture: the fee must push the total over");
    let msg = panic_text(|| c.withdraw(&sig, 10000, 100)).expect("a fee overdraft was ACCEPTED");
    assert_eq!(msg, assert_text("total <= self.balance"));
    assert_eq!(c.balance, 10000, "a refused withdrawal changed the balance");
    c.withdraw(&sig, 9900, 100); // neighbouring valid call: 9900 + 99 <= 10000
    assert_eq!(c.balance, 1);
}

// ---------------------------------------------------------------------------
// Public method: scale (private helper wrapping built-in)
// ---------------------------------------------------------------------------

#[test]
fn test_scale_double() {
    let mut c = make(10000);
    c.scale(&alice_sig(), 2, 1);
    assert_eq!(c.balance, 20000);
}

#[test]
fn test_scale_half() {
    let mut c = make(10000);
    c.scale(&alice_sig(), 1, 2);
    assert_eq!(c.balance, 5000);
}

#[test]
fn test_scale_three_quarters() {
    let mut c = make(10000);
    c.scale(&alice_sig(), 3, 4);
    assert_eq!(c.balance, 7500);
}

// ---------------------------------------------------------------------------
// Public method: normalize (composed private helpers)
// ---------------------------------------------------------------------------

#[test]
fn test_normalize_clamps_and_rounds() {
    let mut c = make(10000);
    c.normalize(&alice_sig(), 0, 8000, 1000);
    assert_eq!(c.balance, 8000);
}

#[test]
fn test_normalize_rounds_down() {
    let mut c = make(7777);
    c.normalize(&alice_sig(), 0, 10000, 1000);
    assert_eq!(c.balance, 7000);
}

#[test]
fn test_normalize_clamps_up() {
    let mut c = make(50);
    c.normalize(&alice_sig(), 1000, 10000, 500);
    assert_eq!(c.balance, 1000);
}

// ---------------------------------------------------------------------------
// Composition: multi-step workflows
// ---------------------------------------------------------------------------

#[test]
fn test_deposit_then_withdraw_with_fee() {
    let mut c = make(10000);
    c.deposit(&alice_sig(), 5000); // 15000
    // 15000 - (5000 + 2% fee of 100) = 9900
    c.withdraw(&alice_sig(), 5000, 200);
    assert_eq!(c.balance, 9900);
}

#[test]
fn test_scale_then_normalize() {
    let mut c = make(10000);
    c.scale(&alice_sig(), 3, 4); // 7500
    c.normalize(&alice_sig(), 0, 10000, 1000); // 7000
    assert_eq!(c.balance, 7000);
}

// ---------------------------------------------------------------------------
// Runar compile check
// ---------------------------------------------------------------------------

#[test]
fn test_compile() {
    runar::compile_check(include_str!("FunctionPatterns.runar.rs"), "FunctionPatterns.runar.rs").unwrap();
}
