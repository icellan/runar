runar::native_contract! {
    #[path = "BoundedCounter.runar.rs"]
    mod contract;
}

use contract::*;

// NOTE: Contracts with property initializers define an `init()` method that sets
// default values (e.g., count = 0, active = true). In native Rust tests, you must
// call `init()` after constructing the struct to apply these defaults — the Rust
// struct literal requires all fields, but `init()` overwrites them with the
// intended initial values. At compile time, the Rúnar compiler bakes these
// defaults directly into the Bitcoin Script.

#[test]
fn test_default_initializers() {
    let mut c = BoundedCounter { count: 0, max_count: 10, active: false };
    // Call init() to apply property initializer defaults
    c.init();
    assert_eq!(c.count, 0);
    assert_eq!(c.active, true);
    c.increment(1);
    assert_eq!(c.count, 1);
}

#[test]
fn test_increment() {
    let mut c = BoundedCounter { count: 0, max_count: 10, active: false };
    c.init();
    c.increment(3);
    assert_eq!(c.count, 3);
}

/// Runs `f` and returns None when it returned, or the panic text when it
/// panicked (F-1283: a bare #[should_panic] also passes when construction,
/// init() or an earlier guard panics before the bound assertion runs).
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

// `expected` pins the bound assertion: the `self.active` guard, a setup failure
// and an overflow all carry a different message.
#[test]
#[should_panic(expected = "self.count <= self.max_count")]
fn test_rejects_increment_beyond_max() {
    let mut c = BoundedCounter { count: 0, max_count: 5, active: false };
    c.init();
    c.increment(6);
}

// With an initialized, active counter an increment that lands exactly on the
// bound succeeds and the next one fails with the bound assertion specifically.
// Initialization is checked before the panic expectation is entered.
#[test]
fn test_exact_bound_succeeds_then_next_increment_fails_at_the_bound() {
    let mut c = BoundedCounter { count: 0, max_count: 5, active: false };
    c.init();
    assert_eq!(c.count, 0);
    assert!(c.active, "fixture: init() must leave the counter active");
    c.increment(5);
    assert_eq!(c.count, 5);
    let msg = panic_text(|| c.increment(1)).expect("the increment past the bound was ACCEPTED");
    assert_eq!(msg, "assertion failed: self.count <= self.max_count");
}

#[test]
fn test_reset() {
    let mut c = BoundedCounter { count: 0, max_count: 10, active: false };
    c.init();
    c.increment(7);
    assert_eq!(c.count, 7);
    c.reset();
    assert_eq!(c.count, 0);
}

#[test]
fn test_compile() {
    runar::compile_check(include_str!("BoundedCounter.runar.rs"), "BoundedCounter.runar.rs").unwrap();
}
