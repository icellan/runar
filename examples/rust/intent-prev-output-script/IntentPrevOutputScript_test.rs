//! IntentPrevOutputScript as native Rust.
//!
//! The contract calls `len`, which `packages/runar-rs` did not ship, so it had
//! never been compiled as Rust.
//!
//! `extract_prev_output_script` is a witness-bridge intrinsic: on-chain the
//! compiler emits `hash256(witness) == expected_script_hash` against an
//! auto-injected method parameter (`_prevOutScript_0`: the 0 is a compile-time
//! label for caller-supplied witness bytes, not a transaction input; see the
//! contract header for what is and is not bound). Natively the witness is the
//! one a test sets with `set_mock_prev_output_script`, under the same assertion
//! (F-0977). Until then the stub returned an empty value and `bind()` could not
//! run.

runar::native_contract! {
    #[path = "IntentPrevOutputScript.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::*;

const SCRIPT: &[u8] = b"a previous output script";

fn bind(witness: &[u8]) -> Bigint {
    let mut c = IntentPrevOutputScript { expected_hash: hash256(SCRIPT), count: 0 };
    set_mock_prev_output_script(0, witness.to_vec());
    c.bind();
    c.count
}

#[test]
fn bind_accepts_the_script_that_hashes_to_the_expected_value() {
    assert_eq!(bind(SCRIPT), 1);
}

#[test]
#[should_panic(expected = "does not hash to the expected value")]
fn bind_refuses_another_script() {
    bind(b"another script");
}

#[test]
#[should_panic(expected = "does not hash to the expected value")]
fn bind_refuses_a_missing_script() {
    bind(b"");
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("IntentPrevOutputScript.runar.rs"),
        "IntentPrevOutputScript.runar.rs",
    )
    .unwrap();
}
