//! F-0977: the native intent intrinsics returned an empty value or did nothing,
//! so a contract that relies on them passed any native test. They make the
//! assertion of the compiled script now, on the witnesses a test sets.
//!
//! Does not prove: the binding of the outputs to hashOutputs, which needs a
//! preimage; the compiled script makes it.

use runar_lang::prelude::*;
use std::panic::{catch_unwind, UnwindSafe};

/// Runs `body` with the witnesses set, restores them, and tells if it passed.
fn passes(script: &[u8], outputs: &[u8], locktime: i64, body: impl FnOnce() + UnwindSafe) -> bool {
    let prev = (
        set_mock_prev_output_script(2, script.to_vec()),
        set_mock_serialised_outputs(outputs.to_vec()),
        set_mock_locktime(locktime),
    );
    let result = catch_unwind(body);
    set_mock_prev_output_script(2, prev.0);
    set_mock_serialised_outputs(prev.1);
    set_mock_locktime(prev.2);
    result.is_ok()
}

#[test]
fn extract_prev_output_script_checks_the_hash() {
    const SCRIPT: &[u8] = b"\x76\xa9\x88\xac";
    let bind = |script: &[u8]| {
        passes(script, b"", 0, || {
            assert_eq!(extract_prev_output_script(2, &hash256(SCRIPT)), SCRIPT);
        })
    };
    assert!(bind(SCRIPT));
    assert!(!bind(b"\x76\xa9\x88\xad"));
    assert!(!bind(b""));
    assert!(!passes(SCRIPT, b"", 0, || {
        extract_prev_output_script(1, &hash256(SCRIPT));
    }));

    let prefix = |hashed: usize, len: i64| {
        passes(SCRIPT, b"", 0, || {
            assert_eq!(extract_prev_output_script_prefix(2, hash256(&SCRIPT[..hashed]), len), SCRIPT);
        })
    };
    assert!(prefix(3, 3));
    assert!(!prefix(3, 4));
    assert!(!prefix(4, 5));
    assert!(!prefix(4, -1));
}

#[test]
fn require_output_p2pkh_checks_output_zero() {
    let pkh = vec![0x11u8; 20];
    let output = [&num2bin(&5000, 8)[..], b"\x19\x76\xa9\x14", &pkh, b"\x88\xac"].concat();
    let pay = |outputs: &[u8], index: i64, pkh: &[u8], amount: i64| {
        passes(b"", outputs, 0, || require_output_p2pkh(index, pkh.to_vec(), amount))
    };
    assert!(pay(&output, 0, &pkh, 5000));
    assert!(pay(&[&output[..], b"\x00"].concat(), 0, &pkh, 5000));
    assert!(!pay(b"", 0, &pkh, 5000));
    assert!(!pay(&output, 0, &pkh, 5001));
    assert!(!pay(&output, 0, &[0x22; 20], 5000));
    assert!(!pay(&[b"\x00", &output[..]].concat(), 0, &pkh, 5000));
    assert!(!pay(&output, 1, &pkh, 5000));
    assert!(!pay(&output, 0, &pkh[..19], 5000));
}

#[test]
fn current_block_height_is_the_locktime_and_refuses_a_timestamp() {
    assert_eq!(current_block_height(), 0);
    assert!(passes(b"", b"", 499999999, || assert_eq!(current_block_height(), 499999999)));
    assert!(!passes(b"", b"", 500000000, || {
        current_block_height();
    }));
}
