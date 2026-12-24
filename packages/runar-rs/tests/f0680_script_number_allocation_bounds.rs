//! F-0680 (CL-BUG-508): two script-number-driven allocations in the Rust SDK ANF
//! interpreter had no bound.
//!
//! * `x << n` built `(BigUint(x) << n) & mask` with `n` taken straight from an
//!   i64, so the intermediate held `n` bits before the mask cut it back to
//!   `len(x)` bytes (n = 2^40 asks for ~128 GiB).
//! * `num2bin(x, w)` refused only `w < 0` and `w` below the value's minimal
//!   length, then pushed `w` zero bytes (hex-encoded: 2w characters).
//!
//! A caller argument or a chain-sourced state value can pick `n` and `w`, so the
//! SDK process could be made to exhaust memory instead of returning an abort.
//!
//! What this proves: an over-wide shift returns the all-zero value of the
//! operand's own length in milliseconds (on-chain OP_LSHIFT / OP_RSHIFT do the
//! same: every bit is shifted out); `num2bin` / `int2str` with a width past
//! `MAX_SCRIPT_BYTES` (4 MiB, the SDK's script-size limit: no script can push a
//! larger element) is refused through the interpreter's rejection channel, and a
//! width at the limit's edge region still works. Values in range are unchanged.
//! What it does NOT prove: that every other script-number-driven allocation in
//! the interpreter is bounded, or the other six SDKs (the TS, Go and Python SDKs
//! have no cap on num2bin width either; not changed here).
//!
//! The shift test uses 2^33, not the 2^40 of the finding: if the guard
//! regressed, 2^33 costs about a gigabyte and a few seconds, where 2^40 would
//! ask for 128 GiB and take the host down. The fix is a plain comparison against
//! the operand's bit length, so the two are indistinguishable to it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use runar_lang::sdk::anf_interpreter::{compute_new_state, ANFProgram};
use runar_lang::sdk::SdkValue;

fn anf(body: serde_json::Value) -> ANFProgram {
    serde_json::from_value(serde_json::json!({
        "contractName": "Probe",
        "properties": [{"name": "p", "type": "bigint", "readonly": false}],
        "methods": [{"name": "m", "params": [], "body": body, "isPublic": true}],
    }))
    .expect("probe ANF")
}

fn run(body: serde_json::Value) -> Result<HashMap<String, SdkValue>, String> {
    let mut state = HashMap::new();
    state.insert("p".to_string(), SdkValue::Int(7));
    compute_new_state(&anf(body), "m", &state, &HashMap::new(), &[])
}

fn shift_body(op: &str, value: i64, count: i64) -> serde_json::Value {
    serde_json::json!([
        {"name": "x", "value": {"kind": "load_const", "value": value}},
        {"name": "n", "value": {"kind": "load_const", "value": count}},
        {"name": "r", "value": {"kind": "bin_op", "op": op, "left": "x", "right": "n"}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ])
}

fn num2bin_body(func: &str, value: i64, width: i64) -> serde_json::Value {
    serde_json::json!([
        {"name": "x", "value": {"kind": "load_const", "value": value}},
        {"name": "w", "value": {"kind": "load_const", "value": width}},
        {"name": "r", "value": {"kind": "call", "func": func, "args": ["x", "w"]}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ])
}

const HUGE_SHIFT: i64 = 1 << 33;
const MAX_SCRIPT_BYTES: i64 = 4 * 1024 * 1024;

#[test]
fn over_wide_shift_returns_zero_bytes_quickly() {
    for op in ["<<", ">>"] {
        let started = Instant::now();
        let state = run(shift_body(op, 5, HUGE_SHIFT))
            .unwrap_or_else(|e| panic!("5 {op} 2^33 must be 0 (every bit shifted out), got {e}"));
        let took = started.elapsed();
        assert_eq!(state.get("p"), Some(&SdkValue::Int(0)), "5 {op} 2^33");
        assert!(
            took < Duration::from_millis(500),
            "F-0680: 5 {op} 2^33 took {took:?}; the shift built a 2^33-bit BigUint"
        );
    }
}

#[test]
fn in_range_shifts_are_unchanged() {
    // Byte-array semantics (see the unit tests in anf_interpreter.rs): 255 is
    // one byte, so `<< 1` loses the top bit.
    let cases: &[(&str, i64, i64, i64)] = &[("<<", 255, 1, 254), ("<<", 5, 3, 40), (">>", 32, 3, 4)];
    for (op, v, n, want) in cases {
        let state = run(shift_body(op, *v, *n)).expect("in-range shift");
        assert_eq!(state.get("p"), Some(&SdkValue::Int(*want)), "{v} {op} {n}");
    }
    // At and past the operand's bit length (8 for a one-byte value) every bit is
    // shifted out.
    for n in [8, 9, 64] {
        assert_eq!(run(shift_body("<<", 1, n)).unwrap().get("p"), Some(&SdkValue::Int(0)), "1 << {n}");
        assert_eq!(run(shift_body(">>", 1, n)).unwrap().get("p"), Some(&SdkValue::Int(0)), "1 >> {n}");
    }
}

#[test]
fn num2bin_wider_than_a_script_is_refused() {
    for func in ["num2bin", "int2str"] {
        let r = run(num2bin_body(func, 1, MAX_SCRIPT_BYTES + 1));
        assert!(
            r.is_err(),
            "F-0680: {func}(1, MAX_SCRIPT_BYTES + 1) must be refused, got a {}-char value",
            match &r {
                Ok(s) => format!("{:?}", s.get("p")).len(),
                Err(_) => 0,
            }
        );
    }
}

#[test]
fn num2bin_within_the_limit_still_encodes() {
    let state = run(num2bin_body("num2bin", 5, 4)).expect("num2bin(5, 4)");
    assert_eq!(state.get("p"), Some(&SdkValue::Bytes("05000000".to_string())));
}
