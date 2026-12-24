//! F-0161 (CL-BUG-007): the Rust SDK ANF interpreter returned a VALUE for every
//! construct it does not model: `Undefined` for an unknown ANF kind (including
//! `raw_script`) or a binding with no kind, `Undefined` for an unknown builtin
//! and for a `method_call` naming no private method, `Int(0)` for an unknown
//! numeric bin_op, and the operand unchanged for an unknown unary op.
//! `RunarContract::call` derives the continuation state with this interpreter,
//! so a state field fed by any of those was silently wrong (an `Undefined`
//! serializes as 0). The TS reference (F-145) refuses all of them.
//!
//! Proves: each construct above now makes `compute_new_state` return `Err`
//! naming what is not modelled; `raw_script` with out_arity 0 is still accepted
//! (TS carve-out); `bbFieldMul` and `merkleRootSha256` (modelled by TS, needed
//! by StateCovenant.advanceState) compute the values TS computes -- the merkle
//! vector was checked against the compiled script in @bsv/sdk's Spend; the
//! compiler scaffolding calls, `extractSigHashType` and an equal-length
//! ByteString `&` (all modelled) are unchanged.
//! Does not prove: anything about the compiled script itself, or that every
//! ANF construct the compiler can emit is modelled -- only that an unmodelled
//! one can no longer pass silently.

use std::collections::HashMap;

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

fn expect_refused(body: serde_json::Value, needle: &str) {
    match run(body) {
        Ok(s) => panic!("expected a refusal mentioning {needle:?}, got state {s:?}"),
        Err(e) => assert!(e.contains(needle), "refusal {e:?} does not mention {needle:?}"),
    }
}

fn call_body(func: &str) -> serde_json::Value {
    serde_json::json!([
        {"name": "a", "value": {"kind": "load_const", "value": "0000"}},
        {"name": "r", "value": {"kind": "call", "func": func, "args": ["a", "a"]}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ])
}

#[test]
fn f0161_ec_add_feeding_state_is_refused() {
    expect_refused(call_body("ecAdd"), "does not model the builtin 'ecAdd'");
}

#[test]
fn f0161_unmodelled_builtins_are_refused() {
    for func in [
        // `verifyRabinSig` is absent: it is computed (X-0044), see the B1
        // tests below. `verifyWOTS` is absent too: F-0712 gave every
        // interpreter an arm for it, pinned by the wots-verdict-probe and
        // wots-verdict-abort cross-interpreter vectors.
        "blake3Hash", "blake3Compress", "verifySLHDSA_SHA2_128s",
        "p256Add", "p384Mul", "verifyECDSA_P256", "merkleRootHash256", "ecMulGen",
    ] {
        expect_refused(call_body(func), &format!("does not model the builtin '{func}'"));
    }
}

#[test]
fn f0161_raw_script_out_arity_1_is_refused() {
    expect_refused(
        serde_json::json!([
            {"name": "r", "value": {"kind": "raw_script", "bytes": "76", "in_arity": 0, "out_arity": 1}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "does not model the ANF binding kind 'raw_script'",
    );
}

#[test]
fn f0161_control_raw_script_out_arity_0_is_accepted() {
    let s = run(serde_json::json!([
        {"name": "r", "value": {"kind": "raw_script", "bytes": "75", "in_arity": 1, "out_arity": 0}},
        {"name": "c", "value": {"kind": "load_const", "value": 9}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "c"}}
    ]))
    .expect("out_arity 0 is a check, not a value");
    assert_eq!(s["p"], SdkValue::Int(9));
}

#[test]
fn f0161_unknown_kind_and_missing_kind_are_refused() {
    expect_refused(
        serde_json::json!([
            {"name": "r", "value": {"kind": "totally_bogus_kind"}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "does not model the ANF binding kind 'totally_bogus_kind'",
    );
    expect_refused(
        serde_json::json!([
            {"name": "r", "value": {}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "does not model the ANF binding kind ''",
    );
}

#[test]
fn f0161_unknown_numeric_bin_op_is_refused() {
    expect_refused(
        serde_json::json!([
            {"name": "a", "value": {"kind": "load_const", "value": 2}},
            {"name": "r", "value": {"kind": "bin_op", "op": "**", "left": "a", "right": "a"}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "does not model the binary operator '**' on numeric operands",
    );
}

#[test]
fn f0161_unknown_bytes_bin_op_is_refused_and_bytes_and_still_computes() {
    // Already refused before F-0161 (D12 BM-F4); pinned here as a regression.
    expect_refused(
        serde_json::json!([
            {"name": "a", "value": {"kind": "load_const", "value": "ff"}},
            {"name": "r", "value": {"kind": "bin_op", "op": "<<", "left": "a", "right": "a", "result_type": "bytes"}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "on ByteString operands",
    );
    // CONTROL: equal-length ByteString & is modelled exactly.
    let s = run(serde_json::json!([
        {"name": "a", "value": {"kind": "load_const", "value": "ff"}},
        {"name": "b", "value": {"kind": "load_const", "value": "0f"}},
        {"name": "r", "value": {"kind": "bin_op", "op": "&", "left": "a", "right": "b", "result_type": "bytes"}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ]))
    .expect("bytes & is modelled");
    assert_eq!(s["p"], SdkValue::Bytes("0f".to_string()));
}

#[test]
fn f0161_unknown_unary_ops_are_refused() {
    expect_refused(
        serde_json::json!([
            {"name": "a", "value": {"kind": "load_const", "value": 5}},
            {"name": "r", "value": {"kind": "unary_op", "op": "abs", "operand": "a"}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "does not model the unary operator 'abs' on numeric operands",
    );
    expect_refused(
        serde_json::json!([
            {"name": "a", "value": {"kind": "load_const", "value": "ff"}},
            {"name": "r", "value": {"kind": "unary_op", "op": "-", "operand": "a", "result_type": "bytes"}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "does not model the unary operator '-' on ByteString operands",
    );
}

#[test]
fn f0161_unresolved_method_call_is_refused() {
    expect_refused(
        serde_json::json!([
            {"name": "r", "value": {"kind": "method_call", "object": "this", "method": "nope", "args": []}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "cannot resolve method_call 'nope'",
    );
}

#[test]
fn f0161_control_bb_field_mul_and_merkle_root_match_ts() {
    let s = run(serde_json::json!([
        {"name": "a", "value": {"kind": "load_const", "value": 2013265920}},
        {"name": "b", "value": {"kind": "load_const", "value": 2013265919}},
        {"name": "r", "value": {"kind": "call", "func": "bbFieldMul", "args": ["a", "b"]}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ]))
    .expect("bbFieldMul is modelled");
    assert_eq!(s["p"], SdkValue::Int(2));

    let proof = format!("{}{}{}{}", "aa".repeat(32), "bb".repeat(32), "cc".repeat(32), "dd".repeat(32));
    let s = run(serde_json::json!([
        {"name": "l", "value": {"kind": "load_const", "value": "11".repeat(32)}},
        {"name": "pr", "value": {"kind": "load_const", "value": proof}},
        {"name": "i", "value": {"kind": "load_const", "value": 5}},
        {"name": "d", "value": {"kind": "load_const", "value": 4}},
        {"name": "r", "value": {"kind": "call", "func": "merkleRootSha256", "args": ["l", "pr", "i", "d"]}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ]))
    .expect("merkleRootSha256 is modelled");
    assert_eq!(
        s["p"],
        SdkValue::Bytes("17a34bb7bca6ae6c844340326be8a73283e1112c6604e7a7eeaefdbcc1fc0a3d".to_string())
    );
}

#[test]
fn f0161_control_scaffolding_and_sighash_type_still_evaluate() {
    let s = run(serde_json::json!([
        {"name": "s0", "value": {"kind": "call", "func": "computeStateOutput", "args": []}},
        {"name": "s1", "value": {"kind": "call", "func": "buildChangeOutput", "args": []}},
        {"name": "s2", "value": {"kind": "call", "func": "super", "args": []}},
        {"name": "pre", "value": {"kind": "load_const", "value": "00"}},
        {"name": "h", "value": {"kind": "call", "func": "extractSigHashType", "args": ["pre"]}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "h"}}
    ]))
    .expect("scaffolding calls are modelled");
    assert_eq!(s["p"], SdkValue::Int(0x41));
}

// ---------------------------------------------------------------------------
// F-0161 review round (B1 / B2 / N1)
// ---------------------------------------------------------------------------

/// X-0044 round 2: real in-range operands. n = 77 = 7 * 11, msg = 0x0000,
/// sig = 2: (2^2 + 0x3b) mod 77 == SHA256(0x0000) mod 77, so padding `3b`
/// verifies and `3c` does not. The earlier `"0000"` operands made n = 0, where
/// the compiled script ABORTS (sig < n gate), so they no longer give a verdict.
fn rabin_then_with(padding: &str, n: i64, consumer: serde_json::Value) -> serde_json::Value {
    let mut body = vec![
        serde_json::json!({"name": "m", "value": {"kind": "load_const", "value": "0000"}}),
        serde_json::json!({"name": "s", "value": {"kind": "load_const", "value": 2}}),
        serde_json::json!({"name": "q", "value": {"kind": "load_const", "value": padding}}),
        serde_json::json!({"name": "k", "value": {"kind": "load_const", "value": n}}),
        serde_json::json!({"name": "v", "value": {"kind": "call", "func": "verifyRabinSig", "args": ["m", "s", "q", "k"]}}),
    ];
    body.extend(consumer.as_array().unwrap().iter().cloned());
    serde_json::Value::Array(body)
}

fn rabin_then(consumer: serde_json::Value) -> serde_json::Value {
    rabin_then_with("3b", 77, consumer)
}

/// B1 (X-0044): a `verifyRabinSig` result written to state is COMPUTED (was:
/// refused under F-0161, p = 0 before it): true for the valid padding, false
/// for the wrong one.
#[test]
fn f0161_verify_rabin_sig_feeding_update_prop_is_computed() {
    let to_state = serde_json::json!([
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "v"}}
    ]);
    let s = run(rabin_then(to_state.clone())).expect("verifyRabinSig is computed");
    assert!(matches!(s["p"], SdkValue::Bool(true)), "p: {:?}", s["p"]);
    let s = run(rabin_then_with("3c", 77, to_state)).expect("verifyRabinSig is computed");
    assert!(matches!(s["p"], SdkValue::Bool(false)), "p: {:?}", s["p"]);
}

/// B1 (X-0044): a `verifyRabinSig` result used as an `if` condition takes the
/// arm its computed value selects (was: refused; before that, silently the
/// else arm).
#[test]
fn f0161_verify_rabin_sig_feeding_if_is_computed() {
    let s = run(rabin_then(serde_json::json!([
        {"name": "c", "value": {"kind": "if", "cond": "v",
            "then": [{"name": "o", "value": {"kind": "load_const", "value": 1}},
                     {"name": "u1", "value": {"kind": "update_prop", "name": "p", "value": "o"}}],
            "else": [{"name": "t", "value": {"kind": "load_const", "value": 2}},
                     {"name": "u2", "value": {"kind": "update_prop", "name": "p", "value": "t"}}]}}
    ])))
    .expect("verifyRabinSig is computed");
    assert_eq!(s["p"], SdkValue::Int(1));
}

/// B1 (X-0044): a `verifyRabinSig` reached through `!` or an `@ref:` alias is
/// a computed value flowing through the interpreter (was: refused).
#[test]
fn f0161_verify_rabin_sig_through_not_or_alias_is_computed() {
    let s = run(rabin_then(serde_json::json!([
        {"name": "n", "value": {"kind": "unary_op", "op": "!", "operand": "v"}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "n"}}
    ])))
    .expect("verifyRabinSig is computed");
    assert!(matches!(s["p"], SdkValue::Bool(false)), "p: {:?}", s["p"]);
    let s = run(rabin_then(serde_json::json!([
        {"name": "w", "value": {"kind": "load_const", "value": "@ref:v"}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "w"}}
    ])))
    .expect("verifyRabinSig is computed");
    assert!(matches!(s["p"], SdkValue::Bool(true)), "p: {:?}", s["p"]);
}

/// X-0044 round 2 (review B1): where the compiled script ABORTS -- padding >=
/// 65536, or sig >= n (n = 0 always) -- the interpreter aborts too, in lenient
/// mode as well, even when the consumer is `!` (it used to answer false, so
/// `assert(!verifyRabinSig(..))` reported a spend the chain rejects).
#[test]
fn x0044_verify_rabin_sig_script_aborts_are_refused() {
    let not_v = serde_json::json!([
        {"name": "n", "value": {"kind": "unary_op", "op": "!", "operand": "v"}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "n"}}
    ]);
    expect_refused(rabin_then_with("3b", 0, not_v.clone()), "verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)");
    expect_refused(rabin_then_with("3b", 2, not_v.clone()), "verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)");
    expect_refused(rabin_then_with("000001", 77, not_v.clone()), "verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)");
    // 65535 is in range: an answer (false), not an abort.
    let s = run(rabin_then_with("ffff", 77, not_v)).expect("padding 65535 is in range");
    assert!(matches!(s["p"], SdkValue::Bool(true)), "p: {:?}", s["p"]);
}

/// B1 CONTROL: the assert-only shape (BlackjackBet) still derives state.
#[test]
fn f0161_control_verify_rabin_sig_assert_only_still_derives_state() {
    let s = run(rabin_then(serde_json::json!([
        {"name": "x", "value": {"kind": "assert", "value": "v"}},
        {"name": "c", "value": {"kind": "load_const", "value": 9}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "c"}}
    ])))
    .expect("assert-only verifyRabinSig keeps deriving state");
    assert_eq!(s["p"], SdkValue::Int(9));
}

/// B2: `~` on a ByteString, keyed `result_type` exactly as every compiler
/// emits it, inverts the bytes (Ruby / TS: "ff" -> "00"; was: Int(0)).
#[test]
fn f0161_bytes_invert_from_compiler_key_matches_ts() {
    let s = run(serde_json::json!([
        {"name": "a", "value": {"kind": "load_const", "value": "ff"}},
        {"name": "r", "value": {"kind": "unary_op", "op": "~", "operand": "a", "result_type": "bytes"}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ]))
    .expect("bytes ~ is modelled");
    assert_eq!(s["p"], SdkValue::Bytes("00".to_string()));
}

/// B2: `-` on a ByteString operand is refused even without a `result_type`.
#[test]
fn f0161_negate_bytes_operand_is_refused_without_result_type() {
    expect_refused(
        serde_json::json!([
            {"name": "a", "value": {"kind": "load_const", "value": "ff"}},
            {"name": "r", "value": {"kind": "unary_op", "op": "-", "operand": "a"}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "does not model the unary operator '-' on ByteString operands",
    );
}

/// N1: a non-numeric ByteString read as a number is refused (was: 0), as TS
/// and Ruby refuse it.
#[test]
fn f0161_non_numeric_bytes_read_as_number_is_refused() {
    expect_refused(
        serde_json::json!([
            {"name": "a", "value": {"kind": "load_const", "value": "ab"}},
            {"name": "one", "value": {"kind": "load_const", "value": 1}},
            {"name": "r", "value": {"kind": "bin_op", "op": "+", "left": "a", "right": "one"}},
            {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
        ]),
        "is not a number",
    );
}

/// N1 CONTROL: a digit-only string is read as decimal, as TS reads it.
#[test]
fn f0161_control_digit_only_bytes_read_as_decimal() {
    let s = run(serde_json::json!([
        {"name": "a", "value": {"kind": "load_const", "value": "12"}},
        {"name": "one", "value": {"kind": "load_const", "value": 1}},
        {"name": "r", "value": {"kind": "bin_op", "op": "+", "left": "a", "right": "one"}},
        {"name": "u", "value": {"kind": "update_prop", "name": "p", "value": "r"}}
    ]))
    .expect("digit-only string reads as decimal");
    assert_eq!(s["p"], SdkValue::Int(13));
}
