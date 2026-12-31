//! F-0488: a property holds the exact bytes the method wrote to it. `1 >> 1` leaves the
//! one byte 0x00, not the minimal (empty) zero, and stack lowering only renames the slot,
//! so a later read in the same method sees those bytes. The interpreter re-minimised the
//! value at the property: it passed a spend the script aborts (OP_ADD refuses the operand)
//! and refused one the script accepts (OP_AND on unequal widths).
//!
//! The script verdict of every case is proved on the real Spend engine by
//! packages/runar-sdk/src/__tests__/f0488-property-raw-bytes.test.ts, which has the same
//! cases. This file proves only that this tier agrees with it.

use std::collections::HashMap;

use runar_lang::sdk::anf_interpreter::{execute_strict, ANFProgram};
use runar_lang::sdk::SdkValue;

/// (name, source, x, k, v or `None` when the script aborts, ANF)
const CASES: &[(&str, &str, i64, i64, Option<i64>, &str)] = &[
    (
        "non-minimal zero read by +",
        "this.v = x >> k; this.v = this.v + 1n",
        1,
        1,
        None,
        r#"{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_param","name":"k"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
  {"name":"t5","value":{"kind":"load_const","value":"1n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}"#,
    ),
    (
        "minimal shift result read by +",
        "this.v = x >> k; this.v = this.v + 1n",
        2,
        1,
        Some(2),
        r#"{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_param","name":"k"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
  {"name":"t5","value":{"kind":"load_const","value":"1n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}"#,
    ),
    (
        "width kept for a later &",
        "this.v = x << k; this.v = this.v & 5n",
        2,
        8,
        Some(0),
        r#"{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_param","name":"k"}},
  {"name":"t2","value":{"kind":"bin_op","op":"<<","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
  {"name":"t5","value":{"kind":"load_const","value":"5n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"&","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}"#,
    ),
    (
        "written by a helper",
        "this.w(x, k); this.v = this.v + 1n, w(x, k) { this.v = x >> k }",
        1,
        1,
        None,
        r#"{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
{"name":"w","isPublic":false,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_param","name":"k"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}}]},
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_param","name":"k"}},
  {"name":"t2","value":{"kind":"load_const","value":"@this"}},
  {"name":"t3","value":{"kind":"method_call","object":"t2","method":"w","args":["t0","t1"]}},
  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
  {"name":"t5","value":{"kind":"load_const","value":"1n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}"#,
    ),
    (
        "read by a helper",
        "this.v = x >> k; this.v = this.r(), r() { return this.v + 1n }",
        1,
        1,
        None,
        r#"{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
{"name":"r","isPublic":false,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"v"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_param","name":"k"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
  {"name":"t4","value":{"kind":"load_const","value":"@this"}},
  {"name":"t5","value":{"kind":"method_call","object":"t4","method":"r","args":[]}},
  {"name":"t6","value":{"kind":"update_prop","name":"v","value":"t5"}}]}]}"#,
    ),
    (
        "overwritten by a helper",
        "this.v = x >> k; this.z(k); this.v = this.v + 1n, z(k) { this.v = k }",
        1,
        1,
        Some(2),
        r#"{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
{"name":"z","isPublic":false,"params":[{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"k"}},
  {"name":"t1","value":{"kind":"update_prop","name":"v","value":"t0"}}]},
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_param","name":"k"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
  {"name":"t4","value":{"kind":"load_param","name":"k"}},
  {"name":"t5","value":{"kind":"load_const","value":"@this"}},
  {"name":"t6","value":{"kind":"method_call","object":"t5","method":"z","args":["t4"]}},
  {"name":"t7","value":{"kind":"load_prop","name":"v"}},
  {"name":"t8","value":{"kind":"load_const","value":"1n"}},
  {"name":"t9","value":{"kind":"bin_op","op":"+","left":"t7","right":"t8"}},
  {"name":"t10","value":{"kind":"update_prop","name":"v","value":"t9"}}]}]}"#,
    ),
];

#[test]
fn f0488_property_keeps_raw_bytes_within_a_call() {
    for (name, src, x, k, want, anf) in CASES {
        let anf: ANFProgram = serde_json::from_str(anf).expect("probe ANF");
        let state = HashMap::from([("v".to_string(), SdkValue::Int(7))]);
        let args = HashMap::from([
            ("x".to_string(), SdkValue::Int(*x)),
            ("k".to_string(), SdkValue::Int(*k)),
        ]);
        let got = execute_strict(&anf, "f", &state, &args, &[]);
        match want {
            None => assert!(got.is_err(), "{name}: {src}: the script aborts, the interpreter accepted"),
            Some(v) => {
                let state = got.unwrap_or_else(|e| panic!("{name}: {src}: refused: {e:?}")).0;
                assert_eq!(state.get("v"), Some(&SdkValue::Int(*v)), "{name}: {src}");
            }
        }
    }
}
