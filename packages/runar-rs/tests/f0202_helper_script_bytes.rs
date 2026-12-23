//! F-0202 (CL-BUG-285): the raw stack bytes of a byte-array-op result (`n >> 1n` of 1
//! leaves the one-byte, non-minimal 0x00) stopped at the private-method boundary, in
//! both directions. The interpreter re-minimised the value there, so strict mode
//! accepted a spend the script aborts on (OP_ADD / OP_NUMEQUAL refuse a non-minimal
//! operand), and refused a chained byte op the script accepts (OP_OR length
//! mismatch). Port of the TypeScript fix F-0004.
//!
//! The ANF programs are the compiler's own output for the source in each `src`
//! (constructor method removed).
//!
//! Proves: the bytes follow an argument into a helper and a return value out of it,
//! the caller's entries do not reach the helper's same-named bindings, and a
//! reassigned public param keeps its bytes. Does NOT prove: that bytes follow a
//! property a helper writes and the caller reads, or anything about the script itself
//! (the TypeScript spec has the same limits).

use std::collections::HashMap;

use runar_lang::sdk::anf_interpreter::{execute_strict, ANFProgram};
use runar_lang::sdk::SdkValue;

fn run(anf: &str, n: i64) -> Result<(), String> {
    let anf: ANFProgram = serde_json::from_str(anf).expect("probe ANF");
    let args = HashMap::from([("x".to_string(), SdkValue::Int(7))]);
    execute_strict(&anf, "f", &HashMap::new(), &args, &[SdkValue::Int(n)])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// `assert(this.h(this.n >> 1n) === 0n), h(x) = x + 0n`
#[test]
fn f0202_argument_consumed_in_the_helper_aborts() {
    let r = run(
        r#"{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"h","isPublic":false,"params":[{"name":"x","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_const","value":"0n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"load_const","value":"@this"}},
  {"name":"t4","value":{"kind":"method_call","object":"t3","method":"h","args":["t2"]}},
  {"name":"t5","value":{"kind":"load_const","value":"0n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"assert","value":"t6"}}]}]}"#,
        1,
    );
    let e = r.expect_err("the script aborts on the non-minimal operand");
    assert!(e.contains("'t2'"), "aborted somewhere else: {e}");
}

/// `assert(this.g() === 0n), g() = this.n >> 1n`
#[test]
fn f0202_return_consumed_by_the_caller_aborts() {
    let r = run(
        r#"{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"g","isPublic":false,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_const","value":"@this"}},
  {"name":"t1","value":{"kind":"method_call","object":"t0","method":"g","args":[]}},
  {"name":"t2","value":{"kind":"load_const","value":"0n"}},
  {"name":"t3","value":{"kind":"bin_op","op":"===","left":"t1","right":"t2"}},
  {"name":"t4","value":{"kind":"assert","value":"t3"}}]}]}"#,
        1,
    );
    let e = r.expect_err("the script aborts on the non-minimal operand");
    assert!(e.contains("'t3'"), "aborted somewhere else: {e}");
}

/// `assert((this.g() | 5n) === 5n), g() = this.n << 8n`
#[test]
fn f0202_chained_byte_op_on_a_return_is_accepted() {
    let r = run(
        r#"{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"g","isPublic":false,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"8n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"<<","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_const","value":"@this"}},
  {"name":"t1","value":{"kind":"method_call","object":"t0","method":"g","args":[]}},
  {"name":"t2","value":{"kind":"load_const","value":"5n"}},
  {"name":"t3","value":{"kind":"bin_op","op":"|","left":"t1","right":"t2"}},
  {"name":"t4","value":{"kind":"load_const","value":"5n"}},
  {"name":"t5","value":{"kind":"bin_op","op":"===","left":"t3","right":"t4"}},
  {"name":"t6","value":{"kind":"assert","value":"t5"}}]}]}"#,
        2,
    );
    r.expect("the script accepts this spend");
}

/// `assert(this.h(this.n << 8n) === 5n), h(x) = x | 5n`
#[test]
fn f0202_chained_byte_op_on_an_argument_is_accepted() {
    let r = run(
        r#"{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"h","isPublic":false,"params":[{"name":"x","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_const","value":"5n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"|","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"8n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"<<","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"load_const","value":"@this"}},
  {"name":"t4","value":{"kind":"method_call","object":"t3","method":"h","args":["t2"]}},
  {"name":"t5","value":{"kind":"load_const","value":"5n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"assert","value":"t6"}}]}]}"#,
        2,
    );
    r.expect("the script accepts this spend");
}

/// `a = this.n >> 1n; assert(this.k() === 3n); assert((a | 5n) === 5n), k() { p = this.n + 1n; return p + 1n }`
#[test]
fn f0202_caller_bytes_do_not_leak_into_the_helper() {
    let r = run(
        r#"{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"k","isPublic":false,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}},
  {"name":"p","value":{"kind":"load_const","value":"@ref:t2"}},
  {"name":"t3","value":{"kind":"load_const","value":"1n"}},
  {"name":"t4","value":{"kind":"bin_op","op":"+","left":"p","right":"t3"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"a","value":{"kind":"load_const","value":"@ref:t2"}},
  {"name":"t3","value":{"kind":"load_const","value":"@this"}},
  {"name":"t4","value":{"kind":"method_call","object":"t3","method":"k","args":[]}},
  {"name":"t5","value":{"kind":"load_const","value":"3n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"assert","value":"t6"}},
  {"name":"t8","value":{"kind":"load_const","value":"5n"}},
  {"name":"t9","value":{"kind":"bin_op","op":"|","left":"a","right":"t8"}},
  {"name":"t10","value":{"kind":"load_const","value":"5n"}},
  {"name":"t11","value":{"kind":"bin_op","op":"===","left":"t9","right":"t10"}},
  {"name":"t12","value":{"kind":"assert","value":"t11"}}]}]}"#,
        1,
    );
    r.expect("the script accepts this spend");
}

/// `x = this.n >> 1n; assert(x + 0n === 0n)`
#[test]
fn f0202_reassigned_public_param_aborts() {
    let r = run(
        r#"{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"x","value":{"kind":"load_const","value":"@ref:t2"}},
  {"name":"t3","value":{"kind":"load_param","name":"x"}},
  {"name":"t4","value":{"kind":"load_const","value":"0n"}},
  {"name":"t5","value":{"kind":"bin_op","op":"+","left":"t3","right":"t4"}},
  {"name":"t6","value":{"kind":"load_const","value":"0n"}},
  {"name":"t7","value":{"kind":"bin_op","op":"===","left":"t5","right":"t6"}},
  {"name":"t8","value":{"kind":"assert","value":"t7"}}]}]}"#,
        1,
    );
    let e = r.expect_err("the script aborts on the non-minimal operand");
    assert!(e.contains("'t5'"), "aborted somewhere else: {e}");
}
