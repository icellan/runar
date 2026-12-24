//! F-0164 (part A): S1 (unique property names) and S2 (def-before-use;
//! parameters are always in scope; the method_call object is not checked;
//! F-0164 R2 is KNOWN OPEN and not asserted here) through the library entry point
//! `compile_from_ir_str`. Each case mutates the oracle-price golden IR.
//!
//! Proves: the IR API refuses each hostile shape with the shared diagnostic,
//! and the golden, an unshadowed bare-parameter ref and a method_call with an
//! unbound object still compile. Does NOT prove anything about R1 / R3 / R4.

use runar_compiler_rust::compile_from_ir_str;
use runar_compiler_rust::ir::ref_scope::{duplicate_property_message, undefined_ref_message};
use serde_json::{json, Value};

fn oracle() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/tests/oracle-price/expected-ir.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn settle(p: &mut Value) -> &mut Value {
    p["methods"].as_array_mut().unwrap().iter_mut().find(|m| m["name"] == "settle").unwrap()
}

fn index_of(m: &Value, name: &str) -> usize {
    m["body"].as_array().unwrap().iter().position(|b| b["name"] == name).unwrap()
}

fn compile(p: &Value) -> Result<(), String> {
    compile_from_ir_str(&p.to_string()).map(|_| ())
}

#[test]
fn f0164_forward_reference_is_refused() {
    let mut p = oracle();
    let s = settle(&mut p);
    let i = index_of(s, "t10");
    s["body"][i]["value"]["left"] = json!("t12");
    assert_eq!(compile(&p).unwrap_err(), undefined_ref_message("settle", "t10", "t12"));
}

#[test]
fn f0164_duplicate_property_is_refused() {
    let mut p = oracle();
    p["properties"].as_array_mut().unwrap().push(json!({"name": "receiver", "type": "PubKey", "readonly": true}));
    assert_eq!(compile(&p).unwrap_err(), duplicate_property_message("receiver"));
}

#[test]
fn f0164_controls_still_compile() {
    compile(&oracle()).expect("golden");
    let mut p = oracle();
    let s = settle(&mut p);
    let i = index_of(s, "t10");
    s["body"][i]["value"]["left"] = json!("price");
    compile(&p).expect("unshadowed bare parameter ref");
    let mut p = oracle();
    let s = settle(&mut p);
    let i = index_of(s, "t11");
    let body = s["body"].as_array_mut().unwrap();
    body.insert(i + 1, json!({"name": "hc", "value": {"kind": "method_call", "object": "c", "method": "h", "args": ["t10"]}}));
    body.insert(i + 2, json!({"name": "ha", "value": {"kind": "assert", "value": "hc"}}));
    p["methods"].as_array_mut().unwrap().push(json!({"name": "h", "params": [{"name": "q", "type": "boolean"}], "isPublic": false,
        "body": [{"name": "r", "value": {"kind": "load_param", "name": "q"}}]}));
    compile(&p).expect("method_call with an unbound object");
}
