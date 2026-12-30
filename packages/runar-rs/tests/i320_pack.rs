//! #320: pack(n) is the MINIMAL script-number encoding (OP_BIN2NUM OP_SIZE OP_NUM2BIN)
//! and unpack is OP_BIN2NUM. Expected bytes are hand-written; the compiled script is
//! run against the same ones in conformance/negatives/i320-pack-minimal-encoding-parity.test.ts.
//! The `<<` case hands pack a NON-minimal stack value (2 << 8 leaves [0x00]), which
//! OP_BIN2NUM accepts, so the interpreter's minimal-operand gate must not refuse it.

use runar_lang::prelude::{pack, unpack};
use runar_lang::sdk::anf_interpreter::{compute_new_state, ANFProgram};
use runar_lang::sdk::SdkValue;
use std::collections::HashMap;

const PACK: &str = r#"{"contractName": "Pack320", "properties": [{"name": "r", "type": "ByteString", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "v", "value": {"kind": "call", "func": "pack", "args": ["x"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}"#;
const SHIFT: &str = r#"{"contractName": "Pack320", "properties": [{"name": "r", "type": "ByteString", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "y", "value": {"kind": "load_param", "name": "b"}}, {"name": "s", "value": {"kind": "bin_op", "op": "<<", "left": "x", "right": "y"}}, {"name": "v", "value": {"kind": "call", "func": "pack", "args": ["s"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}"#;
const UNPACK: &str = r#"{"contractName": "Pack320", "properties": [{"name": "r", "type": "bigint", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "ByteString"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "v", "value": {"kind": "call", "func": "unpack", "args": ["x"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}"#;

fn run(src: &str, a: SdkValue, b: i64, r: SdkValue) -> SdkValue {
    let anf: ANFProgram = serde_json::from_str(src).unwrap();
    let state = HashMap::from([("r".to_string(), r)]);
    let args = HashMap::from([("a".to_string(), a), ("b".to_string(), SdkValue::Int(b))]);
    compute_new_state(&anf, "m", &state, &args, &[]).unwrap()["r"].clone()
}

fn bytes(h: &str) -> SdkValue {
    SdkValue::Bytes(h.to_string())
}

#[test]
fn pack_is_the_minimal_encoding() {
    for (n, want) in [(0i64, ""), (5i64, "05"), (-1i64, "81"), (127i64, "7f"), (128i64, "8000"), (-127i64, "ff"), (-128i64, "8080"), (255i64, "ff00"), (256i64, "0001"), (-32768i64, "008080")] {
        let packed = pack(n);
        let hex: String = packed.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, want, "pack({n})");
        assert_eq!(unpack(&packed), n);
        assert_eq!(run(PACK, SdkValue::Int(n), 0, bytes("aa")), bytes(want));
        assert_eq!(run(UNPACK, bytes(want), 0, SdkValue::Int(99)), SdkValue::Int(n));
    }
    // i64::MIN needs a ninth byte for the sign.
    assert_eq!(unpack(pack(i64::MIN)), i64::MIN);
    assert_eq!(pack(i64::MIN).len(), 9);
}

#[test]
fn pack_accepts_a_non_minimal_shift_result() {
    assert_eq!(run(SHIFT, SdkValue::Int(2), 8, bytes("aa")), bytes(""));
}
