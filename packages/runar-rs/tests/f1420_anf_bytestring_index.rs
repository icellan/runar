//! F-1420: the SDK ANF interpreter reads `data[i]` as the script does, the
//! unsigned value of one byte, and refuses when there is no byte at `i`. It used
//! to refuse every read as not modelled. The vectors are executed on the Spend
//! engine by conformance/negatives/f1420-bytestring-index-parity.test.ts.

use std::collections::HashMap;

use runar_lang::sdk::anf_interpreter::{compute_new_state, ANFProgram};
use runar_lang::sdk::SdkValue;

fn byte_at(data: &str, i: impl Into<num_bigint::BigInt>) -> Result<i64, String> {
    let anf: ANFProgram = serde_json::from_value(serde_json::json!({
        "contractName": "ByteStore",
        "properties": [{"name": "out", "type": "bigint", "readonly": false}],
        "methods": [{
            "name": "read",
            "params": [{"name": "data", "type": "ByteString"}, {"name": "i", "type": "bigint"}],
            "body": [
                {"name": "t0", "value": {"kind": "load_param", "name": "data"}},
                {"name": "t1", "value": {"kind": "load_param", "name": "i"}},
                {"name": "t2", "value": {"kind": "call", "func": "__array_access", "args": ["t0", "t1"]}},
                {"name": "t3", "value": {"kind": "update_prop", "name": "out", "value": "t2"}},
            ],
            "isPublic": true,
        }],
    }))
    .expect("probe ANF");
    let state = HashMap::from([("out".to_string(), SdkValue::Int(7))]);
    let args = HashMap::from([
        ("data".to_string(), SdkValue::Bytes(data.to_string())),
        ("i".to_string(), SdkValue::BigInt(i.into())),
    ]);
    match compute_new_state(&anf, "read", &state, &args, &[])?.get("out") {
        Some(SdkValue::Int(n)) => Ok(*n),
        other => panic!("unexpected result {other:?}"),
    }
}

#[test]
fn the_byte_is_unsigned() {
    let got: Vec<_> = (0..4).map(|i| byte_at("007f80ff", i)).collect();
    assert_eq!(got, [Ok(0), Ok(127), Ok(128), Ok(255)]);
}

#[test]
fn an_index_without_a_byte_is_refused() {
    for (data, i) in [("007f80ff", 4), ("007f80ff", 5), ("007f80ff", -1), ("007f80ff", 1i64 << 32), ("", 0)] {
        let e = byte_at(data, i).expect_err(&format!("{data}[{i}] was read"));
        assert!(e.contains("t2"), "refused elsewhere: {e}");
        assert!(!e.contains("model"), "refused as not modelled: {e}");
    }
    // Wider than i64: not read as 0.
    byte_at("007f80ff", num_bigint::BigInt::from(1) << 64).expect_err("index 2^64 was read");
}
