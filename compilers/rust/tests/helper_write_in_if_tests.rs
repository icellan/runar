//! An `if` whose arms write properties through a private method they call. The
//! frontend left those properties out of the node's `results`, so stack lowering
//! dropped the write and the script accepted a continuation with the old value.
//!
//! Proves: every case of `conformance/negatives/helper-write-in-if-cases.json`
//! compiles from source, and its `if` nodes have the hand-written results lists.
//! Does not prove what the scripts accept (`packages/runar-testing/src/__tests__/
//! helper-write-in-if.test.ts` spends them) or cross-tier agreement
//! (`conformance/negatives/helper-write-in-if.test.ts` does).

use runar_compiler_rust::ir::{ANFBinding, ANFValue};
use runar_compiler_rust::{compile_from_source_str, compile_source_str_to_ir};

fn lists_in(bindings: &[ANFBinding], out: &mut Vec<Vec<String>>) {
    for b in bindings {
        match &b.value {
            ANFValue::If { then, else_branch, results, .. } => {
                if !results.is_empty() {
                    out.push(results.clone());
                }
                lists_in(then, out);
                lists_in(else_branch, out);
            }
            ANFValue::Loop { body, .. } => lists_in(body, out),
            _ => {}
        }
    }
}

#[test]
fn a_write_in_a_called_method_is_a_result() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/negatives/helper-write-in-if-cases.json");
    let corpus: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert!(cases.len() >= 33);
    for c in cases {
        let source = c["source"].as_str().unwrap();
        let program = compile_source_str_to_ir(source, Some("Two.runar.ts"))
            .unwrap_or_else(|e| panic!("{}: {}", c["name"], e));
        let mut got = Vec::new();
        for m in &program.methods {
            lists_in(&m.body, &mut got);
        }
        assert_eq!(serde_json::json!(got), c["results"], "{}", c["name"]);
        compile_from_source_str(source, Some("Two.runar.ts")).unwrap_or_else(|e| panic!("{}: {}", c["name"], e));
    }
}
