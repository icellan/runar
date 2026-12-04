//! F-0128 — the `--ir` path enforces the `@sighash` field-usage rules (#123)
//! that the source validator applies, with the diagnostics shared by all seven
//! tiers (conformance/runner/__tests__/f0128-ir-sighash-usage-cases.json, also
//! driven through every tier's CLI by f0128-ir-sighash-usage.test.ts there).
//!
//! Before: IR declaring sigHashType 0x42 (NONE|FORKID) with extractOutputHash
//! or a state continuation, 0xc1 with extractHashPrevouts, 0x43 with two
//! add_outputs, ... compiled, because `--ir` never runs the validator.
//!
//! Proves: every refuse case is refused with its exact diagnostic, and the
//! sound modes still compile. Does not prove: anything about an IR that
//! rebuilds extractPrevOutputScript / requireOutputP2PKH under other parameter
//! names, or a relaxed check_preimage flag hidden in a private helper of a
//! method that declares no sigHashType.

use runar_compiler_rust::compile_from_ir_str;

fn corpus() -> serde_json::Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/runner/__tests__/f0128-ir-sighash-usage-cases.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn f0128_sound_modes_compile() {
    let c = corpus();
    let accept = c["accept"].as_array().unwrap();
    assert!(accept.len() >= 4);
    for a in accept {
        compile_from_ir_str(&a["ir"].to_string()).unwrap_or_else(|e| panic!("{} must compile: {}", a["name"], e));
    }
}

#[test]
fn f0128_every_violation_refused_with_shared_diagnostic() {
    let c = corpus();
    let cases = c["refuse"].as_array().unwrap();
    assert!(cases.len() >= 9);
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let want = case["error"].as_str().unwrap();
        match compile_from_ir_str(&case["ir"].to_string()) {
            Ok(_) => failures.push(format!("{}: accepted; want {:?}", name, want)),
            Err(got) if got != want => failures.push(format!("{}: got {:?}; want {:?}", name, got, want)),
            Err(_) => {}
        }
    }
    assert!(failures.is_empty(), "{} case(s) wrong:\n{}", failures.len(), failures.join("\n"));
}
