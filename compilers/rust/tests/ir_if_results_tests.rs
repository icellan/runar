//! Rule S5 of `src/ir/ref_scope.rs`: `compile_from_ir_str` refuses an `if` whose
//! `results` do not list a property one of its arms writes. Every tier dropped
//! that write and compiled a script that accepted the old value.
//!
//! Proves: each case of `conformance/negatives/ir-if-results-cases.json` is
//! refused with the shared diagnostic and the unedited programs compile. Does not
//! prove cross-tier agreement (`conformance/negatives/ir-if-results.test.ts` does).

use runar_compiler_rust::compile_from_ir_str;

fn group(key: &str) -> Vec<serde_json::Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/negatives/ir-if-results-cases.json");
    let corpus: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let programs = corpus[key].as_array().unwrap().clone();
    assert!(programs.len() >= 10);
    programs
}

#[test]
fn unedited_programs_compile() {
    for a in group("accept") {
        compile_from_ir_str(&a["ir"].to_string()).unwrap_or_else(|e| panic!("{} must compile: {}", a["name"], e));
    }
}

#[test]
fn a_property_write_missing_from_results_is_refused() {
    for c in group("cases") {
        let got = compile_from_ir_str(&c["ir"].to_string()).map(|_| ());
        assert_eq!(got, Err(c["error"].as_str().unwrap().to_string()), "{}", c["name"]);
    }
}
