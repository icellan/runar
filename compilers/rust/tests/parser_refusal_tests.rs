//! Shapes a parser must refuse instead of dropping, Rust tier. The rows are
//! the cross-tier ones in conformance/negatives/parser-refusal-cases.json.
//!
//! Proves: this tier's parser refuses every `refuse` row with the shared text
//! and parses every `accept` row without an error. Does not prove: the other
//! tiers, or the emitted bytes (parser-refusal-parity.test.ts).

use runar_compiler_rust::frontend::parser::parse_source;
use serde_json::Value;

fn rows(kind: &str) -> Vec<Value> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/negatives/parser-refusal-cases.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let rows = v[kind].as_array().unwrap().clone();
    assert!(!rows.is_empty());
    rows
}

fn errors(row: &Value) -> Vec<String> {
    let r = parse_source(row["src"].as_str().unwrap(), Some(row["file"].as_str().unwrap()));
    r.errors.iter().map(|d| d.message.clone()).collect()
}

#[test]
fn every_refuse_row_is_refused_with_the_shared_text() {
    let mut bad = Vec::new();
    for row in rows("refuse") {
        let got = errors(&row).join("; ");
        if got.is_empty() || !got.contains(row["want"].as_str().unwrap_or("")) {
            bad.push(format!("{} {}: got [{got}]", row["item"], row["name"]));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn every_accept_row_parses() {
    for row in rows("accept") {
        let r = parse_source(row["src"].as_str().unwrap(), Some(row["file"].as_str().unwrap()));
        assert!(r.contract.is_some() && r.errors.is_empty(), "{}: {:?}", row["name"], errors(&row));
    }
}
