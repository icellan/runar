//! F-0204 / F-0250: the artifact records which part of the locking script each
//! Sig and SigHashPreimage param is checked against.
//!
//! Proves: the exact JSON text of `scriptCodeParams` and `scriptCodePaths` (key
//! order included), or their absence, for every contract in the `shapes` list of
//! conformance/sdk-call/script-code-params.json, whose expectations are written
//! by hand.
//! Does not prove: what an SDK does with the field.

use runar_compiler_rust::compile_from_source_str;

#[test]
fn f0204_script_code_params() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-call/script-code-params.json");
    let vector: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let shapes = vector["shapes"].as_array().unwrap();
    assert!(!shapes.is_empty());
    for s in shapes {
        let name = s["name"].as_str().unwrap();
        let art = compile_from_source_str(s["source"].as_str().unwrap(), Some("C.runar.ts")).expect(name);
        // Serialize the artifact itself (not via serde_json::Value, which sorts
        // keys) so the key order the CLI writes is what is checked.
        let text = serde_json::to_string(&art).unwrap();
        for (field, end) in [("scriptCodeParams", "}]"), ("scriptCodePaths", "]}]")] {
            let got = text
                .split_once(&format!("\"{field}\":"))
                .map(|(_, rest)| &rest[..rest.find(end).unwrap() + end.len()]);
            assert_eq!(got, s[field].as_str(), "{name} {field}");
        }
    }
}
