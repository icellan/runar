//! F-0290: an initial value past 2^53 - 1 that reached this compiler as a JSON
//! number, from an `--ir` file or a baked constructor arg, was written back as a
//! bare number in the artifact (`anf.properties` and `stateFields`). A reader
//! that parses numbers as doubles, the TS SDK included, rounds it.
//!
//! Proves: both are written as `"<n>n"`, as the shared vector
//! conformance/negatives/f0290-initial-value-shapes.json records. Does NOT
//! prove how an SDK reads them; the source path of this compiler, which always
//! wrote the quoted form, is graded by f0290-artifact-big-int-parity.test.ts.

use runar_compiler_rust::{
    compile_from_ir_str, compile_from_source_str_with_options, compile_source_str_to_ir, CompileOptions,
};
use serde_json::{json, Value};

/// The JSON text of every initialValue; an array stays an array.
fn texts(fields: &Value) -> Value {
    fn text(v: &Value) -> Value {
        match v {
            Value::Array(items) => Value::Array(items.iter().map(text).collect()),
            other => Value::String(other.to_string()),
        }
    }
    Value::Array(fields.as_array().unwrap().iter().map(|f| text(&f["initialValue"])).collect())
}

#[test]
fn initial_values_from_bare_ir_numbers_are_quoted() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../conformance/negatives/f0290-initial-value-shapes.json"
    ))
    .unwrap();
    let cases = vector["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let file = format!("{}.runar.ts", case["name"].as_str().unwrap());
        let program = compile_source_str_to_ir(case["source"].as_str().unwrap(), Some(&file)).unwrap();
        let mut ir = serde_json::to_value(&program).unwrap();
        let mut bare = 0;
        for p in ir["properties"].as_array_mut().unwrap() {
            let n = p["initialValue"].as_str().and_then(|s| s.strip_suffix('n')).and_then(|s| s.parse::<i64>().ok());
            if let Some(n) = n {
                p["initialValue"] = json!(n);
                bare += 1;
            }
        }
        assert!(bare > 0, "no initial value to write as a bare number");
        let artifact = serde_json::to_value(compile_from_ir_str(&ir.to_string()).unwrap()).unwrap();
        assert_eq!(texts(&artifact["anf"]["properties"]), case["properties"]);
        assert_eq!(texts(&artifact["stateFields"]), case["stateFields"]);
    }
}

#[test]
fn a_baked_constructor_arg_is_quoted() {
    let source = "import { StatefulSmartContract, assert } from 'runar-lang';\n\
        class Baked extends StatefulSmartContract {\n  a: bigint;\n\
        constructor(a: bigint) { super(a); this.a = a; }\n\
        public go(x: bigint) { assert(x > this.a); this.a = x; }\n}\n";
    let opts = CompileOptions {
        constructor_args: [("a".to_string(), json!(9007199254740993i64))].into(),
        ..Default::default()
    };
    let artifact = compile_from_source_str_with_options(source, Some("Baked.runar.ts"), &opts).unwrap();
    let artifact = serde_json::to_value(artifact).unwrap();
    assert_eq!(artifact["anf"]["properties"][0]["initialValue"], json!("9007199254740993n"));
    assert_eq!(artifact["stateFields"][0]["initialValue"], json!("9007199254740993n"));
}
