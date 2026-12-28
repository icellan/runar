//! F-0208 (CL-BUG-354): a state field's compile-time `initialValue` must be
//! revived against the field's declared type.
//!
//! Before the fix `revive_json_value` had arms only for `"int"`/`"bigint"`
//! and `"bool"`, and everything else that was not a string fell to a silent
//! `SdkValue::Int(0)`. The compilers write the boolean type as `"boolean"` and
//! a FixedArray initializer as a JSON array, so
//! `slots: FixedArray<bigint, 3> = [7n, 8n, 9n]` deployed the state [0, 0, 0]
//! with no error, and `flag: boolean = true` became `Int(0)` and panicked
//! inside `get_locking_script`.
//!
//! What this proves: for artifacts the Rust compiler writes (numbers in the
//! array) and the same artifacts in the TS compiler's shape (BigInt strings
//! such as "7n"), `RunarContract::new` holds the declared values in `state()`
//! (flat and nested FixedArray, boolean) and the deployed locking script's
//! state section carries those values; an initialValue that does not fit the
//! declared type (wrong array length, a non-array for a FixedArray, a string
//! that is not a number for a bigint, a number for a boolean, a fraction) is
//! refused with a message naming the field instead of being replaced by 0.
//!
//! What it does not prove: the other six SDKs (each has its own test), a real
//! node, or a spend of the deployed output.

use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{RunarContract, SdkValue};

const HEADER: &str = "import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';\n";

fn source(name: &str) -> &'static str {
    match name {
        "Arr" => r#"export class Arr extends StatefulSmartContract {
  slots: FixedArray<bigint, 3> = [7n, 8n, 9n];
  constructor() { super(); }
  public bump() { this.slots[0] = this.slots[0] + 1n; assert(true); }
}"#,
        "Flag" => r#"export class Flag extends StatefulSmartContract {
  flag: boolean = true;
  constructor() { super(); }
  public flip() { this.flag = !this.flag; assert(true); }
}"#,
        "Grid" => r#"export class Grid extends StatefulSmartContract {
  g: FixedArray<FixedArray<bigint, 2>, 2> = [[1n, 2n], [3n, 4n]];
  constructor() { super(); }
  public bump() { this.g[0][0] = this.g[0][0] + 1n; assert(true); }
}"#,
        _ => unreachable!(),
    }
}

/// The artifact as JSON, exactly as the Rust compiler writes it.
fn artifact_json(name: &str) -> serde_json::Value {
    let src = format!("{HEADER}{}", source(name));
    let a = runar_compiler_rust::compile_from_source_str(&src, Some(&format!("{name}.runar.ts")))
        .unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
    serde_json::to_value(&a).unwrap()
}

fn load(v: serde_json::Value) -> RunarArtifact {
    serde_json::from_value(v).expect("load artifact")
}

/// The same artifact with every integer leaf of the first state field's
/// initialValue written as a BigInt string ("7n"), the shape the TS compiler
/// emits.
fn ts_shaped(name: &str) -> serde_json::Value {
    fn to_bigint_strings(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Number(n) => serde_json::Value::String(format!("{n}n")),
            serde_json::Value::Array(items) => serde_json::Value::Array(items.iter().map(to_bigint_strings).collect()),
            other => other.clone(),
        }
    }
    let mut json = artifact_json(name);
    let init = json["stateFields"][0]["initialValue"].clone();
    json["stateFields"][0]["initialValue"] = to_bigint_strings(&init);
    json
}

fn with_initial_value(name: &str, init: serde_json::Value) -> RunarArtifact {
    let mut json = artifact_json(name);
    json["stateFields"][0]["initialValue"] = init;
    load(json)
}

fn panic_message(f: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let err = std::panic::catch_unwind(f).expect_err("expected a panic, got none");
    if let Some(s) = err.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = err.downcast_ref::<&str>() {
        s.to_string()
    } else {
        "<non-string panic>".to_string()
    }
}

fn int_array(xs: &[i64]) -> SdkValue {
    SdkValue::Array(xs.iter().map(|x| SdkValue::Int(*x)).collect())
}

/// The hidden `_spentOutpointHash` field as deployed; it ends the state section.
fn zero_outpoint_hash() -> String {
    "00".repeat(32)
}

fn le8(n: i64) -> String {
    format!("{:02x}{}", n, "00".repeat(7))
}

#[test]
fn fixed_array_initial_value_is_revived_and_deployed() {
    for json in [artifact_json("Arr"), ts_shaped("Arr")] {
        let c = RunarContract::new(load(json), vec![]);
        assert_eq!(c.state()["slots"], int_array(&[7, 8, 9]));
        let tail = format!("6a{}{}{}{}", le8(7), le8(8), le8(9), zero_outpoint_hash());
        let ls = c.get_locking_script();
        assert!(ls.ends_with(&tail), "Arr: locking script ...{}, want suffix {tail}", &ls[ls.len() - tail.len()..]);
    }
}

#[test]
fn nested_fixed_array_initial_value_is_revived_and_deployed() {
    for json in [artifact_json("Grid"), ts_shaped("Grid")] {
        let c = RunarContract::new(load(json), vec![]);
        assert_eq!(c.state()["g"], SdkValue::Array(vec![int_array(&[1, 2]), int_array(&[3, 4])]));
        let tail = format!("6a{}{}{}{}{}", le8(1), le8(2), le8(3), le8(4), zero_outpoint_hash());
        let ls = c.get_locking_script();
        assert!(ls.ends_with(&tail), "Grid: locking script ...{}, want suffix {tail}", &ls[ls.len() - tail.len()..]);
    }
}

#[test]
fn boolean_initial_value_is_revived_and_deployed() {
    let json = artifact_json("Flag");
    assert_eq!(json["stateFields"][0]["type"], "boolean");
    let c = RunarContract::new(load(json), vec![]);
    assert_eq!(c.state()["flag"], SdkValue::Bool(true));
    let tail = format!("6a01{}", zero_outpoint_hash());
    assert!(c.get_locking_script().ends_with(&tail), "Flag: state section is not {tail}");
}

#[test]
fn initial_value_that_does_not_fit_the_type_is_refused() {
    use serde_json::json;
    let cases: Vec<(&str, serde_json::Value)> = vec![
        ("Arr", json!([7, 8])),
        ("Arr", json!([7, 8, 9, 10])),
        ("Arr", json!(7)),
        ("Arr", json!([7, "x", 9])),
        ("Arr", json!([7, 8.5, 9])),
        ("Arr", json!([7, true, 9])),
        ("Grid", json!([1, 2, 3, 4])),
        ("Grid", json!([[1, 2], [3]])),
        ("Flag", json!(1)),
        ("Flag", json!("yes")),
        ("Flag", json!([true])),
    ];
    for (name, init) in cases {
        let art = with_initial_value(name, init.clone());
        let msg = panic_message(move || {
            let _ = RunarContract::new(art, vec![]);
        });
        assert!(
            msg.contains("initialValue") && msg.contains(&format!("of {name}")),
            "{name} initialValue {init}: panic {msg:?} does not name the initialValue"
        );
    }
}
