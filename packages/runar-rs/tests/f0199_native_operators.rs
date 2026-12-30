//! F-0199: the Rust prelude builtins against the shared table of native integer
//! operators `packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json`
//! (derived on @bsv/sdk Spend, cross-checked on go-sdk).
//!
//! Proves: `safediv`, `safemod`, `divmod`, `abs` and `num2bin` return the
//! script's result for every row, or panic where the script fails or the value
//! does not fit `i64`; Rust's own `/` and `%` do the same, except that
//! `i64::MIN % -1` panics where the script answers 0.
//! Does not prove: that the HOST operators `<< >> & | ^ !` in a `.runar.rs`
//! method body follow Script. They are `i64` operators and the contract macro
//! never sees the `impl` block; the last test pins that they differ.

use std::panic;

use runar_lang::prelude::{abs, divmod, num2bin, safediv, safemod};

#[path = "common/quiet_panics.rs"]
mod quiet_panics;

struct Row {
    args: Vec<i64>,
    op: String,
    /// The number, or the bytes of a `num2bin` row, or `abort`.
    want: String,
}

/// Rows with one operator whose operands fit `i64`.
fn rows() -> Vec<Row> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../runar-zig/src/fixtures/f0199-native-operators-onchain.json"
    );
    let text = std::fs::read_to_string(path).expect("shared operator vectors");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("vectors JSON");
    let mut out = Vec::new();
    for r in doc["rows"].as_array().expect("rows") {
        let mut rpn: Vec<&str> = r["rpn"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
        let op = rpn.pop().unwrap().to_string();
        let Ok(args) = rpn.iter().map(|t| t.parse::<i64>()).collect::<Result<Vec<_>, _>>() else {
            continue;
        };
        let mut want = r["num"].as_str().or(r["bytes"].as_str()).unwrap().to_string();
        // A result beyond i64 must be refused, never wrapped.
        if r["num"].is_string() && want != "abort" && want.parse::<i64>().is_err() {
            want = "abort".into();
        }
        out.push(Row { args, op, want });
    }
    out
}

fn diverging(ops: &[&str], f: fn(&str, i64, i64) -> String) -> Vec<String> {
    let mut checked = 0;
    let mut bad = Vec::new();
    for r in rows().iter().filter(|r| ops.contains(&r.op.as_str())) {
        let (a, b) = (r.args[0], r.args.get(1).copied().unwrap_or(0));
        // `num2bin` takes a usize size, so a negative one cannot be written.
        if r.op == "num2bin" && b < 0 {
            continue;
        }
        let got = quiet_panics::quiet(|| panic::catch_unwind(|| f(&r.op, a, b))).unwrap_or_else(|_| "abort".into());
        if got != r.want {
            bad.push(format!("{} {} {}: native {}, script {}", a, b, r.op, got, r.want));
        }
        checked += 1;
    }
    assert!(checked >= 12, "only {checked} rows for {ops:?}");
    bad
}

#[test]
fn builtins_match_the_script() {
    let bad = diverging(&["safediv", "safemod", "divmod", "abs", "num2bin"], |op, a, b| match op {
        "safediv" => safediv(a, b).to_string(),
        "safemod" => safemod(a, b).to_string(),
        "divmod" => divmod(a, b).to_string(),
        "abs" => abs(a).to_string(),
        _ => num2bin(a, b as usize).iter().map(|x| format!("{x:02x}")).collect(),
    });
    assert_eq!(bad, Vec::<String>::new());
}

#[test]
fn host_division_matches_except_the_overflowing_remainder() {
    let bad = diverging(&["div", "mod"], |op, a, b| if op == "div" { a / b } else { a % b }.to_string());
    assert_eq!(bad, ["-9223372036854775808 -1 mod: native abort, script 0"]);
}

#[test]
fn host_shift_and_bitwise_operators_do_not_follow_script() {
    for op in ["shl", "shr", "and", "or", "xor", "not"] {
        let bad = diverging(&[op], |op, a, b| {
            match op {
                "shl" => a << b,
                "shr" => a >> b,
                "and" => a & b,
                "or" => a | b,
                "xor" => a ^ b,
                _ => !a,
            }
            .to_string()
        });
        assert!(!bad.is_empty(), "host {op} now follows Script; update the README");
    }
}
