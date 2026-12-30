//! F-0199: the Rust prelude builtins against the shared table of native integer
//! operators `packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json`
//! (derived on @bsv/sdk Spend, cross-checked on go-sdk).
//!
//! Proves: `safediv`, `safemod`, `divmod`, `abs`, `num2bin` and `pack` return the
//! script's result for every row, or panic where the script fails or the value
//! does not fit `i64`; Rust's own `/` and `%` do the same, except that
//! `i64::MIN % -1` panics where the script answers 0. `execute_strict`, the
//! route the docs give for these operators, gets every row's number or refuses
//! it, chained rows included; it also refuses two rows at `i64::MIN`.
//! Does not prove: what the operators in a contract method do.
//! `native_contract!` rewrites those, see `f0199_script_operators.rs`; one test
//! here pins why Rust's own cannot be used.

use std::collections::HashMap;
use std::panic;

use runar_lang::prelude::{abs, divmod, num2bin, pack, safediv, safemod};
use runar_lang::sdk::anf_interpreter::{execute_strict, ANFProgram};
use runar_lang::sdk::SdkValue;

#[path = "common/quiet_panics.rs"]
mod quiet_panics;

struct Row {
    args: Vec<i64>,
    op: String,
    /// The number, or the bytes of a `num2bin` or `pack` row, or `abort`.
    want: String,
}

fn table() -> Vec<serde_json::Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../runar-zig/src/fixtures/f0199-native-operators-onchain.json"
    );
    let text = std::fs::read_to_string(path).expect("shared operator vectors");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("vectors JSON");
    doc["rows"].as_array().expect("rows").clone()
}

/// Rows with one operator whose operands fit `i64`.
fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    for r in table() {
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
    let bad = diverging(&["safediv", "safemod", "divmod", "abs", "num2bin", "pack"], |op, a, b| match op {
        "safediv" => safediv(a, b).to_string(),
        "safemod" => safemod(a, b).to_string(),
        "divmod" => divmod(a, b).to_string(),
        "abs" => abs(a).to_string(),
        "pack" => pack(a).iter().map(|x| format!("{x:02x}")).collect(),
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
        assert!(!bad.is_empty(), "host {op} now follows Script");
    }
}

/// Runs `v = <row> + 0` through the public entry point. The addition reads the
/// row's result as a number, so a row whose bytes are not a minimal number must
/// fail. A row that leaves i64 on the way must be refused too.
#[test]
fn execute_strict_matches_the_script() {
    let mut checked = 0;
    let mut bad = Vec::new();
    for r in table() {
        let rpn: Vec<&str> = r["rpn"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
        if ["num2bin", "pack"].contains(rpn.last().unwrap()) {
            continue;
        }
        let mut body: Vec<serde_json::Value> = Vec::new();
        let mut stack: Vec<String> = Vec::new();
        let mut is_bool = false;
        let mut push = |stack: &mut Vec<String>, value: serde_json::Value| {
            let name = format!("t{}", body.len());
            body.push(serde_json::json!({"name": name, "value": value}));
            stack.push(name);
        };
        for tok in &rpn {
            is_bool = ["eq", "ne", "lt", "le", "gt", "ge"].contains(tok);
            let op = match *tok {
                "add" => "+",
                "sub" => "-",
                "mul" => "*",
                "div" => "/",
                "mod" => "%",
                "shl" => "<<",
                "shr" => ">>",
                "and" => "&",
                "or" => "|",
                "xor" => "^",
                "eq" => "===",
                "ne" => "!==",
                "lt" => "<",
                "le" => "<=",
                "gt" => ">",
                "ge" => ">=",
                _ => "",
            };
            let value = if tok.trim_start_matches('-').bytes().all(|b| b.is_ascii_digit()) {
                serde_json::json!({"kind": "load_const", "value": format!("{tok}n")})
            } else if ["neg", "not"].contains(tok) {
                let op = if *tok == "neg" { "-" } else { "~" };
                serde_json::json!({"kind": "unary_op", "op": op, "operand": stack.pop().unwrap()})
            } else if *tok == "abs" {
                serde_json::json!({"kind": "call", "func": tok, "args": [stack.pop().unwrap()]})
            } else {
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                if op.is_empty() {
                    serde_json::json!({"kind": "call", "func": tok, "args": [left, right]})
                } else {
                    serde_json::json!({"kind": "bin_op", "op": op, "left": left, "right": right})
                }
            };
            push(&mut stack, value);
        }
        if !is_bool {
            push(&mut stack, serde_json::json!({"kind": "load_const", "value": "0n"}));
            let right = stack.pop().unwrap();
            let left = stack.pop().unwrap();
            push(&mut stack, serde_json::json!({"kind": "bin_op", "op": "+", "left": left, "right": right}));
        }
        let last = stack.pop().unwrap();
        push(&mut stack, serde_json::json!({"kind": "update_prop", "name": "v", "value": last}));
        let anf: ANFProgram = serde_json::from_value(serde_json::json!({
            "contractName": "Row",
            "properties": [{"name": "v", "type": "bigint", "readonly": false}],
            "methods": [{"name": "run", "isPublic": true, "params": [], "body": body}],
        }))
        .unwrap();
        let state = HashMap::from([("v".to_string(), SdkValue::Int(0))]);
        let run = || execute_strict(&anf, "run", &state, &HashMap::new(), &[]);
        let got = match quiet_panics::quiet(|| panic::catch_unwind(panic::AssertUnwindSafe(run))) {
            Ok(Ok((state, ..))) => match &state["v"] {
                SdkValue::Int(n) => n.to_string(),
                SdkValue::Bool(b) => (*b as i64).to_string(),
                other => format!("{other:?}"),
            },
            _ => "abort".to_string(),
        };
        let want = r["num"].as_str().unwrap_or("abort");
        // This interpreter's integer is i64: a row that needs more is refused.
        let wide = std::iter::once(&want)
            .chain(rpn.iter())
            .any(|t| t.trim_start_matches('-').bytes().all(|b| b.is_ascii_digit()) && t.parse::<i64>().is_err());
        if got != want && !(wide && got == "abort") {
            bad.push(format!("{rpn:?}: execute_strict {got}, script {want}"));
        }
        checked += 1;
    }
    // Two rows at i64::MIN are refused although the script's answer fits: the
    // interpreter fails closed there, it never returns a wrong number.
    assert_eq!(
        bad,
        [
            r#"["-9223372036854775808", "-1", "safemod"]: execute_strict abort, script 0"#,
            r#"["-9223372036854775808", "not", "not"]: execute_strict abort, script -9223372036854775808"#,
        ]
    );
    assert!(checked > 200, "only {checked} rows");
}
