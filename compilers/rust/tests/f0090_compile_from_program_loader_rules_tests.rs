//! F-0090 (AG-BUG-018, Rust tier): `compile_from_program` /
//! `compile_from_program_with_options` take an already-built `ANFProgram`
//! and ran none of the rules `ir::loader::validate_ir` applies to an IR file
//! (unique method names, known kinds / builtin arity / add_output arity /
//! loop bounds / sighash flag, terminal assert, no-public-method, N-096
//! synthetic array chains, N-205 Rabin key provenance). A library caller
//! handing it a program the loader refuses got a locking script.
//!
//! Each probe starts from a checked-in conformance IR and applies one
//! adversarial edit twice: once to the JSON (fed to `load_ir_from_str`) and
//! once to the loaded object (fed to `compile_from_program_with_options`).
//! The object path must fail with the loader's exact diagnostic.
//!
//! Proves: the direct-program entry refuses a truncated add_output state list
//! (R-126), a verifyRabinSig key taken from a spending parameter (N-205) and
//! a builtin called with the wrong arity (R-163) and a reserved parameter name
//! (N-060 / N-065, checked over the program's own serialization) with the
//! loader's words, and a valid program still compiles to the checked-in
//! golden hex.
//! The value rules of the required-fields layer (sighashFlag, bindingVariant,
//! parentClass, non-empty identifiers), N-131 float syntax and the
//! terminal-assert rule are probed further down.
//! Does NOT prove: anything about the source path (it lowers its own ANF and
//! does not re-run these rules), the loader's size and nesting bounds (they
//! guard the JSON decoder, which the object path never enters), or any other
//! tier.

use runar_compiler_rust::ir::loader::load_ir_from_str;
use runar_compiler_rust::ir::{ANFProgram, ANFValue};
use runar_compiler_rust::{compile_from_program_with_options, CompileOptions};
use serde_json::Value;

fn fixture_path(fixture: &str, file: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/tests")
        .join(fixture)
        .join(file)
}

fn read_ir(fixture: &str) -> String {
    std::fs::read_to_string(fixture_path(fixture, "expected-ir.json")).unwrap()
}

fn json_binding<'a>(doc: &'a mut Value, method: &str, name: &str) -> &'a mut Value {
    doc["methods"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|m| m["name"] == method)
        .unwrap()["body"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|b| b["name"] == name)
        .map(|b| &mut b["value"])
        .unwrap()
}

fn obj_binding<'a>(p: &'a mut ANFProgram, method: &str, name: &str) -> &'a mut ANFValue {
    &mut p
        .methods
        .iter_mut()
        .find(|m| m.name == method)
        .unwrap()
        .body
        .iter_mut()
        .find(|b| b.name == name)
        .unwrap()
        .value
}

fn opts() -> CompileOptions {
    CompileOptions {
        disable_constant_folding: true,
        ..Default::default()
    }
}

fn check_probe(
    fixture: &str,
    method: &str,
    binding: &str,
    edit_json: impl Fn(&mut Value),
    edit_obj: impl Fn(&mut ANFValue),
    want: &str,
) {
    let raw = read_ir(fixture);
    let mut doc: Value = serde_json::from_str(&raw).unwrap();
    edit_json(json_binding(&mut doc, method, binding));
    let loader_err = load_ir_from_str(&doc.to_string())
        .expect_err("precondition: the loader must refuse this edit");
    assert!(
        loader_err.contains(want),
        "unexpected loader diagnostic: {loader_err}"
    );

    let mut program = load_ir_from_str(&raw).unwrap();
    edit_obj(obj_binding(&mut program, method, binding));
    match compile_from_program_with_options(&program, &opts()) {
        Ok(a) => panic!(
            "compile_from_program accepted a program the loader refuses ({loader_err}); emitted {} hex chars",
            a.script.len()
        ),
        Err(e) => assert_eq!(e, loader_err, "diagnostic differs from the loader's"),
    }
}

#[test]
fn f0090_add_output_with_one_state_value_for_two_mutable_fields() {
    check_probe(
        "cond-write-multi-field",
        "bump",
        "t25",
        |v| {
            v["stateValues"].as_array_mut().unwrap().truncate(1);
        },
        |v| match v {
            ANFValue::AddOutput { state_values, .. } => state_values.truncate(1),
            other => panic!("expected add_output, got {other:?}"),
        },
        "state value",
    );
}

#[test]
fn f0090_verify_rabin_sig_key_from_a_spending_parameter() {
    check_probe(
        "oracle-price",
        "settle",
        "t6",
        |v| v["args"][3] = Value::from("t4"),
        |v| match v {
            ANFValue::Call { args, .. } => args[3] = "t4".to_string(),
            other => panic!("expected call, got {other:?}"),
        },
        "verifyRabinSig",
    );
}

#[test]
fn f0090_verify_rabin_sig_with_five_arguments() {
    check_probe(
        "oracle-price",
        "settle",
        "t6",
        |v| v["args"].as_array_mut().unwrap().push(Value::from("t5")),
        |v| match v {
            ANFValue::Call { args, .. } => args.push("t5".to_string()),
            other => panic!("expected call, got {other:?}"),
        },
        "argument",
    );
}

/// Positive control: an unedited fixture program still compiles, through the
/// direct-program entry, to the checked-in golden.
#[test]
fn f0090_valid_program_matches_golden() {
    for fixture in ["cond-write-multi-field", "oracle-price"] {
        let program = load_ir_from_str(&read_ir(fixture)).unwrap();
        let art = compile_from_program_with_options(&program, &opts()).unwrap();
        let golden = std::fs::read_to_string(fixture_path(fixture, "expected-script.hex")).unwrap();
        assert_eq!(
            art.script,
            golden.trim(),
            "{fixture}: hex differs from the golden"
        );
    }
}

/// N-060 / N-065: a parameter spelled like a stack-lowering slot is refused on
/// the object path with the loader's words.
#[test]
fn f0090_reserved_parameter_name() {
    let raw = read_ir("oracle-price");
    let mut doc: Value = serde_json::from_str(&raw).unwrap();
    doc["methods"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|m| m["name"] == "settle")
        .unwrap()["params"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name": "__param_x", "type": "bigint"}));
    let loader_err = load_ir_from_str(&doc.to_string()).expect_err("precondition");
    assert!(loader_err.contains("__param_x"), "{loader_err}");

    let mut program = load_ir_from_str(&raw).unwrap();
    program
        .methods
        .iter_mut()
        .find(|m| m.name == "settle")
        .unwrap()
        .params
        .push(runar_compiler_rust::ir::ANFParam {
            name: "__param_x".to_string(),
            param_type: "bigint".to_string(),
        });
    let err = compile_from_program_with_options(&program, &opts())
        .expect_err("compile_from_program accepted a reserved parameter name");
    assert_eq!(err, loader_err);
}

/// F-0090 r2: the loader's required-fields layer (`ir/required_fields.rs`)
/// also carries rules about VALUES, not just field presence: the
/// check_preimage `sighashFlag` set, a public method's flag against its
/// declared `sigHashType`, `bindingVariant`, the `parentClass` enum and
/// non-empty identifiers. Each has an object form, so the object path must
/// refuse them with the loader's words. The probes edit covenant-vault, a
/// stateless SmartContract whose public `spend` calls checkPreimage itself
/// (binding t5); for a StatefulSmartContract the N-101 / D25 scaffold checks
/// already refuse a bad flag, with other words.
///
/// Proves: the direct-program entry refuses sighashFlag 999999 (truncated to
/// 0x3f, no FORKID: an unspendable covenant), sighashFlag 0x42 under a
/// declared sigHashType 65 (the SDK would sign a preimage the script
/// rejects), an unknown bindingVariant, an unknown parentClass and an empty
/// contract name, each with the loader's exact diagnostic, and the unedited
/// program still compiles to the golden.
/// Does NOT prove: the size and nesting bounds (they guard the JSON decoder,
/// which the object path never enters), or required-field presence and JSON
/// type, which these probes do not exercise (they do run over the program's
/// serialization).
fn check_program_probe(edit_json: impl Fn(&mut Value), edit_obj: impl Fn(&mut ANFProgram), want: &str) {
    let raw = read_ir("covenant-vault");
    let mut doc: Value = serde_json::from_str(&raw).unwrap();
    edit_json(&mut doc);
    let loader_err = load_ir_from_str(&doc.to_string())
        .expect_err("precondition: the loader must refuse this edit");
    assert!(loader_err.contains(want), "unexpected loader diagnostic: {loader_err}");

    let mut program = load_ir_from_str(&raw).unwrap();
    edit_obj(&mut program);
    match compile_from_program_with_options(&program, &opts()) {
        Ok(a) => panic!(
            "compile_from_program accepted a program the loader refuses ({loader_err}); emitted {} hex chars",
            a.script.len()
        ),
        Err(e) => assert_eq!(e, loader_err, "diagnostic differs from the loader's"),
    }
}

fn set_obj_sighash_flag(p: &mut ANFProgram, flag: i64) {
    match obj_binding(p, "spend", "t5") {
        ANFValue::CheckPreimage { sighash_flag, .. } => *sighash_flag = Some(flag),
        other => panic!("expected check_preimage, got {other:?}"),
    }
}

#[test]
fn f0090_stateless_check_preimage_sighash_flag_out_of_set() {
    check_program_probe(
        |d| json_binding(d, "spend", "t5")["sighashFlag"] = Value::from(999999),
        |p| set_obj_sighash_flag(p, 999999),
        "no BSV spend can satisfy",
    );
}

#[test]
fn f0090_stateless_check_preimage_sighash_flag_disagrees_with_declared_type() {
    check_program_probe(
        |d| {
            d["methods"].as_array_mut().unwrap().iter_mut().find(|m| m["name"] == "spend").unwrap()
                ["sigHashType"] = Value::from(65);
            json_binding(d, "spend", "t5")["sighashFlag"] = Value::from(0x42);
        },
        |p| {
            p.methods.iter_mut().find(|m| m.name == "spend").unwrap().sighash_type = Some(65);
            set_obj_sighash_flag(p, 0x42);
        },
        "the SDK signs a preimage the script rejects",
    );
}

#[test]
fn f0090_stateless_check_preimage_invalid_binding_variant() {
    check_program_probe(
        |d| json_binding(d, "spend", "t5")["bindingVariant"] = Value::from("bogus"),
        |p| match obj_binding(p, "spend", "t5") {
            ANFValue::CheckPreimage { binding_variant, .. } => *binding_variant = Some("bogus".to_string()),
            other => panic!("expected check_preimage, got {other:?}"),
        },
        "invalid bindingVariant",
    );
}

#[test]
fn f0090_unknown_parent_class() {
    check_program_probe(
        |d| d["parentClass"] = Value::from("Bogus"),
        |p| p.parent_class = "Bogus".to_string(),
        "parentClass must be one of",
    );
}

#[test]
fn f0090_empty_contract_name() {
    check_program_probe(
        |d| d["contractName"] = Value::from(""),
        |p| p.contract_name = String::new(),
        "non-empty",
    );
}

#[test]
fn f0090_stateless_valid_program_matches_golden() {
    let program = load_ir_from_str(&read_ir("covenant-vault")).unwrap();
    let art = compile_from_program_with_options(&program, &opts()).unwrap();
    let golden = std::fs::read_to_string(fixture_path("covenant-vault", "expected-script.hex")).unwrap();
    assert_eq!(art.script, golden.trim());
}

/// AG-BUG-018's own assertion: a public method with no terminal assert (the
/// anyone-can-spend shape) is refused on the object path exactly as the
/// IR-file entry refuses it.
#[test]
fn f0090_public_method_without_terminal_assert() {
    let raw = read_ir("oracle-price");
    let mut doc: Value = serde_json::from_str(&raw).unwrap();
    doc["methods"].as_array_mut().unwrap().iter_mut().find(|m| m["name"] == "settle").unwrap()["body"]
        .as_array_mut()
        .unwrap()
        .pop();
    let file_err = runar_compiler_rust::compile_from_ir_str_with_options(&doc.to_string(), &opts())
        .expect_err("precondition: the IR-file entry must refuse a missing terminal assert");
    assert!(file_err.contains("assert"), "{file_err}");

    let mut program = load_ir_from_str(&raw).unwrap();
    program.methods.iter_mut().find(|m| m.name == "settle").unwrap().body.pop();
    match compile_from_program_with_options(&program, &opts()) {
        Ok(a) => panic!(
            "compile_from_program accepted a public method with no terminal assert; emitted {} hex chars",
            a.script.len()
        ),
        Err(e) => assert_eq!(e, file_err),
    }
}

/// N-131: a float constant. The typed Rust program can hold one (load_const's
/// value is a serde_json::Value), and the loader refuses its float syntax
/// before serde runs; the object path must refuse it with the loader's words.
#[test]
fn f0090_float_load_const() {
    let raw = read_ir("oracle-price");
    let mut program = load_ir_from_str(&raw).unwrap();
    let (name, idx) = program
        .methods
        .iter()
        .find_map(|m| {
            m.body.iter().position(|b| matches!(b.value, ANFValue::LoadConst { .. })).map(|i| (m.name.clone(), i))
        })
        .expect("a load_const binding");
    let mut doc: Value = serde_json::from_str(&raw).unwrap();
    doc["methods"].as_array_mut().unwrap().iter_mut().find(|m| m["name"] == name.as_str()).unwrap()["body"][idx]["value"]["value"] =
        serde_json::json!(1e30);
    let loader_err = load_ir_from_str(&doc.to_string()).expect_err("precondition");
    assert!(loader_err.contains("floating-point"), "{loader_err}");

    match &mut program.methods.iter_mut().find(|m| m.name == name).unwrap().body[idx].value {
        ANFValue::LoadConst { value } => *value = serde_json::json!(1e30),
        other => panic!("expected load_const, got {other:?}"),
    }
    let err = compile_from_program_with_options(&program, &opts())
        .expect_err("compile_from_program accepted a float constant");
    assert_eq!(err, loader_err);
}

/// F-0090 r3 (N-212 x loop `start`): the object entry's checks run over the
/// program's own serialization, and Rust's IR-file entries run them too. A
/// bare loop `start` wider than i64/u64 used to reach serde as an f64 (N-212's
/// quoting covered `value` / `initialValue` only), so the IR-file path
/// silently rounded 2^70+1 to 2^70 and, once the serialization was checked,
/// refused it with a "floating-point number" diagnostic naming a value that
/// is not in the file. Go and Python compile it with the exact value.
///
/// Proves: an IR file whose loop `start` is the bare integer 2^70+1 compiles,
/// through the IR-file entry and through loader + object entry, to the same
/// bytes as the sanctioned `"<decimal>n"` spelling of the same start, and to
/// different bytes from 2^70 (no rounding); 2^63+5 and 2^64-1 (u64 range,
/// which serde always read exactly) still give their string-form bytes.
/// Does NOT prove: a caller-built program holding an f64 start (that is a
/// float and is refused), or any other tier.
fn loop_start_ir(start: &str) -> String {
    format!(
        r#"{{"contractName":"Anyone","parentClass":"UnsafeSmartContract","properties":[],"methods":[
{{"name":"constructor","isPublic":false,"params":[],"body":[{{"name":"t0","value":{{"kind":"call","func":"super","args":[]}}}}]}},
{{"name":"unlock","isPublic":true,"params":[],"body":[
{{"name":"t9","value":{{"kind":"loop","count":2,"iterVar":"i","start":{start},"step":1,"body":[{{"name":"t10","value":{{"kind":"load_param","name":"i"}}}}]}}}},
{{"name":"t0","value":{{"kind":"load_const","value":7}}}},
{{"name":"t1","value":{{"kind":"load_const","value":7}}}},
{{"name":"t2","value":{{"kind":"raw_script","bytes":"9c","in_arity":2,"out_arity":1}}}}]}}]}}"#
    )
}

fn file_hex(start: &str) -> Result<String, String> {
    runar_compiler_rust::compile_from_ir_str_with_options(&loop_start_ir(start), &opts()).map(|a| a.script)
}

#[test]
fn f0090_wide_bare_loop_start_keeps_its_digits() {
    let wide = "1180591620717411303425"; // 2^70 + 1
    let exact = file_hex(&format!("\"{wide}n\"")).expect("string-form start compiles");
    let rounded = file_hex("\"1180591620717411303424n\"").expect("2^70 compiles");
    assert_ne!(exact, rounded, "precondition: 2^70+1 and 2^70 give different bytes");

    let bare = file_hex(wide).expect("IR-file entry must compile a bare 2^70+1 loop start");
    assert_eq!(bare, exact, "IR-file entry rounded the bare start");

    let program = load_ir_from_str(&loop_start_ir(wide)).expect("loader must accept a bare 2^70+1 loop start");
    let obj = compile_from_program_with_options(&program, &opts()).expect("object entry must compile it");
    assert_eq!(obj.script, exact, "object entry rounded the bare start");
}

#[test]
fn f0090_u64_range_bare_loop_start_unchanged() {
    for s in ["9223372036854775813", "18446744073709551615"] {
        let bare = file_hex(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(bare, file_hex(&format!("\"{s}n\"")).unwrap(), "{s}");
    }
}
