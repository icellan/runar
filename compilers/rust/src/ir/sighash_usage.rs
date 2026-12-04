//! F-0128: the `@sighash` field-usage rules (frontend/sighash_validate.rs,
//! issue #123) on the `--ir` path.
//!
//! IR input skips the validator, so a public method declaring a relaxed
//! `sigHashType` compiled even when it read a preimage field that mode zeroes
//! or bound outputs that mode does not commit to. The rules are re-derived on
//! the ANF in the source rule order, with diagnostics shared verbatim by all
//! seven tiers (TS reference: packages/runar-compiler/src/passes/
//! ir-sighash-usage.ts, which documents the ANF reading of each source usage
//! and what the ANF cannot carry).
//!
//! Per public method that declares a sigHashType, walking its body at every
//! depth and into each private method a `method_call` reaches:
//!   hashPrevouts read    call extractHashPrevouts
//!   hashSequence read    call extractHashSequence
//!   hashOutputs read     call extractOutputHash / extractOutputs
//!   prevout-script bind  load_param _prevOutScript_<digits>
//!   output assertion     load_param _serialisedOutputs
//!   state / data outputs add_output, add_raw_output / add_data_output, counted
//!                        in the public method's own body only (a delegated
//!                        output intrinsic keeps N-055's diagnostic)
//!   state continuation   StatefulSmartContract and the N-101 shape's needs_change

use std::collections::{HashMap, HashSet};

use super::{ANFBinding, ANFMethod, ANFProgram, ANFValue};

#[derive(Default)]
struct Scan {
    hash_prevouts: Vec<String>,
    hash_sequence: Vec<String>,
    hash_outputs: Vec<String>,
    prevout_script: usize,
    output_asserts: usize,
    state_outputs: usize,
    data_outputs: usize,
}

fn is_prevout_script_witness(name: &str) -> bool {
    match name.strip_prefix("_prevOutScript_") {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

fn walk<'a>(
    bindings: &'a [ANFBinding],
    in_helper: bool,
    privates: &HashMap<&str, &'a ANFMethod>,
    visiting: &mut HashSet<String>,
    scan: &mut Scan,
) {
    for b in bindings {
        match &b.value {
            ANFValue::Call { func, .. } => match func.as_str() {
                "extractHashPrevouts" => scan.hash_prevouts.push(func.clone()),
                "extractHashSequence" => scan.hash_sequence.push(func.clone()),
                "extractOutputHash" | "extractOutputs" => scan.hash_outputs.push(func.clone()),
                _ => {}
            },
            ANFValue::LoadParam { name } => {
                if is_prevout_script_witness(name) {
                    scan.prevout_script += 1;
                }
                if name == "_serialisedOutputs" {
                    scan.output_asserts += 1;
                }
            }
            ANFValue::AddOutput { .. } | ANFValue::AddRawOutput { .. } => {
                if !in_helper {
                    scan.state_outputs += 1;
                }
            }
            ANFValue::AddDataOutput { .. } => {
                if !in_helper {
                    scan.data_outputs += 1;
                }
            }
            ANFValue::MethodCall { method, .. } => {
                if let Some(t) = privates.get(method.as_str()).copied() {
                    if visiting.insert(t.name.clone()) {
                        walk(&t.body, true, privates, visiting, scan);
                        visiting.remove(&t.name);
                    }
                }
            }
            ANFValue::If { then, else_branch, .. } => {
                walk(then, in_helper, privates, visiting, scan);
                walk(else_branch, in_helper, privates, visiting, scan);
            }
            ANFValue::Loop { body, .. } => walk(body, in_helper, privates, visiting, scan),
            _ => {}
        }
    }
}

fn scan_method(program: &ANFProgram, method: &ANFMethod) -> Scan {
    let mut privates: HashMap<&str, &ANFMethod> = HashMap::new();
    for m in &program.methods {
        if !m.is_public && m.name != "constructor" {
            privates.entry(m.name.as_str()).or_insert(m);
        }
    }
    let mut scan = Scan::default();
    let mut visiting = HashSet::new();
    walk(&method.body, false, &privates, &mut visiting, &mut scan);
    scan
}

fn method_violation(program: &ANFProgram, method: &ANFMethod, stateful: bool) -> Option<String> {
    let mode = method.sighash_type?;
    let base = mode & 0x1f;
    let acp = mode & 0x80 != 0;
    let p = format!("IR validation: method '{}' declares sigHashType {}", method.name, mode);
    let scan = scan_method(program, method);
    let needs_continuation = stateful && crate::stateful_scaffold::shape(program, method).0;

    if acp {
        if let Some(f) = scan.hash_prevouts.first() {
            return Some(format!("{p}: '{f}' reads hashPrevouts, which ANYONECANPAY zeroes; the covenant cannot constrain the input set"));
        }
        if scan.prevout_script > 0 {
            return Some(format!("{p}: 'extractPrevOutputScript' binds a companion input's prevout script, but ANYONECANPAY zeroes hashPrevouts, so the input set is unconstrained"));
        }
    }
    if !(base == 0x01 && !acp) {
        if let Some(f) = scan.hash_sequence.first() {
            return Some(format!("{p}: '{f}' reads hashSequence, which every mode other than SIGHASH_ALL zeroes"));
        }
    }
    if base == 0x02 {
        if needs_continuation {
            return Some(format!("{p}: the method binds a state continuation through hashOutputs, but NONE commits to no outputs"));
        }
        if let Some(f) = scan.hash_outputs.first() {
            return Some(format!("{p}: '{f}' reads hashOutputs, which NONE zeroes"));
        }
        if scan.output_asserts > 0 {
            return Some(format!("{p}: 'requireOutputP2PKH' asserts an output, but NONE commits to no outputs"));
        }
        let n = scan.state_outputs + scan.data_outputs;
        if n > 0 {
            return Some(format!("{p}: the method emits {n} output(s), but NONE commits to no outputs"));
        }
    }
    if base == 0x03 {
        if scan.output_asserts > 0 {
            return Some(format!("{p}: 'requireOutputP2PKH' asserts an output at a fixed index, but SINGLE commits only to the output at this input's index"));
        }
        let mutate_only = needs_continuation && scan.state_outputs == 0 && scan.data_outputs == 0;
        let state_outputs = if scan.state_outputs > 0 {
            scan.state_outputs
        } else if needs_continuation {
            1
        } else {
            0
        };
        let committed = state_outputs + scan.data_outputs;
        if !mutate_only && committed > 1 {
            return Some(format!("{p}: SINGLE commits only to the output at this input's index, but the method binds {committed} outputs"));
        }
    }
    None
}

/// The first `@sighash` field-usage violation, public methods in declaration
/// order. `parent_class` is the declared or inferred one.
pub fn assert_ir_sighash_usage(program: &ANFProgram, parent_class: &str) -> Result<(), String> {
    let stateful = parent_class == "StatefulSmartContract";
    for m in &program.methods {
        if !m.is_public || m.name == "constructor" {
            continue;
        }
        if let Some(e) = method_violation(program, m, stateful) {
            return Err(e);
        }
    }
    Ok(())
}
