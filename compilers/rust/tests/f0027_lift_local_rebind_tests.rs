//! F-0027 — the branch lift must not drop a LOCAL reassigned inside a lifted arm.
//!
//! `lift_branch_update_props` flattens an if/else chain whose arms each end in
//! a property write, copying every arm's prefix bindings under FRESH temp
//! names. A local reassigned inside an arm (`k = p + 5n`) is a prefix binding
//! named `k`; once renamed it no longer rebinds `k`, and the `if` the lift
//! replaces declared no results, so code after the chain read the pre-branch
//! value on every path (a guard bypass in `step`, an unspendable `step2`).
//!
//! The fix refuses to lift an arm whose prefix binds anything but a compiler
//! temp, so the `if` survives and merges the local like any other.
//!
//! What this proves: in this tier's ANF, each method below still carries a
//! binding NAMED after its reassigned local inside an arm of a surviving `if`
//! (before the fix there was none: the rebind had become an anonymous temp),
//! and a chain with no such rebind is still lifted.
//! What it does NOT prove: that the script executes correctly. That is
//! packages/runar-testing/src/__tests__/f0027-lift-drops-local-rebind-vm.test.ts
//! for the TS tier, with cross-tier byte identity carrying it here.

use std::collections::HashMap;

use runar_compiler_rust::frontend::anf_lower::lower_to_anf;
use runar_compiler_rust::frontend::parser::parse_source;
use runar_compiler_rust::ir::{ANFBinding, ANFProgram, ANFValue};

const LIFT3: &str = r#"
class Lift3 extends StatefulSmartContract {
  a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }

  public step(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      k = p + 5n;
      this.a = 1n;
    } else {
      this.a = 2n;
    }
    assert(k === want);
  }

  public step2(c: bigint) {
    let ok = false;
    if (c === 0n) {
      ok = true;
      this.a = 1n;
    } else {
      ok = true;
      this.a = 2n;
    }
    assert(ok);
  }

  public step3(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else {
      k = p + 7n;
      if (c === 1n) {
        this.a = 2n;
      } else {
        this.a = 3n;
      }
    }
    assert(k === want);
  }

  public step4(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else if (c === 1n) {
      k = p + 7n;
      this.a = 2n;
    } else {
      this.a = 3n;
    }
    assert(k === want);
  }

  public pure(c: bigint) {
    if (c === 0n) {
      this.a = 1n;
    } else {
      this.a = 2n;
    }
  }
}
"#;

fn lower() -> ANFProgram {
    let parsed = parse_source(LIFT3, Some("Lift3.runar.ts"));
    assert!(parsed.errors.is_empty(), "parse errors: {:?}", parsed.errors);
    lower_to_anf(&parsed.contract.expect("parse returned no contract"))
}

fn body<'a>(program: &'a ANFProgram, method: &str) -> &'a [ANFBinding] {
    &program
        .methods
        .iter()
        .find(|m| m.name == method)
        .unwrap_or_else(|| panic!("method {method} not found"))
        .body
}

/// Whether any `if` arm in `bindings` (at any depth) holds a binding called `name`.
fn arm_binds(bindings: &[ANFBinding], name: &str, in_arm: bool) -> bool {
    bindings.iter().any(|b| {
        if in_arm && b.name == name {
            return true;
        }
        match &b.value {
            ANFValue::If {
                then, else_branch, ..
            } => arm_binds(then, name, true) || arm_binds(else_branch, name, true),
            _ => false,
        }
    })
}

#[test]
fn lift_keeps_local_reassigned_in_arm() {
    let program = lower();
    for (method, local) in [("step", "k"), ("step2", "ok"), ("step3", "k"), ("step4", "k")] {
        assert!(
            arm_binds(body(&program, method), local, false),
            "{method}: no `if` arm rebinds local `{local}` — the branch lift renamed the \
             reassignment to a temp, so code after the chain reads the stale value"
        );
    }
}

/// Control: a chain whose arms bind only temps is still flattened into a
/// top-level `update_prop` fed by an `if`.
#[test]
fn lift_still_fires_without_a_local_rebind() {
    let program = lower();
    let pure = body(&program, "pure");
    let by_name: HashMap<&str, &ANFValue> =
        pure.iter().map(|b| (b.name.as_str(), &b.value)).collect();
    let lifted = pure.iter().any(|b| match &b.value {
        ANFValue::UpdateProp { value, .. } => {
            matches!(by_name.get(value.as_str()), Some(ANFValue::If { .. }))
        }
        _ => false,
    });
    assert!(lifted, "pure: the chain was not lifted (no top-level update_prop fed by an `if`)");
}
