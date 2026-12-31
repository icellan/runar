//! F-0529: ANF lowering turned an assignment to anything but a local or a
//! property into a read of the target, so the write was dropped without a word.
//! It panics now, which the compiler reports as a lowering error.
//!
//! Source never gets here: the type checker refuses such a target (F-0034). A
//! caller of the Rust API that builds or rewrites the AST can.
//!
//! Proves: a write to a literal is refused by name, and the untouched contract
//! lowers. Does not prove: anything about `x++` on a non-lvalue operand, which
//! still drops the write here and is refused only by the type checker.

use runar_compiler_rust::frontend::anf_lower::lower_to_anf;
use runar_compiler_rust::frontend::ast::{ContractNode, Statement};
use runar_compiler_rust::frontend::parser::parse_source;

fn contract() -> ContractNode {
    let source = r#"import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  constructor() { super(); }
  public unlock(x: bigint) { let y: bigint = 1n; y = 7n; assert(x === y); }
}"#;
    parse_source(source, Some("C.runar.ts")).contract.expect("parses")
}

#[test]
fn an_ordinary_assignment_lowers() {
    lower_to_anf(&contract());
}

#[test]
#[should_panic(expected = "cannot assign to this target")]
fn an_assignment_to_a_literal_is_refused() {
    let mut c = contract();
    match &mut c.methods[0].body[1] {
        Statement::Assignment { target, value, .. } => *target = value.clone(),
        other => panic!("not the assignment: {:?}", other),
    }
    lower_to_anf(&c);
}
