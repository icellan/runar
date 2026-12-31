//! F-0251: the library source route (`compile_from_source_str_with_options`)
//! ran the EC optimizer twice; the route the CLI uses
//! (`compile_from_source_str_with_result`) and every other tier run it once. A
//! second pass can fold `ecMul(ecMul(p, 5), 7)`, whose inner product has an
//! extra dead use that the first pass removes, so one contract got two scripts
//! and two addresses.
//!
//! Proves: both source routes of this crate compile that contract to one
//! script. Does not prove: that no other shape separates the two routes, or
//! anything about the other tiers.

use runar_compiler_rust::{
    compile_from_source_str_with_options, compile_from_source_str_with_result, CompileOptions,
};

const IDEM: &str = r#"import { SmartContract, assert, ecMul, ecMulGen, ecOnCurve, Point } from 'runar-lang';
class Idem extends SmartContract {
  constructor() { super(); }
  public unlock(p: Point) {
    const m1 = ecMul(p, 5n);
    const unused = m1 === p;
    const t = ecMul(m1, 7n);
    const g = ecMulGen(1n);
    assert(ecOnCurve(t));
    assert(ecOnCurve(g));
  }
}
"#;

#[test]
fn f0251_library_route_runs_the_ec_optimizer_once() {
    let opts = CompileOptions { disable_constant_folding: true, ..Default::default() };
    let name = Some("Idem.runar.ts");
    let cli = compile_from_source_str_with_result(IDEM, name, &opts).script_hex.expect("script");
    let lib = compile_from_source_str_with_options(IDEM, name, &opts).expect("library route").script;
    assert!(lib == cli, "library route: {} hex chars, CLI route: {}", lib.len(), cli.len());
}
