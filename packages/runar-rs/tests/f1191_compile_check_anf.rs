//! F-1191: ANF lowering refuses contracts that parse, validate and typecheck.
//! `compile_check` stopped before it, so it passed a contract that does not compile.

const LOOP: &str = r#"import { SmartContract, assert } from "runar-lang";
export class L extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public m(x: bigint) {
    let s: bigint = 0n;
    for (let i: bigint = 0n; i > 5n; i++) { s = s + i; }
    assert(s + x === this.n);
  }
}
"#;

#[test]
fn compile_check_refuses_what_lowering_refuses() {
    let err = runar_lang::compile_check(LOOP, "L.runar.ts").expect_err("the loop cannot be compiled");
    assert!(err.contains("For loop counting up"), "{err}");
    runar_lang::compile_check(&LOOP.replace("i > 5n", "i < 5n"), "L.runar.ts")
        .expect("the same contract with a loop that compiles");
}
