//! F-0108 (MERGE-2 regression): a TypeScript `this:` parameter is refused on
//! .runar.ts in every position. swc_ecma_ast 31 moved a method's leading
//! `this` out of `Function.params` into `Function.this_param`, so the old
//! `Pat::Ident` check stopped seeing it on methods: `public unlock(this:
//! bigint, a: bigint)` compiled with ABI params `[a]` while the other six
//! tiers refused it.
//!
//! What this proves: the Rust frontend refuses a `this` parameter on a public
//! method, a private method, a `this`-only method and a constructor, with the
//! shared text. What it does NOT prove: the other tiers
//! (conformance/runner/__tests__/f0108-ts-param-forms-refused.test.ts drives
//! all seven CLIs).

use runar_compiler_rust::frontend::parser::parse_source;

const MSG: &str = "'this' parameter is not supported in Rúnar contracts";

fn contract(body: &str) -> String {
    format!(
        "import {{ SmartContract, assert }} from 'runar-lang';\n\
export class C extends SmartContract {{\n\
  readonly x: bigint;\n\
{body}\
}}\n"
    )
}

fn refused(src: &str) -> bool {
    let r = parse_source(src, Some("C.runar.ts"));
    r.errors.iter().any(|e| e.message.contains(MSG))
}

const CTOR: &str = "  constructor(x: bigint) { super(x); this.x = x; }\n";

#[test]
fn f0108_this_param_on_public_method_is_refused() {
    let src = contract(&format!(
        "{CTOR}  public unlock(this: bigint, a: bigint) {{ assert(a == this.x); }}\n"
    ));
    assert!(refused(&src), "public method `this` parameter was accepted");
}

#[test]
fn f0108_this_param_on_private_method_is_refused() {
    let src = contract(&format!(
        "{CTOR}  private h(this: bigint, a: bigint): bigint {{ return a; }}\n  public unlock(a: bigint) {{ assert(this.h(a) == this.x); }}\n"
    ));
    assert!(refused(&src), "private method `this` parameter was accepted");
}

#[test]
fn f0108_this_only_param_is_refused() {
    let src = contract(&format!(
        "{CTOR}  public unlock(this: bigint) {{ assert(this.x == 1n); }}\n"
    ));
    assert!(refused(&src), "`this`-only parameter was accepted");
}

#[test]
fn f0108_this_param_on_constructor_is_refused() {
    let src = contract(
        "  constructor(this: bigint, x: bigint) { super(x); this.x = x; }\n  public unlock(a: bigint) { assert(a == this.x); }\n",
    );
    assert!(refused(&src), "constructor `this` parameter was accepted");
}

#[test]
fn f0108_no_this_param_is_not_refused() {
    let src = contract(&format!(
        "{CTOR}  public unlock(a: bigint) {{ assert(a == this.x); }}\n"
    ));
    assert!(!refused(&src), "control: a contract without a `this` parameter was refused");
}
