//! F-0279 (CX-BUG-054) — an unnamed pointer receiver `func (*T) M(...)` binds
//! no name in the `.runar.go` parser.
//!
//! The receiver name defaulted to `c` before the optional `*` was read, so in
//! a method with an unnamed pointer receiver `c.K` (where `c` is undefined in
//! Go) compiled as a read of the contract property `K`, and since F-0272 a
//! parameter named `c` there was refused as shadowing a receiver that does
//! not exist. The unnamed VALUE receiver was already handled (N-018).
//!
//! The shadowing half of the item (a branch-local binding spelled like the
//! receiver) is closed by F-0272, which refuses the binding
//! (tests/f0272_go_receiver_shadow_tests.rs).
//!
//! Proves: with `(*T)`, `c.K` is not a property read (the contract is
//! refused) and a parameter named `c` is an ordinary parameter whose script
//! equals the renamed control. Does NOT prove the other tiers (see
//! conformance/negatives/f0279-go-unnamed-pointer-receiver-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn compile(source: &str) -> Result<String, String> {
    compile_from_source_str_with_options(source, Some("P.runar.go"), &CompileOptions::default())
        .map(|artifact| artifact.script)
}

fn src(recv: &str, sig: &str, body: &str) -> String {
    format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n\
         type P struct {{\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}}\n\n\
         func (c *P) Check(a runar.Bigint) {{\n\trunar.Assert(a == c.K)\n}}\n\n\
         func ({}) Unlock({}) {{\n{}\n}}\n",
        recv, sig, body
    )
}

#[test]
fn f0279_unnamed_pointer_receiver_c_is_not_self() {
    let r = compile(&src("*P", "a runar.Bigint", "\trunar.Assert(c.K == a)"));
    assert!(r.is_err(), "c.K under an unnamed pointer receiver compiled as a property read: {:?}", r);
}

#[test]
fn f0279_unnamed_pointer_receiver_param_c_is_a_parameter() {
    let t = compile(&src("*P", "c runar.Bigint", "\trunar.Assert(c == 7)")).expect("param c refused");
    let ctl = compile(&src("*P", "y runar.Bigint", "\trunar.Assert(y == 7)")).expect("control refused");
    assert_eq!(t, ctl);
}
