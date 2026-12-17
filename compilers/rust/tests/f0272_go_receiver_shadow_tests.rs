//! F-0272 (CX-BUG-039; also the shadowing half of F-0279 / CX-BUG-054) — a
//! `.runar.go` parameter or local whose camelCase name equals the method
//! receiver's is refused at the binding.
//!
//! Selector resolution compares a selector's object against one
//! method-wide `receiver_name`, so `c := a + 1; runar.Assert(c.K == 2)`
//! inside a branch compiled as a read of the contract property `K`.
//!
//! What this proves: every binding form (`:=`, `var`, `for` initializer,
//! parameter, the case-folded spelling `C`) is a compile error carrying the
//! shared sentence, and a renamed binding still compiles.
//! What it does NOT prove: the other tiers (see
//! conformance/negatives/f0272-go-receiver-shadow-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn compile(source: &str) -> Result<String, String> {
    compile_from_source_str_with_options(source, Some("Shadow.runar.go"), &CompileOptions::default())
        .map(|artifact| artifact.script)
}

fn src(sig: &str, body: &str) -> String {
    format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n\
         type Shadow struct {{\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}}\n\n\
         func (c *Shadow) Unlock({}) {{\n{}\n\trunar.Assert(c.K == a)\n}}\n",
        sig, body
    )
}

fn msg(name: &str) -> String {
    format!(
        "'{}' shadows the method receiver 'c' (names are compared after camelCase conversion); \
         shadowing the receiver is not supported in .runar.go source, rename it",
        name
    )
}

#[test]
fn f0272_receiver_shadow_refused() {
    let cases = [
        ("branch :=", "a runar.Bigint", "\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}", "c"),
        ("case-folded :=", "a runar.Bigint", "\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C == 2)\n\t}", "C"),
        ("var", "a runar.Bigint", "\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c == 2)\n\t}", "c"),
        ("for init", "a runar.Bigint", "\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(a == a)\n\t}", "c"),
        ("param C", "a runar.Bigint, C runar.Bigint", "\trunar.Assert(C == 2)", "C"),
    ];
    for (name, sig, body, bound) in cases {
        match compile(&src(sig, body)) {
            Ok(hex) => panic!("{}: accepted as {}", name, hex),
            Err(e) => assert!(e.contains(&msg(bound)), "{}: wrong diagnostic: {}", name, e),
        }
    }
    let ok = src("a runar.Bigint", "\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}");
    assert!(compile(&ok).is_ok(), "control refused: {:?}", compile(&ok));
}

/// F-0272 round 2: a named result is a binding like a parameter. This tier
/// refused `(C runar.Bigint) { return C.K }` only through an unrelated
/// "Undefined variable" error; it now gives the shared sentence.
#[test]
fn f0272_named_result_shadow_refused() {
    let src = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n\
               type P struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n\
               func (c *P) Unlock(a runar.Bigint) {\n\trunar.Assert(c.pick(a) == a)\n}\n\n\
               func (c *P) pick(x runar.Bigint) (C runar.Bigint) {\n\treturn x\n}\n";
    match compile_from_source_str_with_options(src, Some("P.runar.go"), &CompileOptions::default()) {
        Ok(a) => panic!("accepted as {}", a.script),
        Err(e) => assert!(e.contains(&msg("C")), "wrong diagnostic: {}", e),
    }
}
