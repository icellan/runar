//! F-0274 (CX-BUG-045) — a `.runar.go` binding spelled `true` or `false` is
//! refused in every tier with one shared sentence. In Go those are
//! predeclared constants, not keywords, so the binding is legal Go, and a
//! tier that accepted it would read every later `true` / `false` as the
//! literal. This tier used to refuse it only by accident (a parse error on
//! the keyword token); it now gives the shared sentence. A parameter spelled
//! `True` stays an ordinary name (the Go-tier half of the defect).
//!
//! Proves: each binding form is refused with the shared sentence; `True` /
//! `False` names compile to the same script as renamed controls.
//! Does NOT prove the other tiers (see
//! conformance/negatives/f0274-go-predeclared-bool-shadow-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn compile(source: &str) -> Result<String, String> {
    compile_from_source_str_with_options(source, Some("B.runar.go"), &CompileOptions::default())
        .map(|artifact| artifact.script)
}

fn src(helper: &str, body: &str) -> String {
    format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n\
         type B struct {{\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}}\n{}\n\
         func (c *B) Unlock(a runar.Bigint, b runar.Bool) {{\n{}\n\trunar.Assert(a == c.K)\n}}\n",
        helper, body
    )
}

fn msg(n: &str) -> String {
    format!("'{}' shadows the predeclared constant '{}'; shadowing true or false is not supported in .runar.go source, rename it", n, n)
}

#[test]
fn f0274_predeclared_binding_refused() {
    let cases = [
        ("param true", "\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n", "\trunar.Assert(pick(b))", "true"),
        (":= false", "", "\tfalse := b\n\trunar.Assert(false)", "false"),
        ("var true", "", "\tvar true runar.Bool = b\n\trunar.Assert(true)", "true"),
        ("for init true", "", "\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}", "true"),
    ];
    for (name, helper, body, bound) in cases {
        match compile(&src(helper, body)) {
            Ok(hex) => panic!("{}: accepted as {}", name, hex),
            Err(e) => assert!(e.contains(&msg(bound)), "{}: wrong diagnostic: {}", name, e),
        }
    }
}

#[test]
fn f0274_capitalised_names_are_ordinary() {
    let t = compile(&src("\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n", "\trunar.Assert(pick(b))")).unwrap();
    let c = compile(&src("\nfunc pick(x runar.Bool) runar.Bool {\n\treturn x\n}\n", "\trunar.Assert(pick(b))")).unwrap();
    assert_eq!(t, c);
    let f = compile(&src("", "\tFalse := b\n\trunar.Assert(False)")).unwrap();
    let g = compile(&src("", "\ty := b\n\trunar.Assert(y)")).unwrap();
    assert_eq!(f, g);
}

/// F-0274 round 2 (review): a package-scope `const` / `var` / `type` spelled
/// `true` / `false` shadows the predeclared constant for the whole file. The
/// parser skipped package-scope `const` / `var`, so `const true = false`
/// compiled with every later `true` read as the literal.
#[test]
fn f0274_package_scope_predeclared_refused() {
    let pkg = |decl: &str, body: &str| {
        format!(
            "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n{}\n\n\
             type B struct {{\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}}\n\n\
             func (c *B) Unlock(a runar.Bigint, b runar.Bool) {{\n{}\n\trunar.Assert(a == c.K)\n}}\n",
            decl, body
        )
    };
    let cases = [
        ("const true = false", "\trunar.Assert(true == b)", "true"),
        ("var false = true", "\trunar.Assert(false == b)", "false"),
        ("const (\n\tx    = 1\n\ttrue = false\n)", "\trunar.Assert(true == b)", "true"),
        ("type true = runar.Bool", "\trunar.Assert(b)", "true"),
    ];
    for (decl, body, bound) in cases {
        match compile(&pkg(decl, body)) {
            Ok(hex) => panic!("{}: accepted as {}", decl, hex),
            Err(e) => assert!(e.contains(&msg(bound)), "{}: wrong diagnostic: {}", decl, e),
        }
    }
}
