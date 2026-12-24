//! F-0743 (CX-BUG-042) — in `.runar.go`, an `else` that starts on a later
//! line than the closing `}` of its `if` block is a syntax error, as in Go
//! (which inserts a semicolon at the line break: "expected statement, found
//! 'else'").
//!
//! Pre-fix this tier attached the `else` to the preceding `if` and compiled
//! the conditional, while the Go tier refused it.
//!
//! What this proves: `else {` and `else if` on the next line (also after a
//! trailing line comment) are compile errors carrying the shared sentence at
//! the `else`; `} else {` on one line still compiles.
//! What it does NOT prove: the other tiers
//! (conformance/negatives/f0743-go-else-newline-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

const MSG: &str = "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source \
                   (Go ends the if statement at a line break or ';')";

fn src(between: &str, tail: &str) -> String {
    format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n\
         type A struct {{\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}}\n\n\
         func (c *A) Unlock(x runar.Bigint) {{\n\ty := x\n\tif x > 5 {{\n\t\ty = x - 1\n\t}}{}{}\n\
         \trunar.Assert(y == c.K)\n}}\n",
        between, tail
    )
}

fn compile(s: &str) -> Result<String, String> {
    compile_from_source_str_with_options(s, Some("A.runar.go"), &CompileOptions::default()).map(|a| a.script)
}

#[test]
fn f0743_else_on_next_line_refused() {
    let else_block = "else {\n\t\ty = x + 1\n\t}";
    let else_if = "else if x > 2 {\n\t\ty = x + 1\n\t}";
    for (name, between, tail) in [
        ("else {", "\n\t", else_block),
        ("else if", "\n\t", else_if),
        ("after line comment", " // done\n\t", else_block),
    ] {
        match compile(&src(between, tail)) {
            Ok(hex) => panic!("{}: accepted as {}", name, hex),
            Err(e) => assert!(e.contains(&format!("A.runar.go:15:1: {}", MSG)), "{}: wrong diagnostic: {}", name, e),
        }
    }
    let ok = src(" ", else_block);
    assert!(compile(&ok).is_ok(), "control refused: {:?}", compile(&ok));
}
