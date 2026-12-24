//! F-0749 (CX-BUG-060) — `.runar.go` call arguments are separated by
//! exactly one `,`, and an argument that does not parse is an error at the
//! argument, never a silently shorter argument list.
//!
//! Pre-fix this tier's `parse_call_args` skipped a leading or repeated `,`,
//! accepted adjacent arguments without one, and stopped without a diagnostic
//! when an argument failed to parse: `c.add(x x)`, `c.add(, x, x)` and
//! `c.add(x,, x)` compiled (767c93009c) while Go refuses all three, and
//! `c.add(x, x +)` lost its second argument and was refused only for the
//! arity ("add() expects 2 argument(s), got 1"). A wrong-arity conversion such
//! as `runar.Int(x, x)` fell through to a bare identifier `int`.
//!
//! What this proves: each shape is a compile error at the offending token
//! (`missing ',' in argument list`, `Unexpected token in expression: ...`, or
//! `runar.Int() expects exactly 1 argument, got 2` on the call), and the
//! two-argument call with or without a trailing `,` still compiles to the
//! same script.
//! What it does NOT prove: the other tiers
//! (conformance/negatives/f0749-go-call-args-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn src(stmt: &str) -> String {
    format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n\
         type A struct {{\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}}\n\n\
         func (c *A) add(a runar.Bigint, b runar.Bigint) runar.Bigint {{\n\treturn a + b\n}}\n\n\
         func (c *A) Unlock(x runar.Bigint) {{\n\t{}\n}}\n",
        stmt
    )
}

fn compile(s: &str) -> Result<String, String> {
    compile_from_source_str_with_options(s, Some("A.runar.go"), &CompileOptions::default()).map(|a| a.script)
}

#[test]
fn f0749_malformed_call_arguments_are_refused_where_they_go_wrong() {
    let cases = [
        ("runar.Assert(c.add(x, x +) == c.K)", "A.runar.go:15:26: Unexpected token in expression: RParen"),
        ("runar.Assert(c.add(x x) == c.K)", "A.runar.go:15:22: missing ',' in argument list"),
        ("runar.Assert(c.add(, x, x) == c.K)", "A.runar.go:15:20: Unexpected token in expression: Comma"),
        ("runar.Assert(c.add(x,, x) == c.K)", "A.runar.go:15:22: Unexpected token in expression: Comma"),
        ("runar.Assert(runar.Int(x, x) == c.K)", "A.runar.go:15:14: runar.Int() expects exactly 1 argument, got 2"),
        ("runar.Assert(runar.BigintBigAdd(x) == c.K)", "A.runar.go:15:14: runar.BigintBigAdd() expects exactly 2 arguments, got 1"),
        // Round 2 (review): `)` on a later line than the last argument needs a
        // trailing `,` in Go (gofmt: "missing ',' before newline in argument list").
        ("runar.Assert(c.add(\n\t\tx,\n\t\tx\n\t) == c.K)", "A.runar.go:18:1: missing ',' before newline in argument list"),
    ];
    for (stmt, want) in cases {
        match compile(&src(stmt)) {
            Ok(hex) => panic!("{}: accepted as {}", stmt, hex),
            Err(e) => assert!(e.contains(want), "{}: want {:?}, got: {}", stmt, want, e),
        }
    }
}

#[test]
fn f0749_well_formed_calls_still_compile() {
    let plain = compile(&src("runar.Assert(c.add(x, x) == c.K)"));
    assert_eq!(plain.as_deref(), Ok("767c93009c"));
    assert_eq!(compile(&src("runar.Assert(c.add(x, x,) == c.K)")), plain);
    assert_eq!(compile(&src("runar.Assert(c.add(\n\t\tx,\n\t\tx,\n\t) == c.K)")), plain);
}
