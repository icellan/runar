//! F-0748 (CX-BUG-058) — a `.runar.go` fixed-array dimension is a supported
//! integer literal followed by `]`, or a located parse error. It never
//! becomes a zero-length type.
//!
//! Pre-fix this tier converted the dimension with `to_usize().unwrap_or(0)`,
//! gave a non-numeric dimension length 0, and only *matched* the closing
//! bracket: `[3 runar.Bigint` compiled (547c9c) while the other six tiers
//! refused it, and an out-of-range dimension became length 0, refused only
//! later, at the property, as "FixedArray length must be a positive integer".
//!
//! What this proves: dimensions above 2147483647 (the Go tier's bound,
//! F-0277), including ones beyond u64, are refused at the dimension token
//! with the shared sentence (the TS tier's, F-0740); a missing `]` and a
//! named length are refused at parse time; `[3]` still compiles.
//! What it does NOT prove: the other tiers
//! (conformance/negatives/f0748-rust-go-array-dimension-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn src(typ: &str) -> String {
    format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\nconst N = 3\n\n\
         type A struct {{\n\trunar.SmartContract\n\tB {} `runar:\"readonly\"`\n}}\n\n\
         func (c *A) init() {{\n\tc.B = [3]runar.Bigint{{1, 2, 3}}\n}}\n\n\
         func (c *A) Unlock(x runar.Bigint) {{\n\trunar.Assert(c.B[0] + c.B[2] == x)\n}}\n",
        typ
    )
}

fn compile(s: &str) -> Result<String, String> {
    compile_from_source_str_with_options(s, Some("A.runar.go"), &CompileOptions::default()).map(|a| a.script)
}

#[test]
fn f0748_out_of_range_dimension_is_refused_at_the_dimension() {
    for n in ["2147483648", "18446744073709551616", "99999999999999999999"] {
        match compile(&src(&format!("[{}]runar.Bigint", n))) {
            Ok(hex) => panic!("[{}]: accepted as {}", n, hex),
            Err(e) => assert!(
                e.contains(&format!(
                    "A.runar.go:9:4: array length {} is out of range for a compile-time integer (maximum 2147483647)",
                    n
                )),
                "[{}]: wrong diagnostic: {}",
                n,
                e
            ),
        }
    }
}

#[test]
fn f0748_missing_bracket_and_named_length_are_parse_errors() {
    match compile(&src("[3 runar.Bigint")) {
        Ok(hex) => panic!("missing ]: accepted as {}", hex),
        Err(e) => assert!(e.contains("Expected RBracket"), "missing ]: wrong diagnostic: {}", e),
    }
    match compile(&src("[N]runar.Bigint")) {
        Ok(hex) => panic!("[N]: accepted as {}", hex),
        Err(e) => assert!(
            e.contains("A.runar.go:9:4: array length must be an integer literal in .runar.go source"),
            "[N]: wrong diagnostic: {}",
            e
        ),
    }
    assert_eq!(compile(&src("[3]runar.Bigint")).as_deref(), Ok("547c9c"));
}
