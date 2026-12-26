//! F-0718 (CL-BUG-159): a `.runar.go` `:=` whose left side is not a name is
//! refused. This tier read `c.Count := x` as a declaration with an empty name,
//! so the property write and the whole state continuation disappeared.
//!
//! Proves: each non-name left side is refused; an ordinary `y := x` compiles.
//! Does NOT prove the other tiers (see
//! conformance/negatives/f0718-go-define-non-name-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn compile(body: &str) -> Result<String, String> {
    let source = format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n\
         type C struct {{\n\trunar.StatefulSmartContract\n\tCount runar.Bigint\n}}\n\n\
         func (c *C) M(x runar.Bigint) {{\n\t{}\n\trunar.Assert(x > 0)\n}}\n",
        body
    );
    compile_from_source_str_with_options(&source, Some("C.runar.go"), &CompileOptions::default())
        .map(|artifact| artifact.script)
}

#[test]
fn f0718_non_name_left_side_is_refused() {
    for body in [
        "c.Count := x",
        "z := x\n\tz[0] := x\n\tc.Count = x",
        "runar.Abs(x) := x\n\tc.Count = x",
        "runar.Abs := x\n\tc.Count = x",
        "runar.Bigint(y) := x\n\tc.Count = x",
        "x + 1 := x\n\tc.Count = x",
    ] {
        match compile(body) {
            Ok(hex) => panic!("{:?}: accepted as {}", body, hex),
            Err(e) => assert!(
                e.contains("the left side of := must be an identifier"),
                "{:?}: wrong diagnostic: {}", body, e
            ),
        }
    }
    // These begin with a token that starts no assignment in this parser, which
    // already refused them as an unexpected token.
    for body in ["(y) := x\n\tc.Count = x", "1 := x\n\tc.Count = x"] {
        assert!(compile(body).is_err(), "{:?}: accepted", body);
    }
}

#[test]
fn f0718_a_name_is_accepted() {
    compile("y := x\n\tc.Count = y").unwrap();
}
