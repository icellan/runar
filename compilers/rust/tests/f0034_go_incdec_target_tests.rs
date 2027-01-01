//! F-0034: `++` / `--` after a parenthesised operand that starts a line of
//! .runar.go is that operand's, not the start of the next statement. F-0717
//! then reported a missing `;` instead of the invalid target.
//!
//! Proves: a non-lvalue operand is refused with the sentence all tiers share
//! and nothing else, a parenthesised property compiles as the plain `c.A++`,
//! and a glued statement, a `++` on the next line and a prefix `++` are refused.
//! Does not prove: `=` / `+=` on a parenthesised target, which this parser
//! still refuses in its own words.

use runar_compiler_rust::compile_from_source_str;

fn compile(body: &str) -> Result<String, String> {
    let source = format!(
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype Probe struct {{\n\trunar.StatefulSmartContract\n\tA runar.Bigint\n}}\n\nfunc (c *Probe) M(x runar.Bigint) {{\n\t{body}\n\trunar.Assert(x >= 0)\n}}\n"
    );
    compile_from_source_str(&source, Some("Probe.runar.go")).map(|a| a.script)
}

#[test]
fn a_non_lvalue_operand_gets_the_shared_sentence() {
    for body in ["(c.A + 0)++", "(c.A + 0)--", "5++"] {
        let err = compile(body).expect_err(body);
        assert!(err.contains("Invalid assignment target"), "{body}: {err}");
        assert!(!err.contains("expected ';'"), "{body}: {err}");
    }
}

#[test]
fn a_parenthesised_property_is_the_plain_write() {
    assert_eq!(compile("(c.A)++").unwrap(), compile("c.A++").unwrap());
    assert_eq!(compile("(c.A)--").unwrap(), compile("c.A--").unwrap());
}

#[test]
fn a_statement_glued_after_it_is_still_refused() {
    let err = compile("(c.A)++ c.A = 2").unwrap_err();
    assert!(err.contains("expected ';' or a line break between statements"), "{err}");
}

/// With `c.A` on the line after it, `++` would otherwise be read as `++c.A`.
#[test]
fn an_operator_on_the_next_line_is_still_refused() {
    for body in ["(c.A)\n\t++\n\tc.A", "c.A\n\t++\n\tc.A", "x\n\t--"] {
        let err = compile(body).expect_err(body);
        assert!(err.contains("Go ends the statement at the line break"), "{body}: {err}");
    }
}

/// Go has no prefix form, and the other tiers refuse it.
#[test]
fn a_prefix_operator_is_refused() {
    for body in ["++x", "--x", "++c.A", "--c.A", "(c.A)++\n\t++c.A"] {
        let err = compile(body).expect_err(body);
        assert!(err.contains("Unexpected token in expression"), "{body}: {err}");
    }
}
