//! F-0256 (CL-BUG-145) — in a `.runar.go` file, text between top-level
//! declarations is refused, never skipped.
//!
//! Pre-fix the top-level loop advanced over any token it did not recognise. A
//! stray `}` in a method ended the method early, and the statements after it,
//! the `CheckSig` assertion included, vanished without a diagnostic: the
//! contract below compiled to `00a077` (`x > 0`), which anyone can spend.
//!
//! What this proves: the attack source and its siblings are compile errors
//! located at the first token that begins no declaration, where go/parser
//! reports it; package-scope `const`, `var`, helper `type` and `init`
//! declarations are still ignored, giving the plain contract's script. The
//! `.runar.java` half of the finding was already refused before this change
//! (F-0758) and is pinned here only so that it stays refused.
//!
//! What it does NOT prove: anything about the other tiers' `.runar.go`
//! parsers, or that malformed text on the same line inside a skipped `const`
//! or `var` declaration is refused.

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

const HEAD: &str = "package contract

import runar \"github.com/icellan/runar/packages/runar-go\"

type SB struct {
\trunar.SmartContract
\tPubKey runar.PubKey `runar:\"readonly\"`
}
";

const UNLOCK: &str = "
func (c *SB) Unlock(sig runar.Sig, x runar.Bigint) {
\trunar.Assert(x > 0)
\trunar.Assert(runar.CheckSig(sig, c.PubKey))
}
";

const OTHER: &str = "
func (c *SB) Other(y runar.Bigint) {
\trunar.Assert(y > 0)
}
";

fn compile(source: &str, file: &str) -> Result<String, String> {
    compile_from_source_str_with_options(source, Some(file), &CompileOptions::default()).map(|a| a.script)
}

fn assert_refused(source: &str, want: &str) {
    match compile(source, "SB.runar.go") {
        Ok(hex) => panic!("accepted as {hex}:\n{source}"),
        Err(e) => assert!(e.contains(want), "want {want:?}, got {e}\n{source}"),
    }
}

#[test]
fn f0256_stray_brace_does_not_drop_the_signature_check() {
    let attack = format!("{HEAD}{}", UNLOCK.replace("(x > 0)\n", "(x > 0)\n\t}\n"));
    assert_refused(&attack, "SB.runar.go:13:1: expected declaration, found runar");
}

#[test]
fn f0256_other_text_between_declarations_is_refused() {
    // An extra `}` alone, after the last method.
    assert_refused(&format!("{HEAD}{UNLOCK}}}\n"), "SB.runar.go:14:0: expected declaration, found RBrace");
    // The dropped tail starts with a control-flow statement.
    assert_refused(
        &format!("{HEAD}{}", UNLOCK.replace("(x > 0)\n", "(x > 0)\n\t}\n\tif x > 1 {\n\t}\n")),
        "SB.runar.go:13:1: expected declaration, found If",
    );
    // The declaration before the text has no braces, so only the line break
    // ends it.
    assert_refused(
        &format!("{HEAD}\nconst Limit = 5\nrunar.Assert(Limit > 0)\n{UNLOCK}"),
        "SB.runar.go:11:0: expected declaration, found runar",
    );
    // An unclosed bracket in an ignored declaration must not swallow the rest.
    assert_refused(&format!("{HEAD}{UNLOCK}\nvar x = (1\n{OTHER}"), "unexpected Func in the var declaration at line 15");
    // go/parser refuses an import after another declaration too.
    assert_refused(&format!("{HEAD}\nimport \"fmt\"\n{UNLOCK}"), "SB.runar.go:10:0: expected declaration, found Import");
}

/// The first fix skipped from an unfinished declaration to the end of the
/// method after it, so `const A = 1 +` before `Unlock` compiled to `00a0`, the
/// script of `Other` alone.
#[test]
fn f0256_an_unfinished_declaration_does_not_take_the_next_method_with_it() {
    for extra in ["const A = 1 +\n", "var a, b = 1,\n", "var a =\n", "const A = 1 ", "const A = 1 ++\n", "const A = \"s\" .\n", "type X = int +\n"] {
        for source in [
            format!("{HEAD}\n{extra}{}{OTHER}", UNLOCK.trim_start()),
            format!("{HEAD}\n{extra}{}{UNLOCK}", OTHER.trim_start()),
            format!("{HEAD}{OTHER}\n{extra}{}", UNLOCK.trim_start()),
        ] {
            assert_refused(&source, "unexpected Func in the ");
        }
    }
    // The contract struct, and the end of the file.
    let (imports, contract) = HEAD.split_at(HEAD.find("type SB").unwrap());
    assert_refused(&format!("{imports}const A = 1 +\n{contract}{UNLOCK}"), "unexpected Type in the const declaration at line 5");
    assert_refused(&format!("{HEAD}{UNLOCK}const A = 1 +\n"), "unexpected Eof in the const declaration at line 14");
}

#[test]
fn f0256_declarations_that_hold_no_contract_code_are_still_ignored() {
    let plain = compile(&format!("{HEAD}{UNLOCK}"), "SB.runar.go").expect("control must compile");
    assert!(plain.contains("ac"), "control must check a signature: {plain}");
    for extra in [
        "const Limit = 5\n",
        "const Limit = 5;\n",
        "const (\n\tA = 1\n\tB = (2 + 3)\n)\n",
        "const Sum = 1 +\n\t2\n",
        "var a, b runar.Bigint = 1, 2\n",
        "var (\n\ta = 1\n)\n",
        "var f = func(n int) int {\n\treturn n\n}\n",
        "type Alias = runar.Bigint\n",
        "type Fn func(a int) int\n",
        "type Doc interface {\n\tName() string\n}\n",
        "type Helper struct {\n\tN int\n}\n",
        "type (\n\tP int\n\tQ int\n)\n",
        "func init() {\n\tprintln(1)\n}\n",
        ";\n",
    ] {
        for source in [format!("{HEAD}\n{extra}{UNLOCK}"), format!("{HEAD}{UNLOCK}\n{extra}")] {
            assert_eq!(compile(&source, "SB.runar.go"), Ok(plain.clone()), "with {extra:?}");
        }
    }
}

#[test]
fn f0256_java_members_after_the_class_are_refused() {
    let source = "package p;
import runar.lang.SmartContract;
class JStray extends SmartContract {
    @Readonly PubKey pk;
    JStray(PubKey pk) { super(pk); this.pk = pk; }
    @Public
    void unlock(Sig sig, Bigint n) {
        assertThat(n.gt(Bigint.ZERO));
    } }
    @Public
    void other(Sig sig) {
        assertThat(checkSig(sig, pk));
    }
}
";
    let err = compile(source, "JStray.runar.java").expect_err("a member after the class must be refused");
    assert!(err.contains("JStray.runar.java:10:4: only one class declaration is allowed"), "{err}");
}
