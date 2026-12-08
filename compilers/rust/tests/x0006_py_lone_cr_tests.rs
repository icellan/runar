//! X-0006 — a lone carriage return (`\r` not followed by `\n`) is a line
//! break in a .runar.py source, as it is in CPython and in the Go, Python,
//! Zig and Java tiers.
//!
//! Pre-fix, this tier's Python tokenizer split lines on `\n` only. A lone `\r`
//! therefore did not end a `#` comment, and the statement after it (which
//! every editor shows on its own line) became part of the comment:
//! `"""D."""  # c\r        assert_(check_sig(sig, self.owner))` compiled to
//! `827700a0`, the method with the check_sig deleted.
//!
//! Rule: before tokenizing, every `\r` not followed by `\n` becomes `\n`. LF
//! and CRLF sources are unchanged by construction.
//!
//! What this proves: this tier keeps the statement after a lone CR in every
//! listed placement, emitting the bytes go/py/zig/java emit, fold ON and OFF,
//! and refuses the shapes those four tiers refuse (inconsistent indent after
//! the CR, a lone CR inside a one-line literal).
//! What it does NOT prove: anything about the other tiers (TS and Ruby have
//! their own x0006 tests), nor about the other eight surface formats.

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

const HEAD: &str = "from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n\
class Escrow(SmartContract):\n    owner: PubKey\n\n    def __init__(self, owner: PubKey):\n        \
super().__init__(owner)\n        self.owner = owner\n\n    @public\n    def claim(self, sig: Sig):\n";
const TAIL: &str = "        assert_(len(sig) > 0)\n";
const I: &str = "        ";
const C: &str = "assert_(check_sig(sig, self.owner))";
const WITH_CHECK: &str = "7600ad827700a0";
const LEN_THEN_CHECK: &str = "76827700a2697600ad827700a0";

fn kept() -> Vec<(&'static str, String, &'static str)> {
    let dec = |from: &str, to: &str| HEAD.replace(from, to);
    vec![
        ("docstring + comment + CR", format!("{HEAD}{I}\"\"\"D.\"\"\"  # c\r{I}{C}\n{TAIL}"), WITH_CHECK),
        ("statement + comment + CR", format!("{HEAD}{I}assert_(len(sig) >= 0)  # c\r{I}{C}\n{TAIL}"), LEN_THEN_CHECK),
        ("statement + comment + CR, check last", format!("{HEAD}{I}assert_(len(sig) >= 0)  # c\r{I}{C}\n"), "76827700a26900ac"),
        ("statement + CR, no comment", format!("{HEAD}{I}assert_(len(sig) >= 0)\r{I}{C}\n{TAIL}"), LEN_THEN_CHECK),
        ("docstring + CR, no comment", format!("{HEAD}{I}\"\"\"D.\"\"\"\r{I}{C}\n{TAIL}"), WITH_CHECK),
        ("comment-only line + CR", format!("{HEAD}{I}# c\r{I}{C}\n{TAIL}"), WITH_CHECK),
        ("multi-line docstring close + CR", format!("{HEAD}{I}\"\"\"D.\n{I}more.\"\"\"\r{I}{C}\n{TAIL}"), WITH_CHECK),
        ("multi-line docstring close + comment + CR", format!("{HEAD}{I}\"\"\"D.\n{I}more.\"\"\"  # c\r{I}{C}\n{TAIL}"), WITH_CHECK),
        ("decorator + comment + CR", format!("{}{I}{C}\n{TAIL}", dec("    @public\n", "    @public  # c\r")), WITH_CHECK),
        ("decorator + CR", format!("{}{I}{C}\n{TAIL}", dec("    @public\n", "    @public\r")), WITH_CHECK),
        ("def + CR", format!("{}{I}{C}\n{TAIL}", dec("def claim(self, sig: Sig):\n", "def claim(self, sig: Sig):\r")), WITH_CHECK),
        ("def + comment + CR", format!("{}{I}{C}\n{TAIL}", dec("def claim(self, sig: Sig):\n", "def claim(self, sig: Sig):  # c\r")), WITH_CHECK),
        ("CR inside parentheses", format!("{HEAD}{I}assert_(check_sig(sig,\r{I}    self.owner))\n{TAIL}"), WITH_CHECK),
        ("comment + CR inside parentheses", format!("{HEAD}{I}assert_(check_sig(sig,  # c\r{I}    self.owner))\n{TAIL}"), WITH_CHECK),
        ("comment + CR, code at EOF", format!("{HEAD}{I}assert_(len(sig) > 0)  # c\r{I}{C}"), "76827700a06900ac"),
        ("CRLF file with one lone CR", format!("{HEAD}{I}assert_(len(sig) >= 0)  # c\r{I}{C}\n{TAIL}").replace('\n', "\r\n"), LEN_THEN_CHECK),
        ("all-CR file", format!("{HEAD}{I}{C}\n{TAIL}").replace('\n', "\r"), WITH_CHECK),
        // Controls: already compiled with the check before the fix.
        ("control: LF", format!("{HEAD}{I}\"\"\"D.\"\"\"  # c\n{I}{C}\n{TAIL}"), WITH_CHECK),
        ("control: CRLF", format!("{HEAD}{I}{C}\n{TAIL}").replace('\n', "\r\n"), WITH_CHECK),
        ("control: CR CR LF", format!("{HEAD}{I}assert_(len(sig) >= 0)  # c\r\r\n{I}{C}\n{TAIL}"), LEN_THEN_CHECK),
        ("control: CR inside a multi-line docstring", format!("{HEAD}{I}\"\"\"D.\r{I}more.\"\"\"\n{I}{C}\n{TAIL}"), WITH_CHECK),
        ("control: CR at EOF", format!("{HEAD}{I}{C}\n{I}assert_(len(sig) > 0)\r"), WITH_CHECK),
    ]
}

// Refused by go/py/zig/java; this tier compiled them with the check dropped
// (indent rows) or with a different literal (string row).
fn refused() -> Vec<(&'static str, String)> {
    vec![
        ("comment + CR + dedent", format!("{HEAD}{I}assert_(len(sig) >= 0)  # c\r    {C}\n{TAIL}")),
        ("comment + CR + deeper indent", format!("{HEAD}{I}assert_(len(sig) >= 0)  # c\r            {C}\n{TAIL}")),
        ("CR inside a one-line bytes literal", format!("{HEAD}{I}assert_(sig != b'ab\rcd')\n{I}{C}\n{TAIL}")),
    ]
}

fn opts(disable_constant_folding: bool) -> CompileOptions {
    CompileOptions { disable_constant_folding, ..Default::default() }
}

#[test]
fn x0006_lone_cr_is_a_line_break_and_keeps_every_statement() {
    for fold_off in [false, true] {
        for (name, src, hex) in kept() {
            let art = compile_from_source_str_with_options(&src, Some("Escrow.runar.py"), &opts(fold_off))
                .unwrap_or_else(|e| panic!("fold_off={fold_off} {name}: refused: {e}"));
            assert_eq!(art.script.to_lowercase(), hex, "fold_off={fold_off} {name}");
        }
    }
}

#[test]
fn x0006_lone_cr_shapes_the_other_tiers_refuse_are_refused() {
    for fold_off in [false, true] {
        for (name, src) in refused() {
            if let Ok(art) = compile_from_source_str_with_options(&src, Some("Escrow.runar.py"), &opts(fold_off)) {
                panic!("fold_off={fold_off} {name}: compiled to {}", art.script);
            }
        }
    }
}
