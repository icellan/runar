//! F-0185 (CL-BUG-158) — code after the closing quotes of a .runar.py
//! triple-quoted string, on the same line, is refused, never skipped.
//!
//! Pre-fix, this tier's Python tokenizer skipped a whole line once it started
//! at, or was still inside, a triple-quoted string, so
//! `"""Verify."""; assert_(check_sig(sig, self.owner))` compiled to
//! `827700a0`: the same bytes as the method with the check_sig deleted.
//!
//! Rule (the TS reference's, shared with the Go, Python, Zig and Java tiers,
//! which already refuse these shapes): after a closing triple quote only
//! whitespace or a `#` comment may follow on that line; anything else is
//! refused with PY_STATEMENT_LINE_BREAK ("expected a line break between
//! statements") at its first character.
//!
//! What this proves: this tier refuses the single-line, two-line, `'''`,
//! no-semicolon, class- and module-docstring shapes with that diagnostic on
//! the right line and does not compile them; honest docstrings (alone, with a
//! trailing `# comment` or whitespace, multi-line) still compile and keep the
//! check_sig (`7600ad827700a0`).
//! What it does NOT prove: anything about the other tiers (their own f0185
//! tests).

use runar_compiler_rust::frontend::parser::parse_source;
use runar_compiler_rust::compile_from_source_str;

const MSG: &str = "expected a line break between statements";
const CHECK: &str = "assert_(check_sig(sig, self.owner))";
const WITH_CHECK: &str = "7600ad827700a0";
const HEAD: &str = "from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n\
class Escrow(SmartContract):\n    owner: PubKey\n\n    def __init__(self, owner: PubKey):\n        \
super().__init__(owner)\n        self.owner = owner\n\n    @public\n    def claim(self, sig: Sig):\n";
const TAIL: &str = "        assert_(len(sig) > 0)\n";

fn claim(doc: &str) -> String {
    format!("{}{}{}", HEAD, doc, TAIL)
}

fn refused() -> Vec<(&'static str, String, usize)> {
    let mut v = vec![
        ("single-line \"\"\"", claim(&format!("        \"\"\"Verify.\"\"\"; {}\n", CHECK)), 12),
        ("single-line '''", claim(&format!("        '''Verify.'''; {}\n", CHECK)), 12),
        ("two-line \"\"\" closing line", claim(&format!("        \"\"\"Verify\n        more.\"\"\"; {}\n", CHECK)), 13),
        ("two-line ''' closing line", claim(&format!("        '''Verify\n        more.'''; {}\n", CHECK)), 13),
        ("no semicolon", claim(&format!("        \"\"\"Verify.\"\"\" {}\n", CHECK)), 12),
        (
            "class docstring",
            format!(
                "{}        {}\n",
                HEAD.replace("class Escrow(SmartContract):\n", "class Escrow(SmartContract):\n    \"\"\"C.\"\"\"; x: PubKey\n"),
                CHECK
            ),
            4,
        ),
        ("module docstring", format!("\"\"\"M.\"\"\"; import os\n{}", claim(&format!("        {}\n", CHECK))), 1),
    ];
    // Offset guards: trailing whitespace after the dropped code, a tab before
    // it, and CRLF line endings.
    v.push(("80 trailing spaces after the code", claim(&format!("        \"\"\"Verify.\"\"\"; {}{}\n", CHECK, " ".repeat(80))), 12));
    v.push(("tab before the code", claim(&format!("        \"\"\"Verify.\"\"\"\t{}\n", CHECK)), 12));
    v.push(("CRLF", claim(&format!("        \"\"\"Verify.\"\"\"; {}\n", CHECK)).replace('\n', "\r\n"), 12));
    // Deliberate known divergence: two triple-quoted strings alone on one
    // line. ts/rs/rb refuse it (anything after a close other than ' ', '\t'
    // or a comment is refused); go/py/zig/java accept it. Kept as a refusal so
    // no tier ever scans on past a close; widening the other tiers is out of
    // scope.
    v.push(("two triple-quoted strings on one line", claim(&format!("        \"\"\"a\"\"\" \"\"\"b\"\"\"\n        {}\n", CHECK)), 12));
    // Only ' ' and '\t' count as whitespace after a close, identically in
    // every tier; any other character, alone or before a comment, is refused.
    for (tag, ch) in [("NBSP", '\u{a0}'), ("U+FEFF", '\u{feff}'), ("NUL", '\0')] {
        let alone: &'static str = Box::leak(format!("{} alone after the close", tag).into_boxed_str());
        let comment: &'static str = Box::leak(format!("{} before a comment", tag).into_boxed_str());
        v.push((alone, claim(&format!("        \"\"\"D.\"\"\"{}\n        {}\n", ch, CHECK)), 12));
        v.push((comment, claim(&format!("        \"\"\"D.\"\"\"{}# c\n        {}\n", ch, CHECK)), 12));
    }
    v
}

/// X-0008: U+0085, FF and U+2028 are now refused before the tokenizer, on
/// every surface, with the shared separator diagnostic (they used to be rows
/// of `refused()`, refused with PY_STATEMENT_LINE_BREAK at line 12). Same
/// sources, still refused, now at the separator's exact line and column.
fn separator_refused() -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for (cp, ch) in [(0x85u32, '\u{85}'), (0x0c, '\u{c}'), (0x2028, '\u{2028}')] {
        let diag = format!("line separator U+{cp:04X} at line 12, column 17 is not allowed in a source file");
        v.push((format!("U+{cp:04X} alone after the close"), claim(&format!("        \"\"\"D.\"\"\"{}\n        {}\n", ch, CHECK)), diag.clone()));
        v.push((format!("U+{cp:04X} before a comment"), claim(&format!("        \"\"\"D.\"\"\"{}# c\n        {}\n", ch, CHECK)), diag));
    }
    v
}

fn accepted() -> Vec<(&'static str, String)> {
    vec![
        ("docstring alone", claim(&format!("        \"\"\"Verify.\"\"\"\n        {}\n", CHECK))),
        ("docstring + comment", claim(&format!("        \"\"\"Verify.\"\"\"  # c\n        {}\n", CHECK))),
        ("''' docstring + trailing spaces", claim(&format!("        '''Verify.'''   \n        {}\n", CHECK))),
        ("two-line docstring + comment", claim(&format!("        \"\"\"Verify\n        more.\"\"\"  # c\n        {}\n", CHECK))),
        ("two-line docstring alone", claim(&format!("        \"\"\"Verify\n        more.\"\"\"\n        {}\n", CHECK))),
        // F-0216: an escaped quote does not close the string.
        ("escaped quotes, one line", claim(&format!("        \"\"\"a \\\"\"\" \"\"\"\n        {}\n        \"\"\"# end\"\"\"\n", CHECK))),
        ("escaped quotes, later line", claim(&format!("        \"\"\"a\n        b \\\"\"\"\n        \"\"\"\n        {}\n        \"\"\"# end\"\"\"\n", CHECK))),
    ]
}

#[test]
fn f0185_code_after_closing_triple_quote_is_refused() {
    for (name, src, line) in refused() {
        let r = parse_source(&src, Some("Escrow.runar.py"));
        let all: Vec<String> = r.errors.iter().map(|d| d.format_message()).collect();
        let d = r
            .errors
            .iter()
            .find(|d| d.message == MSG)
            .unwrap_or_else(|| panic!("{}: want {:?}, got {:?}", name, MSG, all));
        assert_eq!(d.loc.as_ref().map(|l| l.line), Some(line), "{}: wrong line; all: {:?}", name, all);
        if let Ok(art) = compile_from_source_str(&src, Some("Escrow.runar.py")) {
            panic!("{}: compiled to {}", name, art.script);
        }
    }
}

#[test]
fn x0008_separator_after_closing_triple_quote_is_refused() {
    for (name, src, diag) in separator_refused() {
        let r = parse_source(&src, Some("Escrow.runar.py"));
        assert!(r.contract.is_none(), "{}: returned a contract", name);
        assert_eq!(r.error_strings(), vec![diag], "{}", name);
        if let Ok(art) = compile_from_source_str(&src, Some("Escrow.runar.py")) {
            panic!("{}: compiled to {}", name, art.script);
        }
    }
}

#[test]
fn f0185_honest_docstrings_keep_the_check() {
    for (name, src) in accepted() {
        let art = compile_from_source_str(&src, Some("Escrow.runar.py"))
            .unwrap_or_else(|e| panic!("{}: refused: {}", name, e));
        assert_eq!(art.script.to_lowercase(), WITH_CHECK, "{}", name);
    }
}
