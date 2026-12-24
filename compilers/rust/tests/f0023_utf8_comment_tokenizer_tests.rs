//! F-0023 (AG-BUG-011): the .runar.py and .runar.rb tokenizers found the
//! first non-blank column of a line as `chars.len() - stripped.len()`, a
//! Unicode scalar count minus a UTF-8 byte count. A line whose multi-byte
//! characters add more bytes than the line has leading blanks made that
//! subtraction underflow: a debug build panicked, a release build wrapped to
//! a huge offset, skipped the whole line, and compiled the contract WITHOUT
//! that statement. For an `assert` line that is a spending condition
//! silently removed from the locking script.
//!
//! What this proves: for both formats, a trailing comment with multi-byte
//! UTF-8 on an `assert` line (more extra bytes than indent, fewer, and the
//! same number) compiles to the same script as the ASCII-comment source, and
//! that script still differs from the one with the assert line removed.
//! Run with `--release` to exercise the wrapping build the finding is about
//! (the pre-fix failure was observed there; a debug build passes post-fix).
//! What it does NOT prove: anything about the other six tiers, about
//! multi-byte characters outside comments, or about reported columns.

use runar_compiler_rust::compile_from_source_str;

fn py(second_line: &str) -> String {
    format!(
        "from runar import SmartContract, public, assert_\n\n\nclass Two(SmartContract):\n    def __init__(self):\n        super().__init__()\n\n    @public\n    def unlock(self, x: int, y: int):\n        assert_(x == 7)\n{}",
        second_line
    )
}

fn rb(second_line: &str) -> String {
    format!(
        "require 'runar'\n\nclass Two < Runar::SmartContract\n  def initialize\n    super()\n  end\n\n  runar_public x: Bigint, y: Bigint\n  def unlock(x, y)\n    assert x == 7\n{}  end\nend\n",
        second_line
    )
}

fn hex(source: &str, file: &str) -> String {
    compile_from_source_str(source, Some(file))
        .unwrap_or_else(|e| panic!("{} did not compile: {}\n{}", file, e, source))
        .script
}

/// Comments whose extra UTF-8 bytes exceed, fall below and equal the indent
/// (8 columns in the Python body, 4 in the Ruby body).
const COMMENTS: &[&str] = &[
    "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
    "\u{e9}",
    "\u{e9}\u{e9}\u{e9}\u{e9}",
    "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
    "\u{1f512} \u{65e5}\u{672c}\u{8a9e}",
];

#[test]
fn f0023_python_multibyte_comment_keeps_the_assert() {
    let file = "Two.runar.py";
    let ascii = hex(&py("        assert_(y == 9)  # eeee\n"), file);
    let without = hex(&py(""), file);
    assert_ne!(ascii, without, "control: the second assert must reach the script");
    for c in COMMENTS {
        let got = hex(&py(&format!("        assert_(y == 9)  # {}\n", c)), file);
        assert_eq!(got, ascii, "comment {:?} changed the script", c);
    }
}

#[test]
fn f0023_ruby_multibyte_comment_keeps_the_assert() {
    let file = "Two.runar.rb";
    let ascii = hex(&rb("    assert y == 9  # eeee\n"), file);
    let without = hex(&rb(""), file);
    assert_ne!(ascii, without, "control: the second assert must reach the script");
    for c in COMMENTS {
        let got = hex(&rb(&format!("    assert y == 9  # {}\n", c)), file);
        assert_eq!(got, ascii, "comment {:?} changed the script", c);
    }
}
