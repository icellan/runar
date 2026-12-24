//! X-0008 — VT, FF, NEL (U+0085), U+2028 and U+2029 are refused anywhere in
//! a source of every format (.runar.py and .runar.go included), by
//! `parse_source` and by every exported per-format parse function, before any
//! tokenizer runs, with the diagnostic every tier shares:
//!
//!   line separator U+XXXX at line N, column M is not allowed in a source file
//!
//! Line = 1 + the LFs before it; column = 1 + the UTF-8 bytes since the last LF.
//! Before the fix, P2PKH with `<hash160 assert>  // c<SEP><checkSig assert>`
//! compiled to `a9008777` (no signature check) in this tier for every format
//! except `.ts` + U+2028/U+2029.
//!
//! What this proves: for the nine P2PKH examples x five separators x {after a
//! comment, after a statement, at EOF, as first char}, `parse_source` refuses
//! with the shared diagnostic at the right position; each direct entry refuses
//! the comment shape and returns no contract; the first offending character
//! wins (a lone CR first keeps its X-0007 message; .go/.py still allow a lone
//! CR); the LF copies still parse.
//! What it does NOT prove: end-to-end compiles or the other tiers (see
//! conformance/negatives/x0008-line-separator-parity.test.ts).

use runar_compiler_rust::frontend::parser::{parse_source, ParseResult};
use runar_compiler_rust::frontend::{
    parser, parser_gocontract, parser_java, parser_move, parser_python, parser_ruby, parser_rustmacro, parser_sol,
    parser_zig,
};

fn msg(cp: u32, line: usize, col: usize) -> String {
    format!("line separator U+{cp:04X} at line {line}, column {col} is not allowed in a source file")
}

fn cr_msg(line: usize, col: usize) -> String {
    format!(
        "lone carriage return (\\r not followed by \\n) at line {line}, column {col} is not allowed in a source file; use \\n or \\r\\n line endings"
    )
}

const SEPS: [char; 5] = ['\u{2028}', '\u{2029}', '\u{85}', '\u{b}', '\u{c}'];

type Entry = (&'static str, &'static str, fn(&str, Option<&str>) -> ParseResult);

const ENTRIES: [Entry; 9] = [
    ("ts/p2pkh/P2PKH.runar.ts", "//", parser::parse),
    ("sol/p2pkh/P2PKH.runar.sol", "//", parser_sol::parse_solidity),
    ("move/p2pkh/P2PKH.runar.move", "//", parser_move::parse_move),
    ("rust/p2pkh/P2PKH.runar.rs", "//", parser_rustmacro::parse_rust_dsl),
    ("zig/p2pkh/P2PKH.runar.zig", "//", parser_zig::parse_zig),
    ("ruby/p2pkh/P2PKH.runar.rb", "#", parser_ruby::parse_ruby),
    ("java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", parser_java::parse_java),
    ("go/p2pkh/P2PKH.runar.go", "//", parser_gocontract::parse_go_contract),
    ("python/p2pkh/P2PKH.runar.py", "#", parser_python::parse_python),
];

fn read(rel: &str) -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    std::fs::read_to_string(root.join(rel)).unwrap()
}

/// The four shapes of `raw` with separator `s`: (name, source, line, column).
fn shapes(raw: &str, cm: &str, s: char) -> Vec<(&'static str, String, usize, usize)> {
    let lines: Vec<&str> = raw.split('\n').collect();
    let low = |l: &str| l.to_lowercase();
    let hi = lines.iter().position(|l| low(l).contains("hash160(") && (low(l).contains("assert") || low(l).contains("require"))).unwrap();
    let ci = (hi + 1..lines.len()).find(|&i| low(lines[i]).contains("checksig(") || low(lines[i]).contains("check_sig(")).unwrap();
    assert!(raw.ends_with('\n'), "example layout changed");
    let head = lines[..=hi].join("\n");
    let tail = lines[ci..].join("\n");
    vec![
        ("after a comment", format!("{head}  {cm} c{s}{tail}"), hi + 1, lines[hi].len() + format!("  {cm} c").len() + 1),
        ("after a statement", format!("{head}{s}{tail}"), hi + 1, lines[hi].len() + 1),
        ("at EOF", format!("{raw}{s}"), lines.len(), 1),
        ("as first char", format!("{s}{raw}"), 1, 1),
    ]
}

#[test]
fn x0008_separator_refused_by_parse_source() {
    for (rel, cm, _) in ENTRIES {
        let raw = read(rel);
        let file = rel.rsplit('/').next().unwrap();
        for s in SEPS {
            for (name, src, line, col) in shapes(&raw, cm, s) {
                let r = parse_source(&src, Some(file));
                assert!(r.contract.is_none(), "{file} U+{:04X} {name}: returned a contract", s as u32);
                assert_eq!(r.error_strings(), vec![msg(s as u32, line, col)], "{file} {name}");
            }
        }
        let ok = parse_source(&raw, Some(file));
        assert!(ok.contract.is_some() && ok.errors.is_empty(), "{file}: LF copy: {:?}", ok.error_strings());
    }
}

#[test]
fn x0008_position() {
    let cases: Vec<(Option<&str>, &str, String)> = vec![
        (Some("X.runar.sol"), "// é\u{2028}", msg(0x2028, 1, 6)),
        (Some("X.runar.py"), "a\nb\u{1F600}\u{c}", msg(0x0c, 2, 6)),
        (Some("X.runar.move"), "a\rb\u{85}", cr_msg(1, 2)),
        (Some("X.runar.move"), "a\u{85}b\r", msg(0x85, 1, 2)),
        (Some("X.runar.go"), "a\rb\u{2029}", msg(0x2029, 1, 4)),
        (Some("X.runar.py"), "a\rb\u{b}", msg(0x0b, 1, 4)),
        (None, "// c\u{2028}class X {}", msg(0x2028, 1, 5)),
        (Some("X.RUNAR.GO"), "\u{b}", msg(0x0b, 1, 1)),
    ];
    for (file, src, want) in cases {
        assert_eq!(parse_source(src, file).error_strings(), vec![want], "{file:?} {src:?}");
    }
}

#[test]
fn x0008_direct_entries_refuse() {
    for (rel, cm, parse) in ENTRIES {
        let raw = read(rel);
        let file = rel.rsplit('/').next().unwrap();
        for s in SEPS {
            let (_, src, line, col) = shapes(&raw, cm, s).remove(0);
            let r = parse(&src, Some(file));
            assert!(r.contract.is_none(), "{file} U+{:04X}: returned a contract", s as u32);
            assert_eq!(r.error_strings(), vec![msg(s as u32, line, col)], "{file}");
        }
        let ok = parse(&raw, Some(file));
        assert!(ok.contract.is_some() && ok.errors.is_empty(), "{file}: LF copy: {:?}", ok.error_strings());
    }
}
