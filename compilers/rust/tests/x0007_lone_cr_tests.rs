//! X-0007 — a lone carriage return (`\r` not followed by `\n`) is refused on
//! the .runar.ts/.sol/.move/.rs/.zig/.rb/.java/.go surfaces by `parse_source`,
//! before any tokenizer runs (.runar.go since F-0263), with the diagnostic every tier shares. Line =
//! 1 + the LFs before the CR; column = 1 + the UTF-8 bytes since the last LF.
//!
//! What this proves: the guard fires for each of those eight surfaces (and for
//! no file name, which means .runar.ts), reports the first lone CR at the right
//! position, and stays silent on CRLF, on .runar.py (X-0006: a line
//! break there) and on an unknown extension.
//! The per-format entries (`parser::parse`, `parser_sol::parse_solidity`,
//! `parser_move::parse_move`, `parser_rustmacro::parse_rust_dsl`,
//! `parser_ruby::parse_ruby`, `parser_zig::parse_zig`, `parser_java::parse_java`,
//! `parser_gocontract::parse_go_contract`)
//! carry the same guard, as they carry the size guard (N-136): called directly
//! on each format's comment-CR P2PKH they refuse and return no contract.
//! What it does NOT prove: end-to-end compiles or the other tiers (see
//! conformance/negatives/x0007-lone-cr-parity.test.ts).

use runar_compiler_rust::frontend::parser::{parse_source, ParseResult};
use runar_compiler_rust::frontend::{parser, parser_gocontract, parser_java, parser_move, parser_ruby, parser_rustmacro, parser_sol, parser_zig};

fn msg(line: usize, col: usize) -> String {
    format!(
        "lone carriage return (\\r not followed by \\n) at line {line}, column {col} is not allowed in a source file; use \\n or \\r\\n line endings"
    )
}

const EXTS: [&str; 8] = [".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java", ".runar.go"];

#[test]
fn x0007_lone_cr_refused() {
    let mut cases: Vec<(Option<String>, String, usize, usize)> = vec![
        (Some("X.runar.sol".into()), "a\r\nbb\rc".into(), 2, 3),
        (Some("X.runar.move".into()), "// é\r".into(), 1, 6),
        (Some("X.runar.java".into()), "x\r\r\ny\r".into(), 1, 2),
        (None, "// c\rclass X {}".into(), 1, 5),
        (Some(String::new()), "// c\rclass X {}".into(), 1, 5),
        // F-0263: inside a backtick string too, where Go discards the CR.
        (Some("X.runar.go".into()), "package p\nvar x = `a\rb`".into(), 2, 11),
    ];
    for ext in EXTS {
        cases.push((Some(format!("X{ext}")), "\r".into(), 1, 1));
        cases.push((Some(format!("X{ext}")), "a // c\rb".into(), 1, 7));
        cases.push((Some(format!("X{}", ext.to_uppercase())), "a\rb".into(), 1, 2));
    }
    for (file, src, line, col) in cases {
        let got = parse_source(&src, file.as_deref()).error_strings();
        assert_eq!(got, vec![msg(line, col)], "{file:?} {src:?}");
    }
}

#[test]
fn x0007_guard_silent() {
    let mut cases: Vec<(String, String)> = vec![
        ("X.runar.py".into(), "a  # c\rb".into()),
        ("X.txt".into(), "\r".into()),
    ];
    for ext in EXTS {
        cases.push((format!("X{ext}"), "a\r\nb\r\n".into()));
    }
    for (file, src) in cases {
        for e in parse_source(&src, Some(&file)).error_strings() {
            assert!(!e.contains("lone carriage return"), "{file} {src:?}: guard fired: {e}");
        }
    }
}

#[test]
fn x0007_direct_entries_refuse() {
    let entries: [(&str, &str, fn(&str, Option<&str>) -> ParseResult); 8] = [
        ("ts/p2pkh/P2PKH.runar.ts", "//", parser::parse),
        ("sol/p2pkh/P2PKH.runar.sol", "//", parser_sol::parse_solidity),
        ("move/p2pkh/P2PKH.runar.move", "//", parser_move::parse_move),
        ("rust/p2pkh/P2PKH.runar.rs", "//", parser_rustmacro::parse_rust_dsl),
        ("zig/p2pkh/P2PKH.runar.zig", "//", parser_zig::parse_zig),
        ("ruby/p2pkh/P2PKH.runar.rb", "#", parser_ruby::parse_ruby),
        ("java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", parser_java::parse_java),
        ("go/p2pkh/P2PKH.runar.go", "//", parser_gocontract::parse_go_contract),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    for (rel, cm, parse) in entries {
        let raw = std::fs::read_to_string(root.join(rel)).unwrap();
        let lines: Vec<&str> = raw.split('\n').collect();
        let low = |l: &str| l.to_lowercase();
        let hi = lines.iter().position(|l| low(l).contains("hash160(") && (low(l).contains("assert") || low(l).contains("require"))).unwrap();
        let ci = (hi + 1..lines.len()).find(|&i| low(lines[i]).contains("checksig(") || low(lines[i]).contains("check_sig(")).unwrap();
        let src = format!("{}  {cm} c\r{}", lines[..=hi].join("\n"), lines[ci..].join("\n"));
        let want = msg(hi + 1, lines[hi].len() + format!("  {cm} c").len() + 1);
        let file = rel.rsplit('/').next().unwrap();
        let r = parse(&src, Some(file));
        assert!(r.contract.is_none(), "{file}: returned a contract");
        assert_eq!(r.error_strings(), vec![want], "{file}");
        let ok = parse(&raw, Some(file));
        assert!(ok.contract.is_some() && ok.errors.is_empty(), "{file}: LF copy: {:?}", ok.error_strings());
    }
}
