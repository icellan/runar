//! F-0183 (CL-BUG-142) — the Rust tier's .runar.rs and .runar.move block
//! comments nest, as in rustc and the Move compiler.
//!
//! Pre-fix, both lexers ended a block comment at the first `*/`. A method
//! commented out around an inner comment (`/* x /* y */ <method> */`) was
//! lexed as live code and became a public spending entry point; with an
//! `assert!(true)` body it compiled to an always-true dispatch arm in every
//! tier. An unclosed `/*` was accepted silently.
//!
//! What this proves: the commented-out `debug` method is not in the parsed
//! method list on either surface (only `unlock` is), with no errors; boundary
//! shapes (`/*/`, `/**/`, a `/*` inside a line comment) lex as rustc does; an
//! unclosed comment is refused with "unterminated block comment" at the line
//! and 0-based column of the outermost `/*`.
//! What it does NOT prove: the emitted bytes and the other six tiers
//! (conformance/negatives/f0183-nested-block-comment-parity.test.ts pins
//! those against the control contract, fold ON and OFF).

use runar_compiler_rust::frontend::parser::parse_source;

const MSG: &str = "unterminated block comment";

const RS_HEAD: &str = "use runar::prelude::*;
#[runar::contract]
pub struct RsNest2 {
    #[readonly]
    pub pk: PubKey,
}
impl RsNest2 {
    pub fn unlock(&self, sig: &Sig) {
        assert!(check_sig(sig, self.pk));
    }
}
";

const RS_DEBUG: &str = "impl RsNest2 {
    pub fn debug(&self) {
        assert!(true);
    }
}
";

fn mv(inner: &str) -> String {
    format!(
        "module MvNest {{
    use runar::types::{{PubKey, Sig}};
    use runar::crypto::{{check_sig}};

    struct MvNest {{
        pk: PubKey,
    }}

    public fun unlock(contract: &MvNest, sig: Sig) {{
        assert!(check_sig(sig, contract.pk), 0);
    }}
{}}}
",
        inner
    )
}

const MV_DEBUG: &str = "    public fun debug(contract: &MvNest) {
        assert!(true, 0);
    }
";

fn methods(src: &str, file: &str) -> Vec<String> {
    let r = parse_source(src, Some(file));
    let errs: Vec<String> = r.errors.iter().map(|d| d.format_message()).collect();
    assert!(errs.is_empty(), "{}: unexpected errors {:?}", file, errs);
    r.contract.expect("no contract").methods.iter().map(|m| m.name.clone()).collect()
}

#[test]
fn f0183_nested_comment_hides_method() {
    let cases: Vec<(&str, String, &str)> = vec![
        ("rs probe", format!("{}/* disabled /* nested */\n{}// */\n", RS_HEAD, RS_DEBUG), "RsNest2.runar.rs"),
        ("rs three deep", format!("{}/* a /* b /* c */ d */\n{}*/\n", RS_HEAD, RS_DEBUG), "RsNest2.runar.rs"),
        ("rs doc comment", format!("{}/** doc /* inner */\n{}*/\n", RS_HEAD, RS_DEBUG), "RsNest2.runar.rs"),
        ("rs /*/ opens", format!("{}/* /*/ */\n{}*/\n", RS_HEAD, RS_DEBUG), "RsNest2.runar.rs"),
        ("rs /**/ closed", format!("/**/{}/***/\n", RS_HEAD), "RsNest2.runar.rs"),
        ("rs // in block", format!("{}/* // */\n", RS_HEAD), "RsNest2.runar.rs"),
        ("move probe", mv(&format!("    /* disabled /* nested */\n{}    // */\n", MV_DEBUG)), "MvNest.runar.move"),
        ("move /*/ opens", mv(&format!("    /* /*/ */\n{}    */\n", MV_DEBUG)), "MvNest.runar.move"),
    ];
    for (name, src, file) in cases {
        assert_eq!(methods(&src, file), vec!["unlock".to_string()], "{}", name);
    }
}

#[test]
fn f0183_line_comment_opener_is_not_a_comment() {
    let src = format!("{}// /* not an opener\n{}", RS_HEAD, RS_DEBUG);
    assert_eq!(methods(&src, "RsNest2.runar.rs"), vec!["unlock".to_string(), "debug".to_string()]);
}

#[test]
fn f0183_unterminated_block_comment_is_refused() {
    let in_body_rs = RS_HEAD.replacen("assert!(check_sig", "/* assert!(check_sig", 1);
    let in_body_mv = mv("").replacen("assert!(check_sig", "/* assert!(check_sig", 1);
    let cases: Vec<(&str, String, &str, &str)> = vec![
        ("rs plain", format!("{}/* tail", RS_HEAD), "RsNest2.runar.rs", "12:0"),
        ("rs one level open", format!("{}/* a /* b */\n", RS_HEAD), "RsNest2.runar.rs", "12:0"),
        ("rs lone opener", format!("{}/*", RS_HEAD), "RsNest2.runar.rs", "12:0"),
        ("rs in a body", in_body_rs, "RsNest2.runar.rs", "9:8"),
        ("move plain", format!("{}/* tail", mv("")), "MvNest.runar.move", "13:0"),
        ("move one level open", format!("{}/* a /* b */\n", mv("")), "MvNest.runar.move", "13:0"),
        ("move in a body", in_body_mv, "MvNest.runar.move", "10:8"),
    ];
    for (name, src, file, at) in cases {
        let r = parse_source(&src, Some(file));
        let errs: Vec<String> = r.errors.iter().map(|d| d.format_message()).collect();
        let want = format!("{}:{}: {}", file, at, MSG);
        assert!(errs.iter().any(|e| e.ends_with(&want)), "{}: want {:?}, got {:?}", name, want, errs);
    }
}
