//! F-0016 (CL-BUG-144, CX-BUG-059) — the Rust tier's .runar.go and
//! .runar.java surfaces refuse an unterminated `/*` comment and a block or
//! body that reaches end of file before its closing `}`.
//!
//! Pre-fix, both lexers scanned an unclosed `/*` to end of input and said
//! nothing, and the parsers took end of input where `}` is required. Together
//! that made ` /* note` after the hash160 assert of P2PKH compile to
//! `OP_HASH160 <pkh> OP_EQUAL` with the checkSig gone: anyone who knows the
//! public key could spend.
//!
//! The two defects are independent, so each is tested on its own:
//!   - lexer: an unclosed `/*` where every brace before it is balanced;
//!   - parser: a source cut off inside a body with no comment at all.
//!
//! What this proves: the Rust tier's hand-written .runar.go and .runar.java
//! parsers report "unterminated block comment" at the `/*` that opens it, and
//! report a missing `}` for a method block, struct body, class body, skipped
//! non-contract function and Java array initializer that end at EOF; closed
//! comments (including `/**/`, javadoc and one ending at the last byte) and
//! the unmodified example contracts are not refused.
//! What it does NOT prove: anything about the other six tiers (see
//! conformance/negatives N550/N551 and rejection-parity.test.ts; several of
//! them still accept an unclosed `/*` that follows the last `}`), the other
//! Rust surfaces (.sol/.move/.rs/.zig lexers have the same silent comment
//! scan but their parsers already require `}`; .ts is swc), or `(`/`[`
//! closers, which were already required.

use runar_compiler_rust::frontend::parser::parse_source;

const MSG: &str = "unterminated block comment";

fn read(rel: &str) -> String {
    let p = format!("{}/../../{}", env!("CARGO_MANIFEST_DIR"), rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {}", p, e))
}

fn errors(src: &str, file: &str) -> Vec<String> {
    parse_source(src, Some(file)).errors.iter().map(|d| d.format_message()).collect()
}

/// The comment diagnostic is reported, at the line and 1-based column of `/*`.
fn expect_comment_error(src: &str, file: &str, line: usize, column: usize) {
    let r = parse_source(src, Some(file));
    let all: Vec<String> = r.errors.iter().map(|d| d.format_message()).collect();
    let d = r.errors.iter().find(|d| d.message == MSG)
        .unwrap_or_else(|| panic!("{}: want {:?}, got {:?}", file, MSG, all));
    let got = d.loc.as_ref().map(|l| (l.line, l.column));
    assert_eq!(got, Some((line, column)), "{}: wrong location; all: {:?}", file, all);
}

/// A missing-`}` diagnostic is reported and no comment diagnostic is.
fn expect_missing_brace(src: &str, file: &str) {
    let all = errors(src, file);
    assert!(
        all.iter().any(|m| m.to_lowercase().contains("expected rbrace")),
        "{}: want a missing-`}}` diagnostic, got {:?}", file, all
    );
    assert!(!all.iter().any(|m| m.contains(MSG)), "{}: {:?}", file, all);
}

fn expect_clean(src: &str, file: &str) {
    let all = errors(src, file);
    assert!(all.is_empty(), "{}: refused but it is valid: {:?}", file, all);
}

const GO_FILE: &str = "examples/go/p2pkh/P2PKH.runar.go";
const GO_ASSERT: &str = "runar.Assert(runar.Hash160(pubKey) == c.PubKeyHash)\n";
const JAVA_FILE: &str = "examples/java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java";
const JAVA_ASSERT: &str = "assertThat(hash160(pubKey).equals(pubKeyHash));\n";

/// (line, 1-based column) of the first occurrence of `needle`.
fn pos_of(src: &str, needle: &str) -> (usize, usize) {
    let i = src.find(needle).unwrap_or_else(|| panic!("{:?} not found", needle));
    let before = &src[..i];
    (1 + before.matches('\n').count(), 1 + before.chars().rev().take_while(|&c| c != '\n').count())
}

/// The reviewer's attack: ` /* note` after the hash160 assert swallows the
/// checkSig assert and every closing brace after it.
#[test]
fn f016_p2pkh_checksig_swallowed_by_open_comment() {
    for (file, assert_line) in [(GO_FILE, GO_ASSERT), (JAVA_FILE, JAVA_ASSERT)] {
        let src = read(file);
        expect_clean(&src, file);
        let stmt = assert_line.trim_end();
        let open = src.replacen(assert_line, &format!("{} /* note\n", stmt), 1);
        assert_ne!(open, src, "{}: replacement did not apply", file);
        let (l, c) = pos_of(&open, "/* note");
        expect_comment_error(&open, file, l, c);
        // Control: the same comment, closed, is not refused.
        expect_clean(&src.replacen(assert_line, &format!("{} /* note */\n", stmt), 1), file);
    }
}

const GO_HEAD: &str = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype G struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n";
const GO_F: &str = "func (c *G) F(y runar.Bigint) {\n\trunar.Assert(y == c.K)\n}\n";
const JAVA_HEAD: &str = "package x;\n\nimport runar.lang.SmartContract;\nimport runar.lang.annotations.Public;\nimport runar.lang.annotations.Readonly;\nimport runar.lang.types.Bigint;\nimport static runar.lang.Builtins.assertThat;\n\nclass G extends SmartContract {\n    @Readonly Bigint k;\n\n    G(Bigint k) {\n        super(k);\n        this.k = k;\n    }\n\n";
const JAVA_F: &str = "    @Public\n    void f(Bigint y) {\n        assertThat(y.equals(this.k));\n    }\n";

/// Lexer defect alone: every brace before the `/*` is balanced, so only the
/// comment scan can refuse these.
#[test]
fn f016_unterminated_comment_with_balanced_braces() {
    // After the last `}`, and between two methods (the second is swallowed).
    let go = format!("{}{}", GO_HEAD, GO_F);
    expect_clean(&go, "G.runar.go");
    for tail in ["/* tail\n", "/* tail", "/*", "/*/", "/* tail *", "/* a\nb\n\n",
                 "/* off\nfunc (c *G) H(y runar.Bigint) {\n\trunar.Assert(y > 0)\n}\n"] {
        let src = format!("{}{}", go, tail);
        let (l, c) = pos_of(&src, "/*");
        expect_comment_error(&src, "G.runar.go", l, c);
    }
    let java = format!("{}{}}}\n", JAVA_HEAD, JAVA_F);
    expect_clean(&java, "G.runar.java");
    for tail in ["/* tail\n", "/* tail", "/*", "/*/", "/** doc *", "/* a\nb\n\n"] {
        let src = format!("{}{}", java, tail);
        let (l, c) = pos_of(&src, "/*");
        expect_comment_error(&src, "G.runar.java", l, c);
    }
}

/// Parser defect alone: no comment anywhere, the source just stops.
#[test]
fn f016_eof_in_place_of_closing_brace() {
    // .runar.go: method block, nested block, struct body, skipped function.
    expect_missing_brace(&format!("{}func (c *G) F(y runar.Bigint) {{\n\trunar.Assert(y == c.K)\n", GO_HEAD), "G.runar.go");
    expect_missing_brace(&format!("{}func (c *G) F(y runar.Bigint) {{\n\tif y > 0 {{\n\t\trunar.Assert(y == c.K)\n\t}}\n", GO_HEAD), "G.runar.go");
    expect_missing_brace("package contract\n\ntype G struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n", "G.runar.go");
    // A non-contract function whose `{` is never closed swallows F.
    expect_missing_brace(&format!("{}func helper() {{\n\tif true {{\n}}\n\n{}", GO_HEAD, GO_F), "G.runar.go");

    // .runar.java: method block, class body, array initializer.
    expect_missing_brace(&format!("{}    @Public\n    void f(Bigint y) {{\n        assertThat(y.equals(this.k));\n", JAVA_HEAD), "G.runar.java");
    expect_missing_brace(&format!("{}{}", JAVA_HEAD, JAVA_F), "G.runar.java");
    expect_missing_brace(&format!("{}    @Public\n    void f(Bigint y) {{\n        Bigint[] a = new Bigint[]{{ y, y", JAVA_HEAD), "G.runar.java");
}

/// Closed comments in every position stay accepted.
#[test]
fn f016_closed_comments_are_not_refused() {
    let go_body = "func (c *G) F(y runar.Bigint) {\n\t/**/ runar.Assert(y == c.K) /* a\n\t * b\n\t */\n}\n";
    expect_clean(&format!("/* head */\n{}{}/* last */", GO_HEAD, go_body), "G.runar.go");
    expect_clean(&format!("{}{}/**/", GO_HEAD, GO_F), "G.runar.go");
    let java_body = "    /** Doc.\n     * @param y the value\n     */\n    @Public\n    void f(Bigint y) {\n        /**/ assertThat(y.equals(this.k)); /* a */\n    }\n}\n";
    expect_clean(&format!("/* head */\n{}{}/* last */", JAVA_HEAD, java_body), "G.runar.java");
    expect_clean(&format!("{}{}}}\n/**/", JAVA_HEAD, JAVA_F), "G.runar.java");
}
