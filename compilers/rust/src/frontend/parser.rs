//! Pass 1: Parse
//!
//! Uses SWC to parse a TypeScript source file and extract the SmartContract
//! subclass into a Rúnar AST.

use num_bigint::BigInt;
use swc_common::comments::{Comments, SingleThreadedComments};
use swc_common::sync::Lrc;
use swc_common::{BytePos, FileName, SourceMap, SourceMapper, Spanned};
use swc_ecma_ast as swc;
use swc_ecma_ast::{
    Accessibility, AssignExpr, MethodKind, AssignOp, AssignTarget, CallExpr, Callee, Class,
    ClassMember, Decl, EsVersion, Expr, ExprOrSpread, ForStmt, IfStmt, Lit,
    MemberExpr as SwcMemberExpr, MemberProp, ModuleDecl, ModuleItem, Param, ParamOrTsParamProp,
    Pat, Prop, PropName, PropOrSpread, ReturnStmt, SimpleAssignTarget, Stmt, SuperProp,
    TsEntityName, TsKeywordTypeKind, TsLit, TsParamPropParam, TsType, UnaryExpr as SwcUnaryExpr,
    UpdateExpr, UpdateOp, VarDecl, VarDeclKind, VarDeclOrExpr,
};
use swc_ecma_parser::input::Tokens;
use swc_ecma_parser::unstable::{Token as SwcToken, TokenAndSpan};
use swc_ecma_parser::{lexer::Lexer, Parser, StringInput, Syntax, TsSyntax};

use super::ast::{
    BinaryOp, ContractNode, Expression, MethodNode, ParamNode, PrimitiveTypeName,
    PropertyNode, SourceLocation, Statement, TypeNode, UnaryOp, Visibility,
};
use super::diagnostic::{call_in_ignored_member_message, lex_error, method_without_body_message, unsupported_class_member_message, NON_IDENTIFIER_MEMBER_NAME, public_accessor_message, static_method_message, declared_return_type, unknown_return_type_message, Diagnostic, METHOD_NAMED_CONSTRUCTOR, OPTIONAL_CHAINING};
use super::int_literal::{invalid_integer_literal, parse_int_literal};
use super::sighash_directive::lost_directive_message;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Result of parsing a source file.
#[derive(Default)]
pub struct ParseResult {
    pub contract: Option<ContractNode>,
    pub errors: Vec<Diagnostic>,
    /// Non-`None` iff [`parse_source`]/[`parse`] rejected the input via the
    /// DoS-bound source-size guard. Callers wanting typed detection can
    /// inspect this field instead of string-matching the diagnostic
    /// message. BUG-008 follow-up.
    pub source_size_err: Option<super::input_limits::SourceSizeExceededError>,
}

impl ParseResult {
    /// Get error messages as plain strings (for backward compatibility).
    pub fn error_strings(&self) -> Vec<String> {
        self.errors.iter().map(|d| d.format_message()).collect()
    }
}

/// The tokens of a `.runar.ts` source, read with swc's lexer. On its own the
/// lexer reads the `}` that ends a template substitution as a brace and the
/// template text after it as code; the parser has it re-read that text as
/// template text, and so does this, so that a digit or a `?.` in template
/// text is not taken for code (swc_ecma_parser 0.149's lexer tracked template
/// context itself). A `/` is always read as division, as that lexer read it
/// here: the pre-scans have never told a regular expression apart.
fn ts_tokens(fm: &Lrc<swc_common::SourceFile>) -> Vec<TokenAndSpan> {
    let mut lexer = Lexer::new(
        Syntax::Typescript(TsSyntax { tsx: false, decorators: false, ..Default::default() }),
        EsVersion::Es2022,
        StringInput::from(&**fm),
        None,
    );
    let mut out: Vec<TokenAndSpan> = Vec::new();
    // One entry per open `{` or template substitution (`true`).
    let mut braces: Vec<bool> = Vec::new();
    loop {
        let mut t = lexer.next_token();
        match t.token {
            SwcToken::Eof => break,
            SwcToken::LBrace | SwcToken::DollarLBrace => braces.push(false),
            SwcToken::TemplateHead => braces.push(true),
            SwcToken::RBrace => {
                if braces.pop() == Some(true) {
                    t = lexer.rescan_template_token(t.span.lo, false);
                    if t.token == SwcToken::TemplateMiddle {
                        braces.push(true);
                    }
                }
            }
            _ => {}
        }
        out.push(t);
    }
    out
}

/// Parse a TypeScript source string and extract the Rúnar contract AST.
/// F-026 (the TS reference's reportInvalidNumericLiterals): scan the source
/// with swc's own lexer and validate every numeric literal token.
fn check_ts_numeric_literals(
    fm: &Lrc<swc_common::SourceFile>,
    source: &str,
    file: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let base = fm.start_pos.0;
    let bytes = source.as_bytes();
    let mut covered = 0usize;
    for t in ts_tokens(fm) {
        let start = (t.span.lo.0 - base) as usize;
        if start < covered || start >= bytes.len() {
            continue;
        }
        // swc turns some malformed numbers (`0xG`, `10i64`) into an error
        // token rather than a number: treat any token that starts a number
        // (a digit not glued to an identifier) the same way.
        let starts_number = matches!(t.token, SwcToken::Num | SwcToken::BigInt)
            || (matches!(t.token, SwcToken::Error)
                && bytes[start].is_ascii_digit()
                && (start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_' || bytes[start - 1] == b'$')));
        if !starts_number {
            continue;
        }
        let mut end = ((t.span.hi.0 - base) as usize).min(bytes.len());
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        covered = end;
        let text = &source[start..end];
        if parse_int_literal("ts", text).is_none() {
            let before = &source[..start];
            let line = 1 + before.matches('\n').count();
            let column = before.rsplit('\n').next().map(|s| s.chars().count()).unwrap_or(0);
            errors.push(lex_error(&invalid_integer_literal("ts", text), file, line, column));
        }
    }
}

/// N-121 (the TS reference's reportOptionalChaining): scan the source with
/// swc's own lexer and refuse the first `?.` -- a `?` token immediately
/// followed by a `.` token (swc lexes `?.5` as `?` then a number, so a `.`
/// token after `?` is always optional chaining) -- located at the `?`.
fn check_ts_optional_chaining(
    fm: &Lrc<swc_common::SourceFile>,
    source: &str,
    file: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let base = fm.start_pos.0;
    let mut question: Option<(u32, u32)> = None;
    for t in ts_tokens(fm) {
        if matches!(t.token, SwcToken::Dot) {
            if let Some((lo, hi)) = question {
                if hi == t.span.lo.0 {
                    let start = ((lo - base) as usize).min(source.len());
                    let before = &source[..start];
                    let line = 1 + before.matches('\n').count();
                    let column = before.rsplit('\n').next().map(|s| s.chars().count()).unwrap_or(0);
                    errors.push(lex_error(OPTIONAL_CHAINING, file, line, column));
                    return;
                }
            }
        }
        question = if matches!(t.token, SwcToken::QuestionMark) { Some((t.span.lo.0, t.span.hi.0)) } else { None };
    }
}

pub fn parse(source: &str, file_name: Option<&str>) -> ParseResult {
    // DoS-bound size guard. Reject oversized source BEFORE the tokenizer
    // touches the input. BUG-008 follow-up.
    if let Some(sse) = super::input_limits::assert_source_bytes_under_limit(source) {
        return ParseResult {
            contract: None,
            errors: vec![Diagnostic::error(sse.to_string(), None)],
            source_size_err: Some(sse),
        };
    }
    // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
    if let Some(r) = lone_cr_guard_result(source) {
        return r;
    }
    let file = file_name.unwrap_or("contract.ts");
    // F-213: everything that holds or walks the swc AST -- the swc parse, the
    // measure-(A) walk, the conversion, the drop of the swc AST -- runs on its
    // own stack segment (see ts_nesting.rs); measure (B) then runs on the
    // converted Rúnar AST.
    let result = super::input_limits::run_on_parse_stack(|| parse_ts_surface(source, file));
    super::input_limits::enforce_ast_nesting(result)
}

/// N-423: port of the TS reference's `firstNonAsciiOutsideLiterals`
/// (01-parse.ts) -- the byte offset of the first non-ASCII character outside a
/// comment or a string / template literal. `//` comments end at '\n', '\r',
/// U+2028 or U+2029; `/* */` at its close or end of file; '..' / ".." at the
/// matching quote or a '\n' / '\r'; templates at the matching backtick. A
/// backslash in a string or template skips the next character (or "\r\n").
fn first_non_ascii_outside_ts_literals(src: &str) -> Option<usize> {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        let c = b[i];
        if c == b'/' && i + 1 < n && b[i + 1] == b'/' {
            i += 2;
            while i < n
                && b[i] != b'\n'
                && b[i] != b'\r'
                && !b[i..].starts_with("\u{2028}".as_bytes())
                && !b[i..].starts_with("\u{2029}".as_bytes())
            {
                i += 1;
            }
        } else if c == b'/' && i + 1 < n && b[i + 1] == b'*' {
            i = match src[i + 2..].find("*/") {
                Some(end) => i + 2 + end + 2,
                None => n,
            };
        } else if c == b'\'' || c == b'"' || c == b'`' {
            i += 1;
            while i < n {
                let d = b[i];
                if d == c {
                    i += 1;
                    break;
                }
                if c != b'`' && (d == b'\n' || d == b'\r') {
                    break;
                }
                if d == b'\\' {
                    i += if b[i + 1..].starts_with(b"\r\n") { 3 } else { 2 };
                } else {
                    i += 1;
                }
            }
        } else if c >= 0x80 {
            return Some(i);
        } else {
            i += 1;
        }
    }
    None
}

/// The `.runar.ts` surface: swc parse (behind the F-213 token guard), measure
/// (A) over the swc AST, then conversion to the Rúnar AST.
fn parse_ts_surface(source: &str, file: &str) -> ParseResult {
    let mut errors: Vec<Diagnostic> = Vec::new();

    // N-423 (user decision R163): swc accepts ECMAScript's Unicode
    // identifiers and whitespace; Rúnar takes only ASCII outside comments and
    // string literals, as the TS reference's pre-scan does.
    if let Some(i) = first_non_ascii_outside_ts_literals(source) {
        let ch = source[i..].chars().next().unwrap_or('\u{fffd}');
        let line = 1 + source[..i].matches('\n').count();
        let start = source[..i].rfind(|c| c == '\n' || c == '\r').map_or(0, |p| p + 1);
        let col: usize = source[start..i].chars().map(char::len_utf16).sum();
        errors.push(lex_error(&format!("Unexpected character '{}'", ch), file, line, col));
        return ParseResult { contract: None, errors, source_size_err: None };
    }

    // Set up SWC parser. Collect comments so the author-facing directives
    // `/** @embedAlways */` (#109) and `/** @sighash <FLAGS> */` (#123) — which
    // SWC otherwise discards — can be recovered by member position.
    let cm: Lrc<SourceMap> = Lrc::new(SourceMap::default());
    let fm = cm.new_source_file(Lrc::new(FileName::Custom(file.to_string())), source.to_string());
    let comments = SingleThreadedComments::default();

    // F-026: every numeric literal, extended over the [0-9A-Za-z_]
    // characters glued to it, must be a TypeScript integer literal. `012`,
    // `10_`, `1.5` and `0b102` are refused with the shared diagnostic (swc
    // would otherwise read `1.5` as 1 and `012` as 10).
    check_ts_numeric_literals(&fm, source, file, &mut errors);

    // N-121: swc parses `this?.t` / `this?.m()` / `this.m?.()` as an OptChain
    // and the conversion refused it with a Debug dump and no location.
    // Optional chaining is disallowed; refuse it with the shared diagnostic.
    check_ts_optional_chaining(&fm, source, file, &mut errors);

    let lexer = Lexer::new(
        Syntax::Typescript(TsSyntax {
            tsx: false,
            decorators: false,
            ..Default::default()
        }),
        EsVersion::Es2022,
        StringInput::from(&*fm),
        Some(&comments),
    );
    // F-213 layer 1: the guard ends the token stream once the AST swc is
    // building gets too deep (or the parse stack runs low), so swc never
    // recurses, or builds a tree, past what this stack segment holds.
    let guarded = super::ts_nesting::GuardedTokens::new(lexer);
    let too_deep = guarded.tripped_flag();
    let mut parser = Parser::new_from(guarded);

    let parsed = parser.parse_module();
    if too_deep.get() {
        return super::input_limits::nesting_refusal(None);
    }
    let module = match parsed {
        Ok(m) => m,
        Err(e) => {
            errors.push(Diagnostic::error(format!("Parse error: {:?}", e), None));
            return ParseResult { contract: None, errors, source_size_err: None };
        }
    };

    // F-213 measure (A), over the whole module, before anything else walks it
    // (the TS reference's tsParseNestingViolation).
    if let Some(span) = super::ts_nesting::parse_nesting_violation(&module) {
        let at = cm.lookup_char_pos(span.lo);
        return super::input_limits::nesting_refusal(Some(SourceLocation {
            file: file.to_string(),
            line: at.line,
            column: at.col_display + 1,
        }));
    }

    // Collect any parser errors
    for e in parser.take_errors() {
        errors.push(Diagnostic::error(format!("Parse error: {:?}", e), None));
    }

    // Find the class that extends SmartContract, StatefulSmartContract, or
    // UnsafeSmartContract. N-062: a single pass over `module.body` IN SOURCE
    // ORDER, matching plain `class X extends ...`, `export class X extends
    // ...`, AND `export default class X extends ...` — mirrors the TS
    // reference, which calls `sourceFile.getClasses()` (document order,
    // export-agnostic) and keeps the last match. The previous two-pass
    // version (every non-exported class, then every exported class) silently
    // refused export-default contracts (no arm matched `ExportDefaultDecl`
    // at all) and could keep the wrong class whenever a plain class appeared
    // later in the file than an exported one, since the exported pass always
    // ran — and so always won the tie-break — last.
    let mut contract_class: Option<&Class> = None;
    let mut contract_ident: Option<String> = None;
    let mut detected_parent_class: &str = "SmartContract";

    for item in &module.body {
        let candidate: Option<(&Class, Option<String>)> = match item {
            ModuleItem::Stmt(Stmt::Decl(Decl::Class(class_decl))) => {
                Some((&class_decl.class, Some(class_decl.ident.sym.to_string())))
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDecl(export_decl)) => {
                if let Decl::Class(class_decl) = &export_decl.decl {
                    Some((&class_decl.class, Some(class_decl.ident.sym.to_string())))
                } else {
                    None
                }
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDefaultDecl(export_default)) => {
                if let swc::DefaultDecl::Class(class_expr) = &export_default.decl {
                    Some((
                        &class_expr.class,
                        class_expr.ident.as_ref().map(|i| i.sym.to_string()),
                    ))
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some((class, ident)) = candidate {
            if let Some(super_class) = &class.super_class {
                if let Some(base_name) = get_base_class_name(super_class) {
                    if contract_class.is_some() {
                        errors.push(Diagnostic::error(
                            "Only one SmartContract subclass is allowed per file", None,
                        ));
                    }
                    contract_class = Some(class);
                    contract_ident = ident;
                    detected_parent_class = base_name;
                }
            }
        }
    }

    let class = match contract_class {
        Some(c) => c,
        None => {
            errors.push(Diagnostic::error("No class extending SmartContract, StatefulSmartContract, or UnsafeSmartContract found", None));
            return ParseResult { contract: None, errors, source_size_err: None };
        }
    };

    // TS reference: `contractClass.getName() ?? 'UnnamedContract'` (an
    // anonymous `export default class extends ... { }` has no ident).
    let contract_name = contract_ident.unwrap_or_else(|| "UnnamedContract".to_string());

    // Extract properties
    let properties = parse_properties(class, file, &mut errors, &comments, &cm);

    // Extract constructor
    let constructor_node = parse_constructor(class, file, &mut errors, &cm);

    // Extract methods
    let methods = parse_methods(class, file, &mut errors, &comments, &cm);

    report_dropped_members(class, file, &mut errors, &cm);

    // N-199 (R75): a directive in the class body that no member reads.
    report_lost_directives(class, source, fm.start_pos, &comments, file, &mut errors);

    let contract = ContractNode {
        name: contract_name,
        parent_class: detected_parent_class.to_string(),
        properties,
        constructor: constructor_node,
        methods,
        source_file: file.to_string(),
    };

    ParseResult { contract: Some(contract), errors, source_size_err: None }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn get_base_class_name(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Ident(ident) => {
            let name = ident.sym.as_ref();
            if name == "SmartContract"
                || name == "StatefulSmartContract"
                || name == "UnsafeSmartContract"
            {
                Some(name)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn loc(file: &str, line: usize, column: usize) -> SourceLocation {
    SourceLocation {
        file: file.to_string(),
        line,
        column,
    }
}

fn default_loc(file: &str) -> SourceLocation {
    loc(file, 1, 0)
}

/// F-341: the real (line, column) of a byte position via SWC's source map,
/// in the same convention F-337 established for statements — 1-based line,
/// 1-based column in the parser's internal AST (`codegen/emit.rs` converts
/// to the source map's 0-based column at emission time).
fn real_loc(cm: &SourceMap, file: &str, lo: BytePos) -> SourceLocation {
    let at = cm.lookup_char_pos(lo);
    loc(file, at.line, at.col.0 + 1)
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

fn parse_properties(
    class: &Class,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    comments: &SingleThreadedComments,
    cm: &SourceMap,
) -> Vec<PropertyNode> {
    let mut result = Vec::new();

    for member in &class.body {
        if let ClassMember::ClassProp(prop) = member {
            let name = match &prop.key {
                PropName::Ident(ident) => ident.sym.to_string(),
                _ => {
                    // F-0176: one sentence for a quoted, numeric or computed
                    // property name, shared by all seven tiers.
                    errors.push(Diagnostic::error(
                        NON_IDENTIFIER_MEMBER_NAME,
                        Some(real_loc(cm, file, prop.span().lo)),
                    ));
                    continue;
                }
            };

            let readonly = prop.readonly;

            let prop_type = if let Some(ref ann) = prop.type_ann {
                parse_type_node(&ann.type_ann, file, errors)
            } else {
                errors.push(Diagnostic::error(format!(
                    "Property '{}' must have an explicit type annotation",
                    name
                ), None));
                TypeNode::Custom("unknown".to_string())
            };

            // Parse initializer if present (SWC ClassProp.value)
            let initializer = prop.value.as_ref().map(|v| parse_expression(v, file, errors, cm));

            // F-0176: a `static` property is not a contract property (it lives
            // on the class; `this.x` does not read it). Dropped after its type
            // and initializer are checked, as the TS reference does.
            if prop.is_static {
                continue;
            }

            // Issue #109: a `/** @embedAlways */` (or `// @embedAlways`)
            // directive immediately preceding the field opts it out of DCE.
            let embed_always = leading_comment_text(comments, prop.span().lo)
                .map(|t| directive_present(&t, "@embedAlways"))
                .unwrap_or(false);

            result.push(PropertyNode {
                name,
                prop_type,
                readonly,
                initializer,
                embed_always,
                source_location: real_loc(cm, file, prop.span().lo),
                synthetic_array_chain: None,
            });
        }
    }

    result
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

fn parse_constructor(
    class: &Class,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> MethodNode {
    for member in &class.body {
        if let ClassMember::Constructor(ctor) = member {
            let params = parse_constructor_params(&ctor.params, file, errors);
            let body = if let Some(ref block) = ctor.body {
                parse_block_stmts(&block.stmts, file, errors, cm)
            } else {
                Vec::new()
            };

            return MethodNode {
                return_type: None,
                name: "constructor".to_string(),
                params,
                body,
                visibility: Visibility::Public,
                sighash_type: None,
                binding_variant: None,
                source_location: real_loc(cm, file, ctor.span().lo),
            };
        }
    }

    errors.push(Diagnostic::error("Contract must have a constructor", None));
    MethodNode {
        return_type: None,
        name: "constructor".to_string(),
        params: Vec::new(),
        body: Vec::new(),
        visibility: Visibility::Public,
        sighash_type: None,
        binding_variant: None,
        source_location: default_loc(file),
    }
}

fn parse_constructor_params(
    params: &[ParamOrTsParamProp],
    file: &str,
    errors: &mut Vec<Diagnostic>,
) -> Vec<ParamNode> {
    let mut result = Vec::new();

    for param in params {
        match param {
            ParamOrTsParamProp::Param(p) => {
                if let Some(ast_param) = parse_param_pat(&p.pat, file, errors) {
                    result.push(ast_param);
                }
            }
            ParamOrTsParamProp::TsParamProp(ts_param) => {
                // F-0108: a constructor parameter property (`public x: T`,
                // `readonly x: T`, ...) was accepted with its modifier
                // skipped. Refuse it like every other tier.
                let param_name = match &ts_param.param {
                    TsParamPropParam::Ident(ident) => ident.id.sym.to_string(),
                    TsParamPropParam::Assign(_) => "<pattern>".to_string(),
                };
                errors.push(Diagnostic::error(format!(
                    "Parameter '{}': parameter modifiers (public/private/protected/readonly/override) are not supported in Rúnar contracts; declare the property and assign it in the constructor",
                    param_name
                ), None));
                match &ts_param.param {
                    TsParamPropParam::Ident(ident) => {
                        let name = ident.id.sym.to_string();
                        if ident.id.optional {
                            errors.push(Diagnostic::error(format!(
                                "Parameter '{}': optional parameters ('?') are not supported in Rúnar contracts",
                                name
                            ), None));
                        }
                        let param_type = if let Some(ref ann) = ident.type_ann {
                            parse_type_node(&ann.type_ann, file, errors)
                        } else {
                            errors.push(Diagnostic::error(format!(
                                "Parameter '{}' must have an explicit type annotation",
                                name
                            ), None));
                            TypeNode::Custom("unknown".to_string())
                        };
                        result.push(ParamNode { name, param_type });
                    }
                    TsParamPropParam::Assign(_) => {
                        errors.push(Diagnostic::error("Default parameter values are not supported", None));
                    }
                }
            }
        }
    }

    result
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

fn parse_methods(
    class: &Class,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    comments: &SingleThreadedComments,
    cm: &SourceMap,
) -> Vec<MethodNode> {
    let mut result = Vec::new();

    for member in &class.body {
        if let ClassMember::Method(method) = member {
            // F-0255: a get/set accessor is not a contract method (the TS
            // reference's getMethods() returns none). It used to become a
            // method here: `public get x() { ... }` a spending entry point. It
            // is ignored, and refused when `public`: its author means a
            // spending path, which would silently not exist.
            if method.kind != MethodKind::Method {
                if method.accessibility == Some(Accessibility::Public) {
                    let name = match &method.key {
                        PropName::Ident(ident) => ident.sym.to_string(),
                        _ => "<computed>".to_string(),
                    };
                    errors.push(Diagnostic::error(
                        public_accessor_message(&name),
                        Some(real_loc(cm, file, method.span().lo)),
                    ));
                }
                continue;
            }
            let name = match &method.key {
                PropName::Ident(ident) => ident.sym.to_string(),
                _ => {
                    errors.push(Diagnostic::error(NON_IDENTIFIER_MEMBER_NAME, Some(real_loc(cm, file, method.span().lo))));
                    continue;
                }
            };

            // N-050: a static method is not a contract method; `public static`
            // used to get a dispatch selector (an unsigned spend path).
            if method.is_static {
                errors.push(Diagnostic::error(
                    static_method_message(&name),
                    Some(real_loc(cm, file, method.span().lo)),
                ));
            }

            // F-0108: swc_ecma_ast 31 parses a leading `this:` parameter into
            // `Function.this_param`, not `params`, so the `Pat::Ident` check in
            // parse_param_pat no longer sees it on a method.
            if method.function.this_param.is_some() {
                errors.push(Diagnostic::error(
                    "'this' parameter is not supported in Rúnar contracts",
                    None,
                ));
            }

            let params = parse_method_params(&method.function.params, file, errors);

            // N-331: an unknown name is refused here. D12 FE-F4: the declared
            // type is kept on the method so the type checker can enforce it.
            let mut return_type = None;
            if let Some(ref ann) = method.function.return_type {
                let ret = parse_type_node(&ann.type_ann, file, errors);
                if let Some(msg) = unknown_return_type_message(&ret, &name, method.accessibility == Some(Accessibility::Public)) {
                    errors.push(Diagnostic::error(msg, Some(real_loc(cm, file, method.span().lo))));
                }
                return_type = declared_return_type(&ret);
            }

            let visibility = if method.accessibility == Some(Accessibility::Public) {
                Visibility::Public
            } else {
                Visibility::Private
            };

            let body = if let Some(ref block) = method.function.body {
                parse_block_stmts(&block.stmts, file, errors, cm)
            } else {
                Vec::new()
            };

            // Issue #123: `/** @sighash <FLAGS> */` directive → per-method type.
            let sighash_type =
                parse_sighash_on_method(comments, method.span().lo, &name, &visibility, file, errors, cm);
            // `/** @bindingVariant <lowS|all> */` → per-method binding construction (ports #170).
            let binding_variant =
                parse_binding_variant_on_method(comments, method.span().lo, &name, &visibility, file, errors, cm);

            result.push(MethodNode {
                return_type,
                name,
                params,
                body,
                visibility,
                sighash_type,
                binding_variant,
                source_location: real_loc(cm, file, method.span().lo),
            });
        }
    }

    result
}

/// Whether an ignored get/set accessor holds no check: only the node kinds listed
/// here and in the two functions below, none of which calls anything or throws.
/// Any other kind may hold one. Types do not run and are not read.
fn is_check_free_accessor(f: &swc::Function) -> bool {
    f.params.iter().all(|p| p.decorators.is_empty() && matches!(p.pat, Pat::Ident(_)))
        && f.body.as_ref().is_none_or(|b| b.stmts.iter().all(is_check_free_stmt))
}

fn is_check_free_vars(v: &VarDecl) -> bool {
    v.decls.iter().all(|d| matches!(d.name, Pat::Ident(_)) && d.init.as_ref().is_none_or(|e| is_check_free(e)))
}

fn is_check_free_stmt(s: &Stmt) -> bool {
    match s {
        Stmt::Empty(_) => true,
        Stmt::Block(b) => b.stmts.iter().all(is_check_free_stmt),
        Stmt::Expr(e) => is_check_free(&e.expr),
        Stmt::Return(r) => r.arg.as_ref().is_none_or(|e| is_check_free(e)),
        Stmt::Decl(Decl::Var(v)) => is_check_free_vars(v),
        Stmt::If(i) => {
            is_check_free(&i.test) && is_check_free_stmt(&i.cons) && i.alt.as_ref().is_none_or(|a| is_check_free_stmt(a))
        }
        Stmt::For(f) => {
            (match &f.init {
                None => true,
                Some(VarDeclOrExpr::VarDecl(v)) => is_check_free_vars(v),
                Some(VarDeclOrExpr::Expr(e)) => is_check_free(e),
            }) && f.test.as_ref().is_none_or(|e| is_check_free(e))
                && f.update.as_ref().is_none_or(|e| is_check_free(e))
                && is_check_free_stmt(&f.body)
        }
        _ => false,
    }
}

fn is_check_free(e: &Expr) -> bool {
    let member = |m: &SwcMemberExpr| {
        is_check_free(&m.obj)
            && match &m.prop {
                MemberProp::Computed(c) => is_check_free(&c.expr),
                _ => true,
            }
    };
    match e {
        Expr::This(_) | Expr::Ident(_) => true,
        Expr::Lit(l) => !matches!(l, Lit::Regex(_) | Lit::JSXText(_)),
        Expr::Paren(p) => is_check_free(&p.expr),
        Expr::Unary(u) => is_check_free(&u.arg),
        Expr::Update(u) => is_check_free(&u.arg),
        Expr::Bin(b) => is_check_free(&b.left) && is_check_free(&b.right),
        Expr::Cond(c) => is_check_free(&c.test) && is_check_free(&c.cons) && is_check_free(&c.alt),
        Expr::Member(m) => member(m),
        Expr::Assign(a) => {
            is_check_free(&a.right)
                && match &a.left {
                    AssignTarget::Simple(SimpleAssignTarget::Ident(_)) => true,
                    AssignTarget::Simple(SimpleAssignTarget::Member(m)) => member(m),
                    _ => false,
                }
        }
        Expr::Array(a) => a.elems.iter().flatten().all(|el| is_check_free(&el.expr)),
        Expr::Object(o) => o.props.iter().all(|p| match p {
            PropOrSpread::Prop(p) => match &**p {
                Prop::Shorthand(_) => true,
                Prop::KeyValue(kv) => !matches!(kv.key, PropName::Computed(_)) && is_check_free(&kv.value),
                _ => false,
            },
            PropOrSpread::Spread(_) => false,
        }),
        Expr::Tpl(t) => t.exprs.iter().all(|e| is_check_free(e)),
        Expr::TsAs(t) => is_check_free(&t.expr),
        Expr::TsNonNull(t) => is_check_free(&t.expr),
        _ => false,
    }
}

/// Refuse every class member that `parse_properties`, `parse_constructor` and
/// `parse_methods` leave out and that could hold a check or state.
/// `#super(n) { assert(n > 5n); }` with a bare super(x) compiled without the
/// assert. The match has no `_` arm, so a new swc member kind does not compile.
fn report_dropped_members(
    class: &Class,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) {
    for member in &class.body {
        let message = match member {
            ClassMember::Constructor(_) | ClassMember::Empty(_) => continue,
            ClassMember::PrivateMethod(_) | ClassMember::PrivateProp(_) => NON_IDENTIFIER_MEMBER_NAME.to_string(),
            ClassMember::StaticBlock(_) => unsupported_class_member_message("static initializer block"),
            ClassMember::TsIndexSignature(_) => unsupported_class_member_message("index signature"),
            ClassMember::AutoAccessor(_) => unsupported_class_member_message("accessor field"),
            ClassMember::ClassProp(p) => match (&p.key, &p.value) {
                (PropName::Ident(name), Some(v)) if p.is_static && !is_check_free(v) => {
                    call_in_ignored_member_message(&format!("static property '{}'", name.sym))
                }
                _ => continue,
            },
            ClassMember::Method(m) => match &m.key {
                PropName::Ident(name) if m.kind == MethodKind::Method => {
                    if m.function.body.is_some() {
                        continue;
                    }
                    method_without_body_message(&name.sym)
                }
                _ if m.kind == MethodKind::Method || m.accessibility == Some(Accessibility::Public) => continue,
                PropName::Ident(name) if !is_check_free_accessor(&m.function) => {
                    call_in_ignored_member_message(&format!("accessor '{}'", name.sym))
                }
                PropName::Ident(_) => continue,
                _ => NON_IDENTIFIER_MEMBER_NAME.to_string(),
            },
        };
        errors.push(Diagnostic::error(message, Some(real_loc(cm, file, member.span().lo))));
    }
}

// ---------------------------------------------------------------------------
// Author-facing comment directives (#109 @embedAlways, #123 @sighash)
// ---------------------------------------------------------------------------

/// Concatenated text of the leading comments attached to `pos` (the `.lo` of a
/// class member), or `None` when the member has no leading comment. SWC keys
/// leading comments by the byte position of the token that follows them, so a
/// JSDoc block / line comment immediately preceding a field or method surfaces
/// here. Both JSDoc blocks and ordinary `//` / `/* */` trivia are collected.
fn leading_comment_text(comments: &SingleThreadedComments, pos: BytePos) -> Option<String> {
    let list = comments.get_leading(pos)?;
    if list.is_empty() {
        return None;
    }
    Some(
        list.iter()
            .map(|c| c.text.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Byte spans (relative to the source text) of the leading comments SWC
/// attaches at `pos` — exactly the comments `leading_comment_text` reads.
fn leading_comment_spans(comments: &SingleThreadedComments, pos: BytePos, start: BytePos) -> Vec<(usize, usize)> {
    comments
        .get_leading(pos)
        .unwrap_or_default()
        .iter()
        .map(|c| ((c.span.lo.0 - start.0) as usize, (c.span.hi.0 - start.0) as usize))
        .collect()
}

/// N-199 (user decision R75): refuse a `@sighash` / `@embedAlways` marker
/// inside the contract class body that is not in the leading comments of a
/// member of the kind that reads it (`@sighash` of a method, `@embedAlways` of
/// a property). SWC, like ts-morph, never attaches a comment that shares a
/// line with the preceding token, so such a directive used to be dropped
/// silently. Markers match like the non-TS guard (`@sighash` anywhere,
/// `@embedAlways` word-bounded); text outside the class braces is prose and is
/// not scanned. Mirrors `reportLostDirectives` in the TS reference.
fn report_lost_directives(
    class: &Class,
    source: &str,
    start: BytePos,
    comments: &SingleThreadedComments,
    file: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let bytes = source.as_bytes();
    let rel = |p: BytePos| (p.0 - start.0) as usize;
    // The body's `{`: the first one after the heritage clauses, skipping comments.
    let mut i = rel(class.span.lo);
    if let Some(sc) = &class.super_class {
        i = i.max(rel(sc.span().hi));
    }
    if let Some(tp) = &class.super_type_params {
        i = i.max(rel(tp.span.hi));
    }
    for imp in &class.implements {
        i = i.max(rel(imp.span.hi));
    }
    while i < bytes.len() && bytes[i] != b'{' {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = source[i + 2..].find("*/").map(|k| i + 2 + k + 2).unwrap_or(bytes.len());
        } else {
            i += 1;
        }
    }
    let body_start = i + 1;
    let body_end = rel(class.span.hi).saturating_sub(1);
    if body_start >= body_end || body_end > bytes.len() {
        return;
    }

    let mut method_spans = Vec::new();
    let mut prop_spans = Vec::new();
    for member in &class.body {
        match member {
            // F-0255: an accessor is not a method; a directive on it is lost.
            ClassMember::Method(m) if m.kind == MethodKind::Method => method_spans.extend(leading_comment_spans(comments, m.span().lo, start)),
            ClassMember::ClassProp(p) => prop_spans.extend(leading_comment_spans(comments, p.span().lo, start)),
            _ => {}
        }
    }

    let body = &source[body_start..body_end];
    let mut lost: Vec<(usize, &str)> = Vec::new();
    for (marker, spans, bounded) in [
        ("@sighash", &method_spans, false),
        ("@bindingVariant", &method_spans, false),
        ("@embedAlways", &prop_spans, true),
    ] {
        let mut from = 0;
        while let Some(k) = body[from..].find(marker) {
            let at = body_start + from + k;
            from += k + 1;
            if bounded {
                let after = at + marker.len();
                if after < bytes.len() && (bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_') {
                    continue;
                }
            }
            if !spans.iter().any(|&(s, e)| s <= at && at < e) {
                lost.push((at, marker));
            }
        }
    }
    lost.sort_by_key(|&(at, _)| at);
    for (at, marker) in lost {
        let line = source[..at].matches('\n').count() + 1;
        let col = at - source[..at].rfind('\n').map(|n| n + 1).unwrap_or(0);
        errors.push(lex_error(&lost_directive_message(marker), file, line, col));
    }
}

/// True when `marker` (e.g. `@embedAlways`) appears in `text` followed by a
/// word boundary — mirroring the TS reference's `/@embedAlways\b/` scan. NOT
/// used for the non-TS `@sighash` guard, which matches any occurrence of
/// `@sighash`, glued or not (N-244; see `unsupported_directive_error`).
fn directive_present(text: &str, marker: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(pos) = text[start..].find(marker) {
        let after = start + pos + marker.len();
        let boundary =
            after >= bytes.len() || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if boundary {
            return true;
        }
        start += pos + 1;
    }
    false
}

/// One non-TS surface: its extension, the human-readable surface name for the
/// diagnostic, its format doc, the native spelling of each directive on it
/// (N-093), and its parser. `.runar.ts` is intentionally absent: the default
/// branch implements the comment directives. Mirrors the TS reference
/// (01-parse.ts `NON_TS_SURFACES`).
struct NonTsSurface {
    ext: &'static str,
    name: &'static str,
    doc: &'static str,
    sighash_spelling: &'static str,
    embed_spelling: &'static str,
    parse: fn(&str, Option<&str>) -> ParseResult,
}

const NON_TS_SURFACES: &[NonTsSurface] = &[
    NonTsSurface { ext: ".runar.sol", name: "Solidity", doc: "solidity", sighash_spelling: "the function modifier sighash(<FLAGS>)", embed_spelling: "the property modifier embedAlways", parse: super::parser_sol::parse_solidity },
    NonTsSurface { ext: ".runar.move", name: "Move", doc: "move", sighash_spelling: "the attribute #[sighash(<FLAGS>)]", embed_spelling: "the attribute #[embed_always]", parse: super::parser_move::parse_move },
    NonTsSurface { ext: ".runar.rs", name: "Rust", doc: "rust", sighash_spelling: "the attribute #[sighash(<FLAGS>)]", embed_spelling: "the attribute #[embed_always]", parse: super::parser_rustmacro::parse_rust_dsl },
    NonTsSurface { ext: ".runar.py", name: "Python", doc: "python", sighash_spelling: "@public(sighash=\"<FLAGS>\")", embed_spelling: "the wrapper type EmbedAlways[T]", parse: super::parser_python::parse_python },
    NonTsSurface { ext: ".runar.go", name: "Go DSL", doc: "go", sighash_spelling: "the directive //runar:sighash <FLAGS>", embed_spelling: "the struct tag option runar:\"readonly,embedAlways\"", parse: super::parser_gocontract::parse_go_contract },
    NonTsSurface { ext: ".runar.rb", name: "Ruby", doc: "ruby", sighash_spelling: "runar_sighash '<FLAGS>'", embed_spelling: "the prop option embed_always: true", parse: super::parser_ruby::parse_ruby },
    NonTsSurface { ext: ".runar.zig", name: "Zig", doc: "zig", sighash_spelling: "the return type runar.Sighash(\"<FLAGS>\")", embed_spelling: "the type function runar.EmbedAlways(T)", parse: super::parser_zig::parse_zig },
    NonTsSurface { ext: ".runar.java", name: "Java", doc: "java", sighash_spelling: "the annotation @Sighash(\"<FLAGS>\")", embed_spelling: "the annotation @EmbedAlways", parse: super::parser_java::parse_java },
];

/// Fail-closed guard for author-facing COMMENT directives on non-TS surfaces.
/// `@sighash` (#123, per-method sighash type) and `@embedAlways` (#109,
/// readonly-field DCE opt-out) are read from comments only by the TypeScript
/// (.runar.ts) parser, which reads leading trivia. The eight non-TS surfaces
/// spell both directives natively instead (N-093, user decision R38: a
/// modifier mirroring each surface's readonly idiom — see `NON_TS_SURFACES`),
/// and their parsers ignore comments, so a comment directive there would be
/// silently dropped and change signing / DCE semantics — reject rather than
/// miscompile, and name the native spelling to use. None of the native
/// spellings contains either marker, so this guard never trips on them.
/// `@embedAlways` is word-boundary matched (via `directive_present`) so an
/// identifier like `sighashType` does not trip it; `@sighash` is a plain
/// substring match (N-244): N-039 made every occurrence of the marker a
/// directive, so a glued `@sighashSINGLE|FORKID` is refused too, with the
/// message every tier shares. Returns a diagnostic message, or `None` when the
/// source is clean.
fn unsupported_directive_error(source: &str, s: &NonTsSurface) -> Option<String> {
    if source.contains("@sighash") {
        return Some(format!(
            "@sighash directive (issue #123) is not supported as a comment by the {} surface parser; write it as {} (see docs/formats/{}.md)",
            s.name, s.sighash_spelling, s.doc
        ));
    }
    if directive_present(source, "@embedAlways") {
        return Some(format!(
            "@embedAlways directive (issue #109) is not supported as a comment by the {} surface parser; write it as {} (see docs/formats/{}.md)",
            s.name, s.embed_spelling, s.doc
        ));
    }
    // `@bindingVariant` (ports #170) has no native spelling on any non-TS
    // surface: every occurrence of the marker is refused.
    if source.contains(super::binding_variant_directive::BINDING_VARIANT_MARKER) {
        return Some(super::binding_variant_directive::binding_variant_unsupported_message(s.name));
    }
    None
}

/// X-0007: the surfaces on which a lone carriage return (`\r` not followed by
/// `\n`) is refused. Most of their tokenizers ended a `//` / `#` comment at
/// `\n` only, so a lone CR after a comment hid the next statement (a
/// `checkSig` assert vanished from the script) while an editor showed it on
/// its own line; the seven tiers disagreed per format. On `.runar.go` three
/// tiers compiled the text behind the comment, a public method included; a lone
/// CR inside a backtick raw literal, which Go discards, is refused there too
/// (F-0263, user decision). `.runar.py` is absent (X-0006: a line break there).
/// Same list and message in all seven tiers (TS reference: 01-parse.ts
/// `LONE_CR_SURFACES`).
const LONE_CR_SURFACES: [&str; 8] = [".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java", ".runar.go"];

/// X-0008: the surfaces on which a lone CR is allowed but the separators are
/// not.
const LONE_CR_EXEMPT_SURFACES: [&str; 1] = [".runar.py"];

/// The shared diagnostic for the first lone CR (X-0007) or line separator
/// (X-0008, see [`line_break_guard_message`]) in `source`, or `None`.
pub fn lone_carriage_return_message(source: &str) -> Option<String> {
    line_break_guard_message(source, false)
}

/// One scan for the first refused character: a lone CR (`\r` not followed by
/// `\n`; skipped when `lone_cr_allowed`, i.e. on .runar.py) or
/// one of VT, FF, NEL (C2 85), U+2028 (E2 80 A8), U+2029 (E2 80 A9). Editors
/// may render these as line breaks while the surface tokenizers do not, which
/// hid a statement after a comment (X-0007, X-0008). Line is 1 + the number of
/// `\n` before it; column is 1 + the bytes between the last `\n` and it.
pub fn line_break_guard_message(source: &str, lone_cr_allowed: bool) -> Option<String> {
    let b = source.as_bytes();
    let n = b.len();
    let mut hit: Option<(usize, Option<u32>)> = None;
    for i in 0..n {
        let found = match b[i] {
            b'\r' if !lone_cr_allowed && b.get(i + 1) != Some(&b'\n') => Some(None),
            0x0b | 0x0c => Some(Some(b[i] as u32)),
            0xc2 if b.get(i + 1) == Some(&0x85) => Some(Some(0x85)),
            0xe2 if b.get(i + 1) == Some(&0x80) && matches!(b.get(i + 2), Some(0xa8) | Some(0xa9)) => {
                Some(Some(0x2000 + b[i + 2] as u32 - 0xa8 + 0x28))
            }
            _ => None,
        };
        if let Some(cp) = found {
            hit = Some((i, cp));
            break;
        }
    }
    let (i, cp) = hit?;
    let line = 1 + b[..i].iter().filter(|&&c| c == b'\n').count();
    let col = i - b[..i].iter().rposition(|&c| c == b'\n').map_or(0, |p| p + 1) + 1;
    Some(match cp {
        None => format!(
            "lone carriage return (\\r not followed by \\n) at line {line}, column {col} is not allowed in a source file; use \\n or \\r\\n line endings"
        ),
        Some(cp) => format!("line separator U+{cp:04X} at line {line}, column {col} is not allowed in a source file"),
    })
}

/// X-0008 refusal for `parser_python::parse_python`: the separators only, a
/// lone CR stays allowed there.
pub(crate) fn separator_guard_result(source: &str) -> Option<ParseResult> {
    line_break_guard_message(source, true).map(directive_guard_result)
}

/// X-0007 refusal for the exported per-format parse functions of the
/// `LONE_CR_SURFACES` (`parse`, `parser_sol::parse_solidity`,
/// `parser_move::parse_move`, `parser_rustmacro::parse_rust_dsl`,
/// `parser_ruby::parse_ruby`, `parser_zig::parse_zig`,
/// `parser_java::parse_java`, `parser_gocontract::parse_go_contract`), which `parse_source` also guards: like the size
/// guard (N-136), a direct call must not get around it.
pub(crate) fn lone_cr_guard_result(source: &str) -> Option<ParseResult> {
    lone_carriage_return_message(source).map(directive_guard_result)
}

/// Build a fail-closed [`ParseResult`] carrying a single directive-guard error.
fn directive_guard_result(msg: String) -> ParseResult {
    ParseResult {
        contract: None,
        errors: vec![Diagnostic::error(msg, None)],
        ..Default::default()
    }
}

/// Detect + parse a `/** @sighash <FLAGS> */` directive on a method by its
/// leading comment. Returns the numeric sighash type, or `None` when absent.
/// Pushes an error for a malformed flag list or a directive on a non-public
/// method (only public methods are spending entry points). Mirrors the TS
/// reference `parseSighashOnMethod`.
/// Detect + parse a `@bindingVariant` directive on a method, with the same
/// fail-closed rules as `parse_sighash_on_method`. `None` when no directive is
/// present. Mirrors the TS reference parseBindingVariantOnMethod.
fn parse_binding_variant_on_method(
    comments: &SingleThreadedComments,
    pos: BytePos,
    name: &str,
    visibility: &Visibility,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Option<String> {
    let text = leading_comment_text(comments, pos)?;
    let result = super::binding_variant_directive::extract_binding_variant_directive(&text)?;
    if *visibility != Visibility::Public {
        errors.push(Diagnostic::error(
            format!(
                "@bindingVariant directive on non-public method '{}' has no effect — only public methods are spending entry points",
                name
            ),
            Some(real_loc(cm, file, pos)),
        ));
        return None;
    }
    match result {
        Ok(v) => Some(v),
        Err(msg) => {
            errors.push(Diagnostic::error(format!("Method '{}': {}", name, msg), Some(real_loc(cm, file, pos))));
            None
        }
    }
}

fn parse_sighash_on_method(
    comments: &SingleThreadedComments,
    pos: BytePos,
    name: &str,
    visibility: &Visibility,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Option<i64> {
    let text = leading_comment_text(comments, pos)?;
    // N-039 (R85): no word boundary. `@sighashSINGLE|FORKID` / `@sighashType`
    // reach the extractor and are refused as malformed, not ignored as prose.
    if !text.contains("@sighash") {
        return None;
    }

    if *visibility != Visibility::Public {
        errors.push(Diagnostic::error(
            format!(
                "@sighash directive on non-public method '{}' has no effect — only public methods are spending entry points",
                name
            ),
            Some(real_loc(cm, file, pos)),
        ));
        return None;
    }

    // The marker is present (checked above), so extraction yields a value or
    // an error — a malformed or duplicated directive is never "no directive"
    // (F-039). `None` is unreachable here; treat it as malformed, fail-closed.
    match super::sighash_directive::extract_sighash_directive(&text) {
        Some(Ok(value)) => Some(value),
        None => {
            errors.push(Diagnostic::error(
                format!(
                    "Method '{}': {}",
                    name,
                    super::sighash_directive::SIGHASH_MALFORMED_ERROR
                ),
                Some(real_loc(cm, file, pos)),
            ));
            None
        }
        Some(Err(msg)) => {
            errors.push(Diagnostic::error(
                format!("Method '{}': {}", name, msg),
                Some(real_loc(cm, file, pos)),
            ));
            None
        }
    }
}

fn parse_method_params(
    params: &[Param],
    file: &str,
    errors: &mut Vec<Diagnostic>,
) -> Vec<ParamNode> {
    let mut result = Vec::new();
    for param in params {
        if let Some(ast_param) = parse_param_pat(&param.pat, file, errors) {
            result.push(ast_param);
        }
    }
    result
}

fn parse_param_pat(
    pat: &Pat,
    file: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<ParamNode> {
    match pat {
        Pat::Ident(ident) => {
            let name = ident.id.sym.to_string();
            // F-0108: a TypeScript `this: T` parameter is not a real argument;
            // it used to become an ABI parameter named `this`.
            if name == "this" {
                errors.push(Diagnostic::error(
                    "'this' parameter is not supported in Rúnar contracts",
                    None,
                ));
                return None;
            }
            // F-0108: `a?: T` was accepted with the `?` dropped. spec/grammar.md
            // §7 allows only `Identifier ':' Type`.
            if ident.id.optional {
                errors.push(Diagnostic::error(format!(
                    "Parameter '{}': optional parameters ('?') are not supported in Rúnar contracts",
                    name
                ), None));
            }
            let param_type = if let Some(ref ann) = ident.type_ann {
                parse_type_node(&ann.type_ann, file, errors)
            } else {
                errors.push(Diagnostic::error(format!(
                    "Parameter '{}' must have an explicit type annotation",
                    name
                ), None));
                TypeNode::Custom("unknown".to_string())
            };
            Some(ParamNode { name, param_type })
        }
        _ => {
            errors.push(Diagnostic::error("Unsupported parameter pattern", None));
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Type nodes
// ---------------------------------------------------------------------------

/// Type-name aliases recognised by the `.runar.ts` parser.
///
/// `Sha256Digest` is the cross-language spelling runar-lang exposes
/// (`packages/runar-lang/src/types.ts` declares
/// `export type Sha256Digest = Sha256`), so contracts use it in field and
/// parameter annotations.
///
/// N-104: this crate resolved TypeScript type identifiers through
/// `PrimitiveTypeName::from_str`, which had no `Sha256Digest` arm, so the name
/// reached validate as an unsupported custom type and
/// `readonly digest: Sha256Digest` was refused — while TypeScript, Zig,
/// Python, Ruby and Java compiled it. Go's `.runar.ts` frontend had the
/// identical hole.
///
/// Deliberately scoped to THIS parser rather than to `from_str`. The reference
/// tier scopes it the same way: `TYPE_ALIASES` lives in
/// `packages/runar-compiler/src/passes/01-parse.ts` and is not applied by
/// `01-parse-sol.ts` or `01-parse-move.ts`, which refuse the alias. Putting it
/// in `from_str` would have widened the sol / move / rust-macro surfaces too,
/// where the reference rejects it — trading one divergence for another.
fn resolve_type_alias(name: &str) -> &str {
    match name {
        "Sha256Digest" => "Sha256",
        other => other,
    }
}

fn parse_type_node(ts_type: &TsType, file: &str, errors: &mut Vec<Diagnostic>) -> TypeNode {
    match ts_type {
        // Keyword types
        TsType::TsKeywordType(kw) => match kw.kind {
            TsKeywordTypeKind::TsBigIntKeyword => TypeNode::Primitive(PrimitiveTypeName::Bigint),
            TsKeywordTypeKind::TsBooleanKeyword => {
                TypeNode::Primitive(PrimitiveTypeName::Boolean)
            }
            TsKeywordTypeKind::TsVoidKeyword => TypeNode::Primitive(PrimitiveTypeName::Void),
            TsKeywordTypeKind::TsNumberKeyword => {
                errors.push(Diagnostic::error("'number' type is not allowed in Rúnar contracts; use 'bigint' instead", None));
                TypeNode::Primitive(PrimitiveTypeName::Bigint)
            }
            TsKeywordTypeKind::TsStringKeyword => {
                errors.push(Diagnostic::error("'string' type is not allowed in Rúnar contracts; use 'ByteString' instead", None));
                TypeNode::Primitive(PrimitiveTypeName::ByteString)
            }
            _ => {
                errors.push(Diagnostic::error(format!("Unsupported keyword type: {:?}", kw.kind), None));
                TypeNode::Custom("unknown".to_string())
            }
        },

        // Type references: Sha256, PubKey, FixedArray<T, N>, etc.
        TsType::TsTypeRef(type_ref) => {
            let type_name = ts_entity_name_to_string(&type_ref.type_name);

            // Check for FixedArray<T, N>
            if type_name == "FixedArray" {
                if let Some(ref type_params) = type_ref.type_params {
                    let params = &type_params.params;
                    if params.len() != 2 {
                        errors.push(Diagnostic::error(
                            "FixedArray requires exactly 2 type arguments: FixedArray<T, N>",
                            None,
                        ));
                        return TypeNode::Custom(type_name);
                    }

                    let element = parse_type_node(&params[0], file, errors);

                    // N-120: the TS reference reads the size with
                    // parseInt(text, 10), which refuses a 0x/0o/0b spelling.
                    if let Some(raw) = radix_prefixed_type_literal(&params[1]) {
                        errors.push(Diagnostic::error(
                            format!("FixedArray size must be a positive integer literal, got '{}'", raw),
                            None,
                        ));
                        return TypeNode::Custom(type_name);
                    }

                    // The second parameter should be a literal type for the length
                    let length = extract_type_literal_number(&params[1]);
                    if let Some(len) = length {
                        return TypeNode::FixedArray {
                            element: Box::new(element),
                            length: len,
                        };
                    } else {
                        errors.push(Diagnostic::error(
                            "FixedArray size must be a non-negative integer literal",
                            None,
                        ));
                        return TypeNode::Custom(type_name);
                    }
                } else {
                    errors.push(Diagnostic::error("FixedArray requires type arguments", None));
                    return TypeNode::Custom(type_name);
                }
            }

            // Check for primitive types referenced by name, after resolving
            // alternative spellings.
            if let Some(prim) = PrimitiveTypeName::from_str(resolve_type_alias(&type_name)) {
                return TypeNode::Primitive(prim);
            }

            // Unknown type reference
            TypeNode::Custom(type_name)
        }

        _ => {
            errors.push(Diagnostic::error("Unsupported type annotation", None));
            TypeNode::Custom("unknown".to_string())
        }
    }
}

fn ts_entity_name_to_string(entity: &TsEntityName) -> String {
    match entity {
        TsEntityName::Ident(ident) => ident.sym.to_string(),
        TsEntityName::TsQualifiedName(qual) => {
            format!(
                "{}.{}",
                ts_entity_name_to_string(&qual.left),
                qual.right.sym
            )
        }
    }
}

/// Try to extract a literal number from a type node (e.g. `10` in `FixedArray<bigint, 10>`).
/// N-120: the number literal type's text as written, when it carries a
/// `0x` / `0o` / `0b` radix prefix (either case); N-307: or a `_` separator,
/// or is a bigint literal (`2n`).
fn radix_prefixed_type_literal(ts_type: &TsType) -> Option<String> {
    match ts_type {
        TsType::TsLitType(lit) => match &lit.lit {
            TsLit::Number(n) => n.raw.as_ref().map(|r| r.to_string()).filter(|r| {
                let b = r.as_bytes();
                (b.len() > 1 && b[0] == b'0' && matches!(b[1], b'x' | b'X' | b'o' | b'O' | b'b' | b'B'))
                    || r.contains('_') // N-307: a numeric separator (`1_0`)
            }),
            // N-307: a bigint suffix (`2n`).
            TsLit::BigInt(n) => n.raw.as_ref().map(|r| r.to_string()),
            _ => None,
        },
        _ => None,
    }
}

fn extract_type_literal_number(ts_type: &TsType) -> Option<usize> {
    match ts_type {
        TsType::TsLitType(lit) => match &lit.lit {
            TsLit::Number(n) => Some(n.value as usize),
            _ => None,
        },
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

fn parse_block_stmts(
    stmts: &[Stmt],
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Vec<Statement> {
    let mut result = Vec::new();
    for stmt in stmts {
        if let Some(parsed) = parse_statement(stmt, file, errors, cm) {
            result.push(parsed);
        }
    }
    result
}

fn parse_statement(
    stmt: &Stmt,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Option<Statement> {
    // F-337: every statement is located at its first character (1-based
    // line and char column, the AST convention; codegen/emit.rs converts the
    // column to the source map's 0-based one).
    let mut parsed = parse_statement_at_default_loc(stmt, file, errors, cm);
    if let Some(s) = parsed.as_mut() {
        let at = cm.lookup_char_pos(stmt.span().lo);
        *s.source_location_mut() = loc(file, at.line, at.col.0 + 1);
    }
    parsed
}

fn parse_statement_at_default_loc(
    stmt: &Stmt,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Option<Statement> {
    match stmt {
        Stmt::Decl(Decl::Var(var_decl)) => parse_variable_statement(var_decl, file, errors, cm),

        Stmt::Expr(expr_stmt) => parse_expression_statement(&expr_stmt.expr, file, errors, cm),

        Stmt::If(if_stmt) => Some(parse_if_statement(if_stmt, file, errors, cm)),

        Stmt::For(for_stmt) => Some(parse_for_statement(for_stmt, file, errors, cm)),

        Stmt::Return(ret_stmt) => Some(parse_return_statement(ret_stmt, file, errors, cm)),

        // F-064: every other kind — a bare block `{ ... }` (empty or not)
        // included — is refused with the TS reference's diagnostic, never
        // dropped. An empty bare block used to return None with no error.
        _ => {
            errors.push(Diagnostic::error(
                format!("Unsupported statement kind: {}", ts_statement_kind_name(stmt)),
                None,
            ));
            None
        }
    }
}

/// The `ts.SyntaxKind` name the TS reference reports for a statement, so every
/// tier emits one shared "Unsupported statement kind: <name>" diagnostic.
fn ts_statement_kind_name(stmt: &Stmt) -> &'static str {
    match stmt {
        Stmt::Block(_) => "Block",
        Stmt::Empty(_) => "EmptyStatement",
        Stmt::Debugger(_) => "DebuggerStatement",
        Stmt::With(_) => "WithStatement",
        Stmt::Return(_) => "ReturnStatement",
        Stmt::Labeled(_) => "LabeledStatement",
        Stmt::Break(_) => "BreakStatement",
        Stmt::Continue(_) => "ContinueStatement",
        Stmt::If(_) => "IfStatement",
        Stmt::Switch(_) => "SwitchStatement",
        Stmt::Throw(_) => "ThrowStatement",
        Stmt::Try(_) => "TryStatement",
        Stmt::While(_) => "WhileStatement",
        Stmt::DoWhile(_) => "DoStatement",
        Stmt::For(_) => "ForStatement",
        Stmt::ForIn(_) => "ForInStatement",
        Stmt::ForOf(_) => "ForOfStatement",
        Stmt::Expr(_) => "ExpressionStatement",
        Stmt::Decl(Decl::Class(_)) => "ClassDeclaration",
        Stmt::Decl(Decl::Fn(_)) => "FunctionDeclaration",
        Stmt::Decl(Decl::Var(_)) => "VariableStatement",
        Stmt::Decl(Decl::TsInterface(_)) => "InterfaceDeclaration",
        Stmt::Decl(Decl::TsTypeAlias(_)) => "TypeAliasDeclaration",
        Stmt::Decl(Decl::TsEnum(_)) => "EnumDeclaration",
        Stmt::Decl(Decl::TsModule(_)) => "ModuleDeclaration",
        Stmt::Decl(_) => "VariableStatement",
    }
}

/// The W5 diagnostic for a declaration list that declares more than one
/// variable. Shared verbatim with the other tiers that drive a full TypeScript
/// parser and can therefore SEE a declaration list at all.
fn extra_declarator_error(count: usize) -> String {
    format!(
        "Multiple variable declarations in a single statement are not supported \
         ({count} declared). Declare one variable per statement: every declarator after \
         the first is discarded before the AST is built, so anything it calls -- a guard, \
         an assert reached through a private helper -- is silently absent from the \
         emitted script."
    )
}

fn parse_variable_statement(
    var_decl: &VarDecl,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Option<Statement> {
    if var_decl.decls.is_empty() {
        return None;
    }

    // W5: a declaration list declares exactly one variable.
    //
    // `decls[0]` was taken and the rest discarded, with NO diagnostic -- the
    // reference tier at least emitted a warning in statement position, which
    // `compile()` does not stop on, while a for-initializer emitted nothing
    // anywhere. Both of this tier's sites route through here, since
    // `parse_for_statement` calls `parse_variable_statement` for its init.
    //
    // What is lost is not always a value. Measured on the reference tier, a
    // private helper carrying the contract's guard, called from a
    // for-initializer's second declarator, compiled to nothing:
    //
    // ```text
    // for (let i = 0n, k = this.guard(x); i < 2n; i++)   hex 008b519c77
    // for (let i = 0n;                    i < 2n; i++)   hex 008b519c77
    // ```
    //
    // Byte-identical. `guard` asserts `x > 100n` and `@bsv/sdk`
    // `Spend.validate()` ACCEPTED `verify(5n)`. `k` is never named again, so no
    // later pass can catch this as an undeclared variable; only the effect is
    // lost.
    //
    // The subset is one declarator per statement (`spec/grammar.md`'s
    // VariableDeclaration production), and python/zig/ruby/java already refuse
    // the shape at the comma. The diagnostic text is shared verbatim with the
    // other tiers that can see a declaration list.
    if var_decl.decls.len() > 1 {
        errors.push(Diagnostic::error(
            &extra_declarator_error(var_decl.decls.len()),
            None,
        ));
    }

    let decl = &var_decl.decls[0];
    let name = match &decl.name {
        Pat::Ident(ident) => ident.id.sym.to_string(),
        _ => {
            errors.push(Diagnostic::error("Destructuring patterns are not supported in variable declarations", None));
            return None;
        }
    };

    let is_const = var_decl.kind == VarDeclKind::Const;

    let init = if let Some(ref init_expr) = decl.init {
        parse_expression(init_expr, file, errors, cm)
    } else {
        errors.push(Diagnostic::error(format!("Variable '{}' must have an initializer", name), None));
        Expression::BigIntLiteral { value: BigInt::from(0) }
    };

    let var_type = if let Pat::Ident(ident) = &decl.name {
        if let Some(ref ann) = ident.type_ann {
            Some(parse_type_node(&ann.type_ann, file, errors))
        } else {
            None
        }
    } else {
        None
    };

    Some(Statement::VariableDecl {
        name,
        var_type,
        mutable: !is_const,
        init,
        source_location: default_loc(file),
    })
}

fn parse_expression_statement(
    expr: &Expr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Option<Statement> {
    // Check if this is an assignment expression (a = b, this.x = b)
    if let Expr::Assign(assign) = expr {
        return Some(parse_assignment_expr(assign, file, errors, cm));
    }

    let expression = parse_expression(expr, file, errors, cm);
    Some(Statement::ExpressionStatement {
        expression,
        source_location: default_loc(file),
    })
}

fn parse_assignment_expr(
    assign: &AssignExpr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Statement {
    let target = parse_assign_target(&assign.left, file, errors, cm);

    match assign.op {
        AssignOp::Assign => {
            let value = parse_expression(&assign.right, file, errors, cm);
            Statement::Assignment {
                target,
                value,
                source_location: default_loc(file),
            }
        }
        // Compound assignments: +=, -=, *=, /=, %=
        op => {
            let bin_op = match op {
                AssignOp::AddAssign => Some(BinaryOp::Add),
                AssignOp::SubAssign => Some(BinaryOp::Sub),
                AssignOp::MulAssign => Some(BinaryOp::Mul),
                AssignOp::DivAssign => Some(BinaryOp::Div),
                AssignOp::ModAssign => Some(BinaryOp::Mod),
                _ => {
                    errors.push(Diagnostic::error(format!("Unsupported compound assignment operator: {:?}", op), None));
                    None
                }
            };

            if let Some(bin_op) = bin_op {
                let right = parse_expression(&assign.right, file, errors, cm);
                let target_for_rhs = parse_assign_target(&assign.left, file, errors, cm);
                let value = Expression::BinaryExpr {
                    operand_type: Default::default(),
                    op: bin_op,
                    left: Box::new(target_for_rhs),
                    right: Box::new(right),
                    source_location: None,
                };
                Statement::Assignment {
                    target,
                    value,
                    source_location: default_loc(file),
                }
            } else {
                let value = parse_expression(&assign.right, file, errors, cm);
                Statement::Assignment {
                    target,
                    value,
                    source_location: default_loc(file),
                }
            }
        }
    }
}

fn parse_assign_target(
    target: &AssignTarget,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Expression {
    match target {
        AssignTarget::Simple(simple) => match simple {
            SimpleAssignTarget::Ident(ident) => Expression::Identifier {
                name: ident.id.sym.to_string(),
                source_location: None,
            },
            SimpleAssignTarget::Member(member) => {
                parse_member_expression(member, file, errors, cm)
            }
            // F-0039: `(this.a) = v`, `(this.a as bigint) = v`, `this.a! = v`.
            // The wrappers are erased everywhere else; a wrapped identifier or
            // member is the same target. Anything else wrapped keeps the
            // refusal below.
            SimpleAssignTarget::Paren(p) if is_wrapped_lvalue(&p.expr) => {
                parse_expression(&p.expr, file, errors, cm)
            }
            SimpleAssignTarget::TsAs(a) if is_wrapped_lvalue(&a.expr) => {
                parse_expression(&Expr::TsAs(a.clone()), file, errors, cm)
            }
            SimpleAssignTarget::TsNonNull(n) if is_wrapped_lvalue(&n.expr) => {
                parse_expression(&n.expr, file, errors, cm)
            }
            _ => {
                errors.push(Diagnostic::error("Unsupported assignment target", Some(real_loc(cm, file, target.span().lo))));
                Expression::Identifier {
                    name: "_error".to_string(),
                    source_location: None,
                }
            }
        },
        AssignTarget::Pat(_) => {
            errors.push(Diagnostic::error("Destructuring assignment is not supported", Some(real_loc(cm, file, target.span().lo))));
            Expression::Identifier {
                name: "_error".to_string(),
                source_location: None,
            }
        }
    }
}

/// Whether `expr`, with parentheses, `as` and `!` peeled, is an identifier or
/// a member access: the shapes `parse_assign_target` accepts unwrapped.
fn is_wrapped_lvalue(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_wrapped_lvalue(&p.expr),
        Expr::TsAs(a) => is_wrapped_lvalue(&a.expr),
        Expr::TsNonNull(n) => is_wrapped_lvalue(&n.expr),
        Expr::Ident(_) | Expr::Member(_) => true,
        _ => false,
    }
}

fn parse_if_statement(
    if_stmt: &IfStmt,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Statement {
    let condition = parse_expression(&if_stmt.test, file, errors, cm);
    let then_branch = parse_stmt_or_block(&if_stmt.cons, file, errors, cm);

    let else_branch = if_stmt
        .alt
        .as_ref()
        .map(|alt| parse_stmt_or_block(alt, file, errors, cm));

    Statement::IfStatement {
        condition,
        then_branch,
        else_branch,
        source_location: default_loc(file),
    }
}

fn parse_stmt_or_block(
    stmt: &Stmt,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Vec<Statement> {
    match stmt {
        Stmt::Block(block) => parse_block_stmts(&block.stmts, file, errors, cm),
        _ => {
            if let Some(s) = parse_statement(stmt, file, errors, cm) {
                vec![s]
            } else {
                Vec::new()
            }
        }
    }
}

fn parse_for_statement(
    for_stmt: &ForStmt,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Statement {
    // Parse initializer
    let init = if let Some(ref init_expr) = for_stmt.init {
        match init_expr {
            VarDeclOrExpr::VarDecl(var_decl) => {
                if let Some(stmt) = parse_variable_statement(var_decl, file, errors, cm) {
                    stmt
                } else {
                    make_default_for_init(file)
                }
            }
            VarDeclOrExpr::Expr(_) => {
                errors.push(Diagnostic::error(
                    "For loop must have a variable declaration initializer",
                    None,
                ));
                make_default_for_init(file)
            }
        }
    } else {
        errors.push(Diagnostic::error("For loop must have an initializer", None));
        make_default_for_init(file)
    };

    // Parse condition
    let condition = if let Some(ref cond) = for_stmt.test {
        parse_expression(cond, file, errors, cm)
    } else {
        errors.push(Diagnostic::error("For loop must have a condition", None));
        Expression::BoolLiteral { value: false }
    };

    // Parse update
    let update = if let Some(ref upd) = for_stmt.update {
        parse_for_update(upd, file, errors, cm)
    } else {
        errors.push(Diagnostic::error("For loop must have an update expression", None));
        Statement::ExpressionStatement {
            expression: Expression::BigIntLiteral { value: BigInt::from(0) },
            source_location: default_loc(file),
        }
    };

    // Parse body
    let body = parse_stmt_or_block(&for_stmt.body, file, errors, cm);

    Statement::ForStatement {
        init: Box::new(init),
        condition,
        update: Box::new(update),
        body,
        source_location: default_loc(file),
    }
}

fn parse_for_update(
    expr: &Expr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Statement {
    match expr {
        Expr::Update(update) => {
            let operand = parse_expression(&update.arg, file, errors, cm);
            let is_increment = update.op == UpdateOp::PlusPlus;
            let expression = if is_increment {
                Expression::IncrementExpr {
                    operand: Box::new(operand),
                    prefix: update.prefix,
                }
            } else {
                Expression::DecrementExpr {
                    operand: Box::new(operand),
                    prefix: update.prefix,
                }
            };
            Statement::ExpressionStatement {
                expression,
                source_location: default_loc(file),
            }
        }
        _ => {
            let expression = parse_expression(expr, file, errors, cm);
            Statement::ExpressionStatement {
                expression,
                source_location: default_loc(file),
            }
        }
    }
}

fn parse_return_statement(
    ret_stmt: &ReturnStmt,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Statement {
    let value = ret_stmt
        .arg
        .as_ref()
        .map(|e| parse_expression(e, file, errors, cm));

    Statement::ReturnStatement {
        value,
        source_location: default_loc(file),
    }
}

fn make_default_for_init(file: &str) -> Statement {
    Statement::VariableDecl {
        name: "_i".to_string(),
        var_type: None,
        mutable: true,
        init: Expression::BigIntLiteral { value: BigInt::from(0) },
        source_location: default_loc(file),
    }
}

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

fn parse_expression(expr: &Expr, file: &str, errors: &mut Vec<Diagnostic>, cm: &SourceMap) -> Expression {
    match expr {
        Expr::Bin(bin) => parse_binary_expression(bin, file, errors, cm),

        Expr::Unary(unary) => parse_unary_expression(unary, file, errors, cm),

        Expr::Update(update) => parse_update_expression(update, file, errors, cm),

        Expr::Call(call) => parse_call_expression(call, file, errors, cm),

        Expr::Member(member) => parse_member_expression(member, file, errors, cm),

        Expr::SuperProp(super_prop) => {
            // super.x -- unlikely in Rúnar but handle gracefully
            match &super_prop.prop {
                SuperProp::Ident(ident) => Expression::MemberExpr {
                    object: Box::new(Expression::Identifier {
                        name: "super".to_string(),
                        source_location: None,
                    }),
                    property: ident.sym.to_string(),
                },
                SuperProp::Computed(comp) => {
                    let _ = parse_expression(&comp.expr, file, errors, cm);
                    errors.push(Diagnostic::error("Computed super property access not supported", None));
                    Expression::Identifier {
                        name: "super".to_string(),
                        source_location: None,
                    }
                }
            }
        }

        Expr::Ident(ident) => Expression::Identifier {
            name: ident.sym.to_string(),
            source_location: Some(real_loc(cm, file, ident.span.lo)),
        },

        Expr::Lit(Lit::BigInt(bigint)) => {
            // SWC parses the BigInt literal into a `num_bigint::BigInt`
            // with arbitrary precision — use it as-is so 256-bit constants
            // (e.g. the secp256k1 group order in schnorr-zkp's s-bound
            // assert) survive intact. The previous funnel through
            // `i128::from_str` truncated to 0 for any value outside i128
            // range.
            Expression::BigIntLiteral {
                value: (*bigint.value).clone(),
            }
        }

        Expr::Lit(Lit::Num(num)) => {
            // Plain numeric literal -- treat as bigint for Rúnar. N-028: read
            // the exact source text, never swc's f64 `value`. An invalid
            // literal was already refused by the F-026 pre-pass.
            Expression::BigIntLiteral {
                value: ts_num_literal_value(num).unwrap_or_else(|| BigInt::from(0)),
            }
        }

        Expr::Lit(Lit::Bool(b)) => Expression::BoolLiteral { value: b.value },

        Expr::Lit(Lit::Str(s)) => {
            // String literals are hex-encoded ByteString values. F-0426: an
            // escape keeps its backslash, so the hex check refuses it.
            Expression::ByteStringLiteral {
                value: str_source_text(s),
                source_location: Some(real_loc(cm, file, s.span.lo)),
            }
        }

        Expr::Tpl(tpl) => {
            // Template literal with no substitutions
            if tpl.exprs.is_empty() && tpl.quasis.len() == 1 {
                Expression::ByteStringLiteral {
                    value: tpl.quasis[0].raw.to_string(),
                    source_location: Some(real_loc(cm, file, tpl.span.lo)),
                }
            } else {
                errors.push(Diagnostic::error("Template literals with expressions are not supported", None));
                Expression::ByteStringLiteral {
                    value: String::new(),
                    source_location: None,
                }
            }
        }

        Expr::Cond(cond) => {
            let condition = parse_expression(&cond.test, file, errors, cm);
            let consequent = parse_expression(&cond.cons, file, errors, cm);
            let alternate = parse_expression(&cond.alt, file, errors, cm);
            Expression::TernaryExpr {
                condition: Box::new(condition),
                consequent: Box::new(consequent),
                alternate: Box::new(alternate),
            }
        }

        Expr::Paren(paren) => parse_expression(&paren.expr, file, errors, cm),

        Expr::This(this) => Expression::Identifier {
            name: "this".to_string(),
            source_location: Some(real_loc(cm, file, this.span.lo)),
        },

        Expr::TsAs(as_expr) => {
            // Type assertions: ignore the type, parse the expression. N-359:
            // `number` is not a Rúnar type, so an assertion may not smuggle it
            // past the declaration-site refusal; every other asserted type is
            // erased, as in the other six tiers.
            // F-0806: `x as (number)` used to skip the check; unwrap parentheses.
            let mut asserted: &TsType = &as_expr.type_ann;
            while let TsType::TsParenthesizedType(p) = asserted {
                asserted = &p.type_ann;
            }
            if let TsType::TsKeywordType(kw) = asserted {
                if matches!(kw.kind, TsKeywordTypeKind::TsNumberKeyword) {
                    parse_type_node(asserted, file, errors);
                }
            }
            parse_expression(&as_expr.expr, file, errors, cm)
        }

        Expr::TsConstAssertion(c) => {
            // `expr as const`: the assertion is erased (N-359, parity with the
            // other six tiers).
            parse_expression(&c.expr, file, errors, cm)
        }

        Expr::TsNonNull(nn) => {
            // Non-null assertion: just parse the inner expression
            parse_expression(&nn.expr, file, errors, cm)
        }

        Expr::Assign(assign) => {
            // An assignment is a statement: inside an expression, or as the
            // update of a `for`, it is refused in the TS reference's words.
            errors.push(Diagnostic::error(
                format!("Unsupported binary operator: '{}'", assign.op.as_str()),
                Some(real_loc(cm, file, assign.span.lo)),
            ));
            parse_expression(&assign.right, file, errors, cm)
        }

        Expr::Array(arr) => {
            // Array literal: `[e0, e1, ...]`. Used as a FixedArray property
            // initializer. Sparse/spread elements are rejected.
            let mut elements: Vec<Expression> = Vec::new();
            for el in &arr.elems {
                match el {
                    Some(swc::ExprOrSpread { spread: None, expr }) => {
                        elements.push(parse_expression(expr, file, errors, cm));
                    }
                    Some(_) => {
                        errors.push(Diagnostic::error(
                            "Spread elements are not supported in array literals",
                            None,
                        ));
                    }
                    None => {
                        errors.push(Diagnostic::error(
                            "Sparse array literals are not supported",
                            None,
                        ));
                    }
                }
            }
            Expression::ArrayLiteral { elements }
        }

        _ => {
            errors.push(Diagnostic::error(format!("Unsupported expression: {:?}", expr), None));
            Expression::BigIntLiteral { value: BigInt::from(0) }
        }
    }
}

fn parse_binary_expression(
    bin: &swc::BinExpr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Expression {
    let left = parse_expression(&bin.left, file, errors, cm);
    let right = parse_expression(&bin.right, file, errors, cm);

    let op = match bin.op {
        swc::BinaryOp::Add => BinaryOp::Add,
        swc::BinaryOp::Sub => BinaryOp::Sub,
        swc::BinaryOp::Mul => BinaryOp::Mul,
        swc::BinaryOp::Div => BinaryOp::Div,
        swc::BinaryOp::Mod => BinaryOp::Mod,
        swc::BinaryOp::EqEqEq => BinaryOp::StrictEq,
        swc::BinaryOp::NotEqEq => BinaryOp::StrictNe,
        swc::BinaryOp::Lt => BinaryOp::Lt,
        swc::BinaryOp::LtEq => BinaryOp::Le,
        swc::BinaryOp::Gt => BinaryOp::Gt,
        swc::BinaryOp::GtEq => BinaryOp::Ge,
        swc::BinaryOp::LogicalAnd => BinaryOp::And,
        swc::BinaryOp::LogicalOr => BinaryOp::Or,
        swc::BinaryOp::BitAnd => BinaryOp::BitAnd,
        swc::BinaryOp::BitOr => BinaryOp::BitOr,
        swc::BinaryOp::BitXor => BinaryOp::BitXor,
        swc::BinaryOp::LShift => BinaryOp::Shl,
        swc::BinaryOp::RShift => BinaryOp::Shr,
        swc::BinaryOp::EqEq => {
            // Accept == and map to === (same as TS and Go parsers)
            BinaryOp::StrictEq
        }
        swc::BinaryOp::NotEq => {
            // Accept != and map to !== (same as TS and Go parsers)
            BinaryOp::StrictNe
        }
        _ => {
            errors.push(Diagnostic::error(format!("Unsupported binary operator: {:?}", bin.op), None));
            BinaryOp::Add
        }
    };

    Expression::BinaryExpr {
        operand_type: Default::default(),
        op,
        left: Box::new(left),
        right: Box::new(right),
        // N-472: where the node starts, including a leading `(`.
        source_location: Some(real_loc(cm, file, bin.span.lo)),
    }
}

fn parse_unary_expression(
    unary: &SwcUnaryExpr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Expression {
    let operand = parse_expression(&unary.arg, file, errors, cm);

    let op = match unary.op {
        swc::UnaryOp::Bang => UnaryOp::Not,
        swc::UnaryOp::Minus => UnaryOp::Neg,
        swc::UnaryOp::Tilde => UnaryOp::BitNot,
        _ => {
            errors.push(Diagnostic::error(format!("Unsupported unary operator: {:?}", unary.op), None));
            UnaryOp::Neg
        }
    };

    Expression::UnaryExpr {
        operand_type: Default::default(),
        op,
        operand: Box::new(operand),
        // N-472: the operator token.
        source_location: Some(real_loc(cm, file, unary.span.lo)),
    }
}

fn parse_update_expression(
    update: &UpdateExpr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Expression {
    let operand = parse_expression(&update.arg, file, errors, cm);

    if update.op == UpdateOp::PlusPlus {
        Expression::IncrementExpr {
            operand: Box::new(operand),
            prefix: update.prefix,
        }
    } else {
        Expression::DecrementExpr {
            operand: Box::new(operand),
            prefix: update.prefix,
        }
    }
}

fn parse_call_expression(
    call: &CallExpr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Expression {
    // Special-case asm({ body, in_arity?, out_arity? }) — normalise the
    // object-literal argument into a CallExpr with three positional args
    // (body, in_arity, out_arity) so downstream passes only have to know how
    // to walk a CallExpr. Both the hex-string body form and the array-form
    // body are supported; the array form is encoded to a hex string at parse
    // time so all downstream passes see identical IR. The optional generic
    // type argument asm<T>(...) flags the expression form, captured on
    // CallExpr.asm_return_type.
    if let Callee::Expr(callee_expr) = &call.callee {
        if let Expr::Ident(ident) = callee_expr.as_ref() {
            if ident.sym.as_ref() == "asm" {
                return parse_asm_call(call, file, errors, cm);
            }
        }
    }

    let callee = match &call.callee {
        Callee::Expr(e) => parse_expression(e, file, errors, cm),
        Callee::Super(_) => Expression::Identifier {
            name: "super".to_string(),
            source_location: None,
        },
        Callee::Import(_) => {
            errors.push(Diagnostic::error("Dynamic import is not supported", None));
            Expression::Identifier {
                name: "_error".to_string(),
                source_location: None,
            }
        }
    };

    let args: Vec<Expression> = call
        .args
        .iter()
        .map(|arg| {
            // F-0108 (CL-GAP-260): `f(...xs)` used to parse as `f(xs)`.
            if let Some(spread) = arg.spread {
                errors.push(Diagnostic::error(
                    "Unsupported expression kind: SpreadElement (spread arguments are not supported in Rúnar contracts)",
                    Some(real_loc(cm, file, spread.lo)),
                ));
            }
            parse_expression(&arg.expr, file, errors, cm)
        })
        .collect();

    Expression::CallExpr {
        callee: Box::new(callee),
        args,
        asm_return_type: None,
    }
}

/// Decode an `asm({ body, in_arity?, out_arity? })` call into a CallExpr whose
/// positional args are
///
///   [ByteStringLiteral(body), BigIntLiteral(in_arity), BigIntLiteral(out_arity)].
///
/// Two surface body shapes are accepted:
///   - Hex string literal:  body: '76a90088ac'
///   - Array of opcode names / push() calls:
///     body: [OP_DUP, OP_HASH160, push('1234abcd'), OP_EQUALVERIFY]
///     Each element is encoded to its byte representation at parse time, so
///     the resulting IR is byte-identical to the equivalent hex body.
///
/// The optional generic type argument asm<T>({...}) marks the expression form;
/// the captured T is stashed on CallExpr.asm_return_type. T must be one of
/// bigint, boolean, or ByteString.
///
/// On malformed input we still return a syntactically valid CallExpr so later
/// passes can produce additional diagnostics without crashing.
fn parse_asm_call(call: &CallExpr, file: &str, errors: &mut Vec<Diagnostic>, cm: &SourceMap) -> Expression {
    let callee = Box::new(Expression::Identifier {
        name: "asm".to_string(),
        source_location: None,
    });

    // Capture the generic type argument asm<T>({...}) if present, BEFORE
    // arg-shape diagnostics so the expression form still records its return
    // type even when other args are malformed.
    let asm_return_type = parse_asm_generic_type_arg(call, errors);

    if call.args.len() != 1 {
        errors.push(Diagnostic::error(
            format!(
                "asm() expects exactly one object-literal argument {{ body, in_arity?, out_arity? }}, got {} arguments",
                call.args.len()
            ),
            None,
        ));
        return Expression::CallExpr {
            callee,
            args: Vec::new(),
            asm_return_type,
        };
    }

    // F-0108: `asm(...{ .. })` used to be read as `asm({ .. })`.
    if call.args[0].spread.is_some() {
        errors.push(Diagnostic::error(
            "Unsupported expression kind: SpreadElement (spread arguments are not supported in asm())",
            None,
        ));
        return Expression::CallExpr {
            callee,
            args: Vec::new(),
            asm_return_type,
        };
    }

    let obj = match call.args[0].expr.as_ref() {
        Expr::Object(obj) => obj,
        other => {
            errors.push(Diagnostic::error(
                format!(
                    "asm() argument must be an object literal {{ body: '<hex>', in_arity?: <int>, out_arity?: <int> }}, got '{}'",
                    expr_kind_name(other)
                ),
                None,
            ));
            return Expression::CallExpr {
                callee,
                args: Vec::new(),
                asm_return_type,
            };
        }
    };

    let mut body_expr: Option<Expression> = None;
    let mut in_arity_expr: Option<Expression> = None;
    let mut out_arity_expr: Option<Expression> = None;

    for prop in &obj.props {
        let entry_loc = real_loc(cm, file, prop.span().lo);
        let plain = match prop {
            PropOrSpread::Prop(p) => match p.as_ref() {
                Prop::KeyValue(kv) => Ok(kv),
                Prop::Shorthand(_) | Prop::Assign(_) => Err("ShorthandPropertyAssignment"),
                Prop::Getter(_) => Err("GetAccessor"),
                Prop::Setter(_) => Err("SetAccessor"),
                Prop::Method(_) => Err("MethodDeclaration"),
            },
            PropOrSpread::Spread(_) => Err("SpreadAssignment"),
        };
        let kv = match plain {
            Ok(kv) => kv,
            // F-0264: any other entry is refused, not skipped; a skipped
            // arity fell back to its default.
            Err(kind) => {
                errors.push(Diagnostic::error(
                    format!(
                        "asm() object-literal entries must be plain property assignments (got '{}'). Shorthand, spread, and method shorthand are not supported.",
                        kind
                    ),
                    Some(entry_loc),
                ));
                continue;
            }
        };
        // F-0264: a quoted or computed key keeps its source spelling, which
        // names no field.
        let key = match &kv.key {
            PropName::Ident(id) => id.sym.to_string(),
            other => cm.span_to_snippet(other.span()).unwrap_or_default(),
        };

        match key.as_str() {
            "body" => match kv.value.as_ref() {
                Expr::Lit(Lit::Str(s)) => {
                    body_expr = Some(Expression::ByteStringLiteral {
                        value: str_source_text(s),
                        source_location: None,
                    });
                }
                Expr::Tpl(tpl) if tpl.exprs.is_empty() && tpl.quasis.len() == 1 => {
                    body_expr = Some(Expression::ByteStringLiteral {
                        value: tpl.quasis[0].raw.to_string(),
                        source_location: None,
                    });
                }
                Expr::Array(arr) => {
                    let encoded = encode_asm_array_body(arr, errors);
                    body_expr = Some(Expression::ByteStringLiteral { value: encoded, source_location: None });
                }
                other => {
                    errors.push(Diagnostic::error(
                        format!(
                            "asm() body must be a hex string literal or an array of opcode names / push() calls; got '{}'.",
                            expr_kind_name(other)
                        ),
                        None,
                    ));
                    body_expr = Some(Expression::ByteStringLiteral {
                        value: String::new(),
                        source_location: None,
                    });
                }
            },
            "in_arity" => {
                if let Some(v) = parse_arity_literal(&kv.value, "in_arity", errors) {
                    in_arity_expr = Some(Expression::BigIntLiteral { value: BigInt::from(v) });
                }
            }
            "out_arity" => {
                if let Some(v) = parse_arity_literal(&kv.value, "out_arity", errors) {
                    out_arity_expr = Some(Expression::BigIntLiteral { value: BigInt::from(v) });
                }
            }
            other => {
                errors.push(Diagnostic::error(
                    format!(
                        "asm() does not accept the '{}' field; valid fields are 'body', 'in_arity', 'out_arity'.",
                        other
                    ),
                    Some(entry_loc),
                ));
            }
        }
    }

    let body_expr = body_expr.unwrap_or_else(|| {
        errors.push(Diagnostic::error(
            "asm() requires a 'body' field with a hex string literal value",
            None,
        ));
        Expression::ByteStringLiteral {
            value: String::new(),
            source_location: None,
        }
    });
    // Defaults: in_arity=0, out_arity=1. The out_arity=1 default reflects the
    // public-method-must-terminate-truthy invariant.
    let in_arity_expr = in_arity_expr.unwrap_or(Expression::BigIntLiteral { value: BigInt::from(0) });
    let out_arity_expr = out_arity_expr.unwrap_or(Expression::BigIntLiteral { value: BigInt::from(1) });

    let _ = file;
    Expression::CallExpr {
        callee,
        args: vec![body_expr, in_arity_expr, out_arity_expr],
        asm_return_type,
    }
}

/// Parse the optional generic type argument on asm<T>({...}). Returns the
/// captured primitive type name when present and valid, or `None` if the call
/// has no type argument. Pushes a diagnostic (and returns `None`) when the
/// type argument is present but not a primitive value type
/// (bigint / boolean / ByteString).
fn parse_asm_generic_type_arg(call: &CallExpr, errors: &mut Vec<Diagnostic>) -> Option<String> {
    let type_args = call.type_args.as_ref()?;
    if type_args.params.is_empty() {
        return None;
    }
    if type_args.params.len() > 1 {
        errors.push(Diagnostic::error(
            format!(
                "asm<T>() takes at most one type argument, got {}",
                type_args.params.len()
            ),
            None,
        ));
        return None;
    }
    let name = match type_args.params[0].as_ref() {
        TsType::TsKeywordType(kw) => match kw.kind {
            TsKeywordTypeKind::TsBigIntKeyword => "bigint".to_string(),
            TsKeywordTypeKind::TsBooleanKeyword => "boolean".to_string(),
            other => format!("{:?}", other),
        },
        TsType::TsTypeRef(tref) => match &tref.type_name {
            TsEntityName::Ident(id) => id.sym.to_string(),
            TsEntityName::TsQualifiedName(_) => "<qualified>".to_string(),
        },
        other => format!("{:?}", other),
    };
    if name == "bigint" || name == "boolean" || name == "ByteString" {
        Some(name)
    } else {
        errors.push(Diagnostic::error(
            format!(
                "asm<T>() return type must be 'bigint', 'boolean', or 'ByteString'; got '{}'",
                name
            ),
            None,
        ));
        None
    }
}

/// Encode an asm({ body: [OP_DUP, push(0x42), ...] }) array literal to its hex
/// byte representation. Uses the same push-encoding helpers as the emit pass
/// so the resulting bytes are byte-identical to what the emitter would produce
/// for the equivalent literal.
fn encode_asm_array_body(
    arr: &swc_ecma_ast::ArrayLit,
    errors: &mut Vec<Diagnostic>,
) -> String {
    use crate::codegen::opcodes::opcode_byte;
    let mut hex_str = String::new();
    for elem in &arr.elems {
        let elem = match elem {
            Some(ExprOrSpread { spread: None, expr }) => expr,
            Some(_) => {
                errors.push(Diagnostic::error(
                    "Spread elements are not supported in asm() body arrays",
                    None,
                ));
                continue;
            }
            None => {
                errors.push(Diagnostic::error(
                    "Sparse asm() body arrays are not supported",
                    None,
                ));
                continue;
            }
        };
        match elem.as_ref() {
            Expr::Ident(id) => {
                let name = id.sym.as_ref();
                match opcode_byte(name) {
                    Some(b) => hex_str.push_str(&format!("{:02x}", b)),
                    None => errors.push(Diagnostic::error(
                        format!(
                            "Unknown opcode '{}' in asm() body array. Expected an OP_* identifier (e.g. OP_DUP, OP_HASH160) or a push(...) call.",
                            name
                        ),
                        None,
                    )),
                }
            }
            Expr::Call(call) => {
                let is_push = matches!(&call.callee, Callee::Expr(e)
                    if matches!(e.as_ref(), Expr::Ident(id) if id.sym.as_ref() == "push"));
                if !is_push {
                    let callee_text = match &call.callee {
                        Callee::Expr(e) => match e.as_ref() {
                            Expr::Ident(id) => id.sym.to_string(),
                            _ => "<expr>".to_string(),
                        },
                        _ => "<expr>".to_string(),
                    };
                    errors.push(Diagnostic::error(
                        format!(
                            "asm() body array call must be 'push(<literal>)', got '{}(...)'",
                            callee_text
                        ),
                        None,
                    ));
                    continue;
                }
                if call.args.len() != 1 {
                    errors.push(Diagnostic::error(
                        format!(
                            "push() takes exactly one literal argument, got {}",
                            call.args.len()
                        ),
                        None,
                    ));
                    continue;
                }
                // F-0108: `push(...x)` used to be read as `push(x)`.
                if call.args[0].spread.is_some() {
                    errors.push(Diagnostic::error(
                        "push() argument must be a literal value; spread arguments are not supported",
                        None,
                    ));
                    continue;
                }
                if let Some(pushed) = encode_asm_push_literal(&call.args[0].expr, errors) {
                    hex_str.push_str(&pushed);
                }
            }
            other => errors.push(Diagnostic::error(
                format!(
                    "asm() body array element must be an opcode identifier (e.g. OP_DUP) or a push(<literal>) call; got '{}'",
                    expr_kind_name(other)
                ),
                None,
            )),
        }
    }
    hex_str
}

/// N-028: the exact value of a plain `.runar.ts` number literal, read from its
/// source text as the TS reference does (`tsLiteralValue`). swc's `value` is an
/// f64 and rounds anything above 2^53.
fn ts_num_literal_value(num: &swc::Number) -> Option<BigInt> {
    num.raw.as_ref().and_then(|raw| parse_int_literal("ts", raw)).map(|l| l.value)
}

/// A `push(<number>)` value, or `None` with the TS reference's diagnostic.
fn asm_push_num_value(num: &swc::Number, errors: &mut Vec<Diagnostic>) -> Option<BigInt> {
    let v = ts_num_literal_value(num);
    if v.is_none() {
        let text = num.raw.as_ref().map(|r| r.to_string()).unwrap_or_else(|| num.value.to_string());
        errors.push(Diagnostic::error(
            format!("push() numeric argument must be an integer, got '{}'", text),
            None,
        ));
    }
    v
}

/// Encode a literal argument passed to push(...) inside an asm() body array.
/// Returns the encoded hex string, or `None` if the literal is unrecognised
/// (with a diagnostic pushed).
fn encode_asm_push_literal(expr: &Expr, errors: &mut Vec<Diagnostic>) -> Option<String> {
    use crate::codegen::emit::encode_push_int;
    match expr {
        Expr::Lit(Lit::Num(num)) => {
            let v = asm_push_num_value(num, errors)?;
            let (h, _) = encode_push_int(&v);
            Some(h)
        }
        Expr::Lit(Lit::BigInt(bi)) => {
            let v: BigInt = (*bi.value).clone();
            let (h, _) = encode_push_int(&v);
            Some(h)
        }
        Expr::Unary(unary) if unary.op == swc::UnaryOp::Minus => {
            match unary.arg.as_ref() {
                Expr::Lit(Lit::Num(num)) => {
                    let v = asm_push_num_value(num, errors)?;
                    let (h, _) = encode_push_int(&(-v));
                    Some(h)
                }
                Expr::Lit(Lit::BigInt(bi)) => {
                    let v: BigInt = (*bi.value).clone();
                    let (h, _) = encode_push_int(&(-v));
                    Some(h)
                }
                _ => {
                    errors.push(Diagnostic::error(
                        "push() argument must be a literal value (bigint, number, boolean, or hex string), got prefix expression",
                        None,
                    ));
                    None
                }
            }
        }
        Expr::Lit(Lit::Bool(b)) => {
            // OP_TRUE = 0x51, OP_FALSE = 0x00 (alias of OP_0)
            Some(if b.value { "51".to_string() } else { "00".to_string() })
        }
        Expr::Lit(Lit::Str(s)) => encode_asm_push_hex(&str_source_text(s), errors),
        Expr::Tpl(tpl) if tpl.exprs.is_empty() && tpl.quasis.len() == 1 => {
            encode_asm_push_hex(&tpl.quasis[0].raw, errors)
        }
        other => {
            errors.push(Diagnostic::error(
                format!(
                    "push() argument must be a literal value (bigint, number, boolean, or hex string), got '{}'",
                    expr_kind_name(other)
                ),
                None,
            ));
            None
        }
    }
}

/// F-0264: a string literal's text between its quotes, escapes undecoded, as
/// the TS reference reads an asm() hex string.
fn str_source_text(s: &swc::Str) -> String {
    match s.raw.as_deref() {
        Some(raw) if raw.len() >= 2 => raw[1..raw.len() - 1].to_string(),
        _ => str_value(s),
    }
}

/// The value of a string literal. A literal that spells a UTF-16 surrogate
/// with a `\u` escape (`"\uD800"`, `"\uD83D\uDE00"`) keeps the text between
/// its quotes, escapes and all: the swc 0.149 lexer handed such a literal over
/// that way, and the ByteString diagnostics echo it. Such a value is never
/// valid hex either way.
fn str_value(s: &swc::Str) -> String {
    if let Some(raw) = s.raw.as_deref() {
        if raw.len() >= 2 && has_surrogate_escape(raw) {
            return raw[1..raw.len() - 1].to_string();
        }
    }
    s.value.to_atom_lossy().to_string()
}

/// Whether string-literal source text contains a `\uXXXX` or `\u{X..}`
/// escape whose code point is a UTF-16 surrogate (U+D800..=U+DFFF).
fn has_surrogate_escape(raw: &str) -> bool {
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            i += 1;
            continue;
        }
        if b.get(i + 1) != Some(&b'u') {
            i += 2;
            continue;
        }
        let (digits, next) = if b.get(i + 2) == Some(&b'{') {
            let end = b[i + 3..].iter().position(|&c| c == b'}').map_or(b.len(), |e| i + 3 + e);
            (&b[i + 3..end], end + 1)
        } else {
            let end = (i + 6).min(b.len());
            (&b[i + 2..end], end)
        };
        let digits = std::str::from_utf8(digits).unwrap_or("");
        if let Ok(cp) = u32::from_str_radix(digits, 16) {
            if (0xD800..=0xDFFF).contains(&cp) {
                return true;
            }
        }
        i = next;
    }
    false
}

/// Encode a hex-string ByteString literal argument to push(...) into its
/// push-data byte representation.
fn encode_asm_push_hex(raw: &str, errors: &mut Vec<Diagnostic>) -> Option<String> {
    use crate::codegen::emit::encode_push_data;
    if raw.len() % 2 != 0 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        errors.push(Diagnostic::error(
            format!(
                "push() ByteString argument must be even-length hex (got '{}')",
                raw
            ),
            None,
        ));
        return None;
    }
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    for i in (0..raw.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&raw[i..i + 2], 16).unwrap());
    }
    Some(hex::encode(encode_push_data(&bytes)))
}

/// Decode a non-negative integer literal arity field for asm(). Returns the
/// value, or `None` (with a diagnostic) on error.
///
/// F-0739: an arity above 2147483647 is refused, the bound the Go and Zig
/// tiers apply to every compile-time integer. Unchecked, a numeric literal
/// was narrowed from SWC's f64 and `in_arity: 99999999999999999999` compiled
/// to the same script as `in_arity: 0`.
const MAX_ASM_ARITY: i128 = 2147483647;

fn arity_out_of_range(field_name: &str, shown: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        format!(
            "asm() {} is out of range for a compile-time integer (maximum 2147483647), got '{}'",
            field_name, shown
        ),
        None,
    ));
}

fn parse_arity_literal(
    expr: &Expr,
    field_name: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<i128> {
    match expr {
        Expr::Lit(Lit::Num(num)) => {
            let v = num.value;
            if v < 0.0 || v.fract() != 0.0 {
                errors.push(Diagnostic::error(
                    format!(
                        "asm() {} must be a non-negative integer literal, got '{}'",
                        field_name, v
                    ),
                    None,
                ));
                return None;
            }
            if v > MAX_ASM_ARITY as f64 {
                let shown = num.raw.as_ref().map(|r| r.to_string()).unwrap_or_else(|| v.to_string());
                arity_out_of_range(field_name, &shown, errors);
                return None;
            }
            Some(v as i128)
        }
        Expr::Lit(Lit::BigInt(bi)) => {
            if *bi.value > BigInt::from(MAX_ASM_ARITY) {
                let shown = bi.raw.as_ref().map(|r| r.to_string()).unwrap_or_else(|| bi.value.to_string());
                arity_out_of_range(field_name, &shown, errors);
                return None;
            }
            let v = bigint_to_i128(bi);
            if v < 0 {
                errors.push(Diagnostic::error(
                    format!(
                        "asm() {} must be a non-negative integer literal, got '{}'",
                        field_name, v
                    ),
                    None,
                ));
                return None;
            }
            Some(v)
        }
        Expr::Unary(_) => {
            errors.push(Diagnostic::error(
                format!("asm() {} must be a non-negative integer literal", field_name),
                None,
            ));
            None
        }
        other => {
            errors.push(Diagnostic::error(
                format!(
                    "asm() {} must be a non-negative integer literal, got '{}'",
                    field_name,
                    expr_kind_name(other)
                ),
                None,
            ));
            None
        }
    }
}

/// Short human-readable kind name for an SWC expression, for diagnostics.
fn expr_kind_name(expr: &Expr) -> &'static str {
    match expr {
        Expr::Object(_) => "object",
        Expr::Array(_) => "array",
        Expr::Lit(Lit::Str(_)) => "string",
        Expr::Lit(Lit::Num(_)) => "number",
        Expr::Lit(Lit::Bool(_)) => "boolean",
        Expr::Lit(Lit::BigInt(_)) => "bigint",
        Expr::Tpl(_) => "template_string",
        Expr::Ident(_) => "identifier",
        Expr::Call(_) => "call_expression",
        Expr::Unary(_) => "unary_expression",
        _ => "expression",
    }
}

fn parse_member_expression(
    member: &SwcMemberExpr,
    file: &str,
    errors: &mut Vec<Diagnostic>,
    cm: &SourceMap,
) -> Expression {
    let prop_name = match &member.prop {
        MemberProp::Ident(ident) => ident.sym.to_string(),
        MemberProp::Computed(comp) => {
            // Computed member access: obj[expr]
            let object = parse_expression(&member.obj, file, errors, cm);
            let index = parse_expression(&comp.expr, file, errors, cm);
            return Expression::IndexAccess {
                object: Box::new(object),
                index: Box::new(index),
            };
        }
        MemberProp::PrivateName(_priv_name) => {
            errors.push(Diagnostic::error("Private field access (#field) is not supported", None));
            "_private".to_string()
        }
    };

    // this.x -> PropertyAccess
    if let Expr::This(this) = &*member.obj {
        return Expression::PropertyAccess {
            property: prop_name,
            source_location: Some(real_loc(cm, file, this.span.lo)),
        };
    }

    // General member access: obj.method
    let object = parse_expression(&member.obj, file, errors, cm);
    // F-0039: `(this).x`, `(this as T).x`, `this!.x`. parse_expression erases
    // the wrappers, so a receiver that comes back as `this` IS the contract
    // receiver. Left as a MemberExpr, a write through it was not a property
    // write and every rule that names a property access (readonly, affine
    // use) did not see the read.
    if let Expression::Identifier { name, source_location } = &object {
        if name == "this" {
            return Expression::PropertyAccess {
                property: prop_name,
                source_location: source_location.clone(),
            };
        }
    }
    Expression::MemberExpr {
        object: Box::new(object),
        property: prop_name,
    }
}

// ---------------------------------------------------------------------------
// BigInt helpers
// ---------------------------------------------------------------------------

/// Convert SWC BigInt to i64. SWC represents BigInt as a boxed `num_bigint::BigInt`.
fn bigint_to_i128(bigint_lit: &swc::BigInt) -> i128 {
    // SWC BigInt has a `value` field of type `Box<num_bigint::BigInt>`.
    // We convert via string representation to i128.
    use std::str::FromStr;
    let s = bigint_lit.value.to_string();
    i128::from_str(&s).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Multi-format dispatch
// ---------------------------------------------------------------------------

/// Parse a source string, automatically selecting the parser based on file extension.
///
/// Supported extensions:
/// - `.runar.sol` -> Solidity-like parser
/// - `.runar.move` -> Move-style parser
/// - `.runar.rs` -> Rust DSL parser
/// - `.runar.py` -> Python parser
/// - `.runar.java` -> Java parser
/// - `.runar.go` / `.runar.rb` / `.runar.zig` -> their surface parsers
/// - `.runar.ts`, or no file name -> TypeScript parser
/// - anything else -> refused with the shared unsupported-extension diagnostic
///
/// Suffixes match ignoring ASCII case (GK-GAP-005).
pub fn parse_source(source: &str, file_name: Option<&str>) -> ParseResult {
    let mut result = parse_source_dispatch(source, file_name);
    // N-115: `10 > i` is `i < 10`; every later pass sees the canonical form.
    if let Some(contract) = result.contract.as_mut() {
        super::loop_condition::normalize_loop_conditions(contract);
        // F-0284: later passes drop a method named `constructor` by name.
        if result.errors.is_empty() {
            for m in contract.methods.iter().filter(|m| m.name == "constructor") {
                result.errors.push(Diagnostic::error(METHOD_NAMED_CONSTRUCTOR, Some(m.source_location.clone())));
            }
        }
    }
    result
}

/// The diagnostic every tier gives a file name whose suffix is none of the
/// nine `.runar.*` formats (GK-GAP-005).
pub fn unsupported_extension_message(file_name: &str) -> String {
    format!(
        "unsupported file extension: {} (expected .runar.ts, .runar.sol, .runar.move, .runar.go, .runar.rs, .runar.py, .runar.rb, .runar.zig, or .runar.java)",
        file_name
    )
}

fn parse_source_dispatch(source: &str, file_name: Option<&str>) -> ParseResult {
    // DoS-bound size guard. Reject oversized source BEFORE any
    // format-specific parser touches the input. BUG-008 follow-up.
    if let Some(sse) = super::input_limits::assert_source_bytes_under_limit(source) {
        return ParseResult {
            contract: None,
            errors: vec![Diagnostic::error(sse.to_string(), None)],
            source_size_err: Some(sse),
        };
    }
    // GK-GAP-005: no file name (None or "") means the TypeScript surface.
    let name = match file_name {
        Some(n) if !n.is_empty() => n,
        _ => "contract.runar.ts",
    };
    let lower = name.to_ascii_lowercase();
    // X-0007: a lone CR is refused before any tokenizer sees it (see
    // `lone_carriage_return_message`). Not on .runar.py (X-0006 reads it as a
    // line break).
    // X-0008: the separators VT, FF, NEL, U+2028 and U+2029 are refused on
    // every surface, .runar.py included (same scan, same position rule; the
    // lone-CR part stays off there).
    let lone_cr_allowed = LONE_CR_EXEMPT_SURFACES.iter().any(|ext| lower.ends_with(ext));
    if lone_cr_allowed || LONE_CR_SURFACES.iter().any(|ext| lower.ends_with(ext)) {
        if let Some(msg) = line_break_guard_message(source, lone_cr_allowed) {
            return directive_guard_result(msg);
        }
    }
    // Fail-closed directive guard: `@sighash` / `@embedAlways` COMMENTS are
    // read only on the TypeScript (.runar.ts) surface; the eight non-TS surface
    // parsers below ignore comments, so a comment directive there would be
    // silently dropped. Reject rather than miscompile, naming the surface's
    // native spelling (N-093). The default TS branch is exempt.
    for s in NON_TS_SURFACES {
        if lower.ends_with(s.ext) {
            if let Some(msg) = unsupported_directive_error(source, s) {
                return directive_guard_result(msg);
            }
            let mut result = (s.parse)(source, file_name);
            // N-344: an immutable `.runar.rs` `let` / `.runar.zig` or `.runar.go`
            // (F-0793) `const` local cannot be reassigned.
            if s.ext == ".runar.rs" || s.ext == ".runar.zig" || s.ext == ".runar.go" {
                if let Some(contract) = result.contract.as_ref() {
                    let errs = super::const_reassign::check_const_reassignment(contract);
                    result.errors.extend(errs);
                }
            }
            return result;
        }
    }
    if !lower.ends_with(".runar.ts") {
        return directive_guard_result(unsupported_extension_message(name));
    }
    // TypeScript parser
    let mut result = parse(source, file_name);
    // N-342: `const` locals cannot be reassigned (`.runar.ts` only).
    if let Some(contract) = result.contract.as_ref() {
        let errs = super::const_reassign::check_const_reassignment(contract);
        result.errors.extend(errs);
    }
    result
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_source_allows_non_directive_identifier() {
        // A field named `sighashType` (no `@`) must NOT trip the `@sighash` guard.
        let src = r#"
            class Counter extends SmartContract {
                readonly sighashType: bigint;
                constructor(sighashType: bigint) { super(sighashType); }
                public unlock() {}
            }
        "#;
        let result = parse_source(src, Some("Counter.runar.ts"));
        assert!(
            !result.error_strings().iter().any(|m| m.contains("not supported")),
            "directive guard tripped on a non-directive identifier: {:?}",
            result.error_strings()
        );
    }

    #[test]
    fn test_non_ts_surface_rejects_sighash_directive() {
        // A .runar.sol surface parser ignores comments, so the guard must fire.
        let src = r#"
            contract Counter {
                // @sighash SINGLE|FORKID
                function unlock() public {}
            }
        "#;
        let joined = parse_source(src, Some("Counter.runar.sol")).error_strings().join("\n");
        assert!(
            joined.contains("@sighash") && joined.contains("#123"),
            "expected @sighash/#123 fail-closed error on .runar.sol, got: {joined}"
        );
    }

    #[test]
    fn test_non_ts_surface_rejects_embed_always_directive() {
        let src = r#"
            module Counter {
                // @embedAlways
                x: u64;
            }
        "#;
        let joined = parse_source(src, Some("Counter.runar.move")).error_strings().join("\n");
        assert!(
            joined.contains("@embedAlways") && joined.contains("#109"),
            "expected @embedAlways/#109 fail-closed error on .runar.move, got: {joined}"
        );
    }

    // -----------------------------------------------------------------------
    // #109 @embedAlways directive detection
    // -----------------------------------------------------------------------

    #[test]
    fn test_embed_always_jsdoc_directive_sets_flag() {
        let src = r#"
            class Meta extends SmartContract {
                readonly pubKeyHash: Ripemd160;
                /** @embedAlways */
                readonly metadataId: ByteString;
                constructor(pubKeyHash: Ripemd160, metadataId: ByteString) {
                    super(pubKeyHash, metadataId);
                    this.pubKeyHash = pubKeyHash;
                    this.metadataId = metadataId;
                }
                public unlock(sig: Sig, pubKey: PubKey) {
                    assert(hash160(pubKey) === this.pubKeyHash);
                    assert(checkSig(sig, pubKey));
                }
            }
        "#;
        let r = parse_source(src, Some("Meta.runar.ts"));
        assert!(r.errors.is_empty(), "unexpected errors: {:?}", r.error_strings());
        let c = r.contract.unwrap();
        let meta = c.properties.iter().find(|p| p.name == "metadataId").unwrap();
        assert!(meta.embed_always, "metadataId should carry embed_always");
        let pkh = c.properties.iter().find(|p| p.name == "pubKeyHash").unwrap();
        assert!(!pkh.embed_always, "un-annotated field must stay unset");
    }

    #[test]
    fn test_embed_always_line_comment_directive() {
        let src = r#"
            class Meta extends SmartContract {
                // @embedAlways
                readonly metadataId: ByteString;
                constructor(metadataId: ByteString) { super(metadataId); this.metadataId = metadataId; }
                public unlock() {}
            }
        "#;
        let r = parse_source(src, Some("Meta.runar.ts"));
        let c = r.contract.unwrap();
        let meta = c.properties.iter().find(|p| p.name == "metadataId").unwrap();
        assert!(meta.embed_always, "line-comment @embedAlways should set flag");
    }

    #[test]
    fn test_embed_always_absent() {
        let src = r#"
            class Meta extends SmartContract {
                readonly metadataId: ByteString;
                constructor(metadataId: ByteString) { super(metadataId); this.metadataId = metadataId; }
                public unlock() {}
            }
        "#;
        let r = parse_source(src, Some("Meta.runar.ts"));
        let c = r.contract.unwrap();
        let meta = c.properties.iter().find(|p| p.name == "metadataId").unwrap();
        assert!(!meta.embed_always);
    }

    // -----------------------------------------------------------------------
    // #123 @sighash directive detection
    // -----------------------------------------------------------------------

    #[test]
    fn test_sighash_directive_single_forkid() {
        let src = r#"
            class C extends SmartContract {
                readonly x: bigint;
                constructor(x: bigint) { super(x); this.x = x; }
                /** @sighash SINGLE|FORKID */
                public unlock() {}
            }
        "#;
        let r = parse_source(src, Some("C.runar.ts"));
        assert!(r.errors.is_empty(), "unexpected errors: {:?}", r.error_strings());
        let c = r.contract.unwrap();
        let m = c.methods.iter().find(|m| m.name == "unlock").unwrap();
        assert_eq!(m.sighash_type, Some(0x43));
    }

    // N-199 (user decision R75): a `@sighash` / `@embedAlways` marker inside
    // the contract class body that is not in the leading comments of the
    // member kind that reads it (method / property) is refused with the shared
    // message, located at the marker's `@` (1-based line, 0-based column as
    // printed).
    //
    // Proves: the Rust TS-surface parser refuses each lost-directive shape the
    // TS reference refuses (sighash-parse.test.ts, "N-199"), with the same text
    // and location, and still accepts attached directives and prose outside the
    // class body.
    // Does not prove: cross-tier agreement (conformance/negatives/
    // n199-lost-directive-parity.test.ts does) or non-ASCII column units.
    #[test]
    fn test_n199_lost_directive_refused() {
        let stateful = |body: &str| format!(
            "import {{ StatefulSmartContract }} from 'runar-lang';\nexport class C extends StatefulSmartContract {{\n  n: bigint;\n  constructor(n: bigint) {{ super(n); this.n = n; }}\n{}\n}}\n",
            body
        );
        let bump = "  public bump(): void { this.addOutput(1000n, this.n); }";
        let cases: Vec<(&str, String, &str)> = vec![
            ("line comment sharing a line with the preceding method", stateful(&format!("  private foo(): void {{}} // @sighash SINGLE|FORKID\n{}", bump)), "@sighash"),
            ("JSDoc sharing a line with the preceding method", stateful(&format!("  private foo(): void {{}} /** @sighash SINGLE|FORKID */\n{}", bump)), "@sighash"),
            ("end of class body", stateful(&format!("{}\n  /** @sighash SINGLE|FORKID */", bump)), "@sighash"),
            ("inside a method body", stateful("  public bump(): void {\n    // @sighash SINGLE|FORKID\n    this.addOutput(1000n, this.n);\n  }"), "@sighash"),
            ("on a property", stateful(&format!("  /** @sighash SINGLE|FORKID */\n  readonly k: bigint = 1n;\n{}", bump)), "@sighash"),
            ("above the constructor", format!("import {{ StatefulSmartContract }} from 'runar-lang';\nexport class C extends StatefulSmartContract {{\n  n: bigint;\n  /** @sighash SINGLE|FORKID */\n  constructor(n: bigint) {{ super(n); this.n = n; }}\n{}\n}}\n", bump), "@sighash"),
            ("@embedAlways sharing a line with the preceding property", "import { SmartContract, assert } from 'runar-lang';\nexport class C extends SmartContract {\n  readonly a: bigint; // @embedAlways\n  readonly tag: bigint;\n  constructor(a: bigint, tag: bigint) { super(a, tag); this.a = a; this.tag = tag; }\n  public go(x: bigint): void { assert(x == this.a); }\n}\n".to_string(), "@embedAlways"),
            ("@embedAlways on a method", "import { SmartContract, assert } from 'runar-lang';\nexport class C extends SmartContract {\n  readonly a: bigint;\n  constructor(a: bigint) { super(a); this.a = a; }\n  /** @embedAlways */\n  public go(x: bigint): void { assert(x == this.a); }\n}\n".to_string(), "@embedAlways"),
        ];
        for (name, src, marker) in &cases {
            let r = parse_source(src, Some("X.runar.ts"));
            let idx = src.find(marker).unwrap();
            let line = src[..idx].matches('\n').count() + 1;
            let col = idx - src[..idx].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let want = format!("X.runar.ts:{}:{}: {}", line, col, lost_directive_message(marker));
            assert_eq!(r.error_strings(), vec![want], "case: {}", name);
        }

        let control = format!("import {{ StatefulSmartContract }} from 'runar-lang';\n// File header prose: this contract uses @sighash SINGLE|FORKID and @embedAlways.\n/** Class doc: `@sighash` lives on bump, `@embedAlways` on tag. */\nexport class C extends StatefulSmartContract {{\n  n: bigint;\n  /** @embedAlways */\n  readonly tag: bigint;\n  constructor(n: bigint, tag: bigint) {{ super(n, tag); this.n = n; this.tag = tag; }}\n  private foo(): void {{}}\n  // @sighash SINGLE|FORKID\n{}\n}}\n", bump);
        let r = parse_source(&control, Some("X.runar.ts"));
        assert!(r.errors.is_empty(), "control: unexpected errors: {:?}", r.error_strings());
        let c = r.contract.unwrap();
        assert_eq!(c.methods.iter().find(|m| m.name == "bump").unwrap().sighash_type, Some(0x43));
        assert!(c.properties.iter().find(|p| p.name == "tag").unwrap().embed_always);
    }

    #[test]
    fn test_sighash_absent_defaults_none() {
        let src = r#"
            class C extends SmartContract {
                readonly x: bigint;
                constructor(x: bigint) { super(x); this.x = x; }
                public unlock() {}
            }
        "#;
        let r = parse_source(src, Some("C.runar.ts"));
        let c = r.contract.unwrap();
        let m = c.methods.iter().find(|m| m.name == "unlock").unwrap();
        assert_eq!(m.sighash_type, None);
    }

    #[test]
    fn test_sighash_on_private_method_errors() {
        let src = r#"
            class C extends SmartContract {
                readonly x: bigint;
                constructor(x: bigint) { super(x); this.x = x; }
                /** @sighash SINGLE|FORKID */
                private helper() {}
                public unlock() {}
            }
        "#;
        let r = parse_source(src, Some("C.runar.ts"));
        let joined = r.error_strings().join("\n");
        assert!(joined.contains("non-public method"), "expected non-public error, got: {joined}");
    }

    #[test]
    fn test_sighash_unknown_flag_errors() {
        let src = r#"
            class C extends SmartContract {
                readonly x: bigint;
                constructor(x: bigint) { super(x); this.x = x; }
                /** @sighash BOGUS|FORKID */
                public unlock() {}
            }
        "#;
        let r = parse_source(src, Some("C.runar.ts"));
        let joined = r.error_strings().join("\n");
        assert!(joined.contains("unknown flag"), "expected unknown-flag error, got: {joined}");
    }

    #[test]
    fn test_sighash_missing_forkid_errors() {
        let src = r#"
            class C extends SmartContract {
                readonly x: bigint;
                constructor(x: bigint) { super(x); this.x = x; }
                /** @sighash SINGLE */
                public unlock() {}
            }
        "#;
        let r = parse_source(src, Some("C.runar.ts"));
        let joined = r.error_strings().join("\n");
        assert!(joined.contains("FORKID is mandatory"), "expected FORKID error, got: {joined}");
    }

    // -----------------------------------------------------------------------
    // Basic P2PKH contract
    // -----------------------------------------------------------------------

    const P2PKH_SOURCE: &str = r#"
        import { SmartContract, assert, Sig, PubKey, Ripemd160, hash160 } from 'runar-lang';

        class P2PKH extends SmartContract {
            readonly pubKeyHash: Ripemd160;

            constructor(pubKeyHash: Ripemd160) {
                super(pubKeyHash);
            }

            public unlock(sig: Sig, pubKey: PubKey) {
                assert(hash160(pubKey) === this.pubKeyHash);
                assert(checkSig(sig, pubKey));
            }
        }
    "#;

    #[test]
    fn test_parse_p2pkh_contract_name() {
        let result = parse(P2PKH_SOURCE, Some("P2PKH.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.expect("should produce a contract");
        assert_eq!(contract.name, "P2PKH");
    }

    #[test]
    fn test_parse_p2pkh_parent_class() {
        let result = parse(P2PKH_SOURCE, Some("P2PKH.runar.ts"));
        let contract = result.contract.unwrap();
        assert_eq!(contract.parent_class, "SmartContract");
    }

    #[test]
    fn test_parse_p2pkh_properties() {
        let result = parse(P2PKH_SOURCE, Some("P2PKH.runar.ts"));
        let contract = result.contract.unwrap();
        assert_eq!(contract.properties.len(), 1);
        assert_eq!(contract.properties[0].name, "pubKeyHash");
        assert!(contract.properties[0].readonly);
        assert!(matches!(
            &contract.properties[0].prop_type,
            TypeNode::Primitive(PrimitiveTypeName::Ripemd160)
        ));
    }

    #[test]
    fn test_parse_p2pkh_constructor() {
        let result = parse(P2PKH_SOURCE, Some("P2PKH.runar.ts"));
        let contract = result.contract.unwrap();
        assert_eq!(contract.constructor.name, "constructor");
        assert_eq!(contract.constructor.params.len(), 1);
        assert_eq!(contract.constructor.params[0].name, "pubKeyHash");
    }

    #[test]
    fn test_parse_p2pkh_methods() {
        let result = parse(P2PKH_SOURCE, Some("P2PKH.runar.ts"));
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 1);
        assert_eq!(contract.methods[0].name, "unlock");
        assert_eq!(contract.methods[0].visibility, Visibility::Public);
        assert_eq!(contract.methods[0].params.len(), 2);
        assert_eq!(contract.methods[0].params[0].name, "sig");
        assert_eq!(contract.methods[0].params[1].name, "pubKey");
    }

    // -----------------------------------------------------------------------
    // Stateful Counter contract
    // -----------------------------------------------------------------------

    const COUNTER_SOURCE: &str = r#"
        import { StatefulSmartContract, assert } from 'runar-lang';

        class Counter extends StatefulSmartContract {
            count: bigint;

            constructor(count: bigint) {
                super(count);
            }

            public increment() {
                this.count++;
                assert(this.count > 0n);
            }
        }
    "#;

    #[test]
    fn test_parse_counter_stateful() {
        let result = parse(COUNTER_SOURCE, Some("Counter.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.expect("should produce a contract");
        assert_eq!(contract.name, "Counter");
        assert_eq!(contract.parent_class, "StatefulSmartContract");
    }

    #[test]
    fn test_parse_counter_mutable_property() {
        let result = parse(COUNTER_SOURCE, Some("Counter.runar.ts"));
        let contract = result.contract.unwrap();
        assert_eq!(contract.properties.len(), 1);
        assert_eq!(contract.properties[0].name, "count");
        assert!(!contract.properties[0].readonly, "count should be mutable");
        assert!(matches!(
            &contract.properties[0].prop_type,
            TypeNode::Primitive(PrimitiveTypeName::Bigint)
        ));
    }

    #[test]
    fn test_parse_counter_increment_method() {
        let result = parse(COUNTER_SOURCE, Some("Counter.runar.ts"));
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 1);
        assert_eq!(contract.methods[0].name, "increment");
        assert_eq!(contract.methods[0].visibility, Visibility::Public);
        assert!(contract.methods[0].params.is_empty());
        assert!(!contract.methods[0].body.is_empty(), "increment body should not be empty");
    }

    // -----------------------------------------------------------------------
    // Multiple methods
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_multiple_methods() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            class Multi extends SmartContract {
                readonly x: bigint;

                constructor(x: bigint) {
                    super(x);
                }

                public methodA(a: bigint) {
                    assert(a > 0n);
                }

                public methodB(b: bigint) {
                    assert(b > 0n);
                }

                private helper(v: bigint) {
                    assert(v > 0n);
                }
            }
        "#;
        let result = parse(source, Some("Multi.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 3);
        assert_eq!(contract.methods[0].name, "methodA");
        assert_eq!(contract.methods[0].visibility, Visibility::Public);
        assert_eq!(contract.methods[1].name, "methodB");
        assert_eq!(contract.methods[1].visibility, Visibility::Public);
        assert_eq!(contract.methods[2].name, "helper");
        assert_eq!(contract.methods[2].visibility, Visibility::Private);
    }

    // -----------------------------------------------------------------------
    // Property with initializer
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_property_with_initializer() {
        let source = r#"
            import { StatefulSmartContract, assert } from 'runar-lang';

            class WithInit extends StatefulSmartContract {
                count: bigint = 0n;

                constructor() {
                    super();
                }

                public check() {
                    assert(this.count === 0n);
                }
            }
        "#;
        let result = parse(source, Some("WithInit.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.properties.len(), 1);
        assert!(
            contract.properties[0].initializer.is_some(),
            "property should have an initializer"
        );
    }

    // -----------------------------------------------------------------------
    // Error handling
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_no_contract_class_error() {
        let source = r#"
            class NotAContract {
                doSomething() {}
            }
        "#;
        let result = parse(source, Some("bad.runar.ts"));
        assert!(result.contract.is_none(), "should not produce a contract");
        assert!(
            result.errors.iter().any(|e| e.message.contains("No class extending SmartContract")),
            "should report missing SmartContract error, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_parse_syntax_error() {
        let source = "class { this is not valid }}}}}";
        let result = parse(source, Some("bad.runar.ts"));
        assert!(
            !result.errors.is_empty(),
            "should report parse errors for invalid syntax"
        );
    }

    #[test]
    fn test_parse_empty_source_error() {
        let source = "";
        let result = parse(source, Some("empty.runar.ts"));
        assert!(result.contract.is_none());
        assert!(
            result.errors.iter().any(|e| e.message.contains("No class extending SmartContract")),
            "empty source should report no contract found, got: {:?}",
            result.errors
        );
    }

    // -----------------------------------------------------------------------
    // Expressions: binary, unary, ternary, member access
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_binary_expressions() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            class BinOps extends SmartContract {
                readonly x: bigint;

                constructor(x: bigint) {
                    super(x);
                }

                public check(a: bigint, b: bigint) {
                    const sum = a + b;
                    const diff = a - b;
                    const prod = a * b;
                    assert(sum > 0n);
                }
            }
        "#;
        let result = parse(source, Some("BinOps.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        let body = &contract.methods[0].body;
        // Should have at least 3 variable declarations and 1 assert
        assert!(body.len() >= 4, "expected at least 4 statements, got {}", body.len());
    }

    #[test]
    fn test_parse_ternary_expression() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            class Ternary extends SmartContract {
                readonly x: bigint;

                constructor(x: bigint) {
                    super(x);
                }

                public check(a: bigint) {
                    const result = a > 0n ? 1n : 0n;
                    assert(result === 1n);
                }
            }
        "#;
        let result = parse(source, Some("Ternary.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        // Find the ternary in the first variable declaration
        if let Statement::VariableDecl { init, .. } = &contract.methods[0].body[0] {
            assert!(
                matches!(init, Expression::TernaryExpr { .. }),
                "expected ternary expression, got {:?}",
                init
            );
        } else {
            panic!("expected VariableDecl as first statement");
        }
    }

    // -----------------------------------------------------------------------
    // parse_source dispatch
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_source_ts_dispatch() {
        // parse_source with .runar.ts should use the TS parser
        let result = parse_source(P2PKH_SOURCE, Some("P2PKH.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.expect("should produce a contract via TS parser");
        assert_eq!(contract.name, "P2PKH");
    }

    #[test]
    fn test_parse_source_default_dispatch() {
        // parse_source with no extension hint should default to TS parser
        let result = parse_source(P2PKH_SOURCE, None);
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        assert!(result.contract.is_some());
    }

    // -----------------------------------------------------------------------
    // For loop
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_for_loop() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            class Loop extends SmartContract {
                readonly x: bigint;

                constructor(x: bigint) {
                    super(x);
                }

                public check() {
                    let sum = 0n;
                    for (let i = 0n; i < 10n; i++) {
                        sum += i;
                    }
                    assert(sum === 45n);
                }
            }
        "#;
        let result = parse(source, Some("Loop.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        let body = &contract.methods[0].body;
        // Should contain a ForStatement
        let has_for = body.iter().any(|s| matches!(s, Statement::ForStatement { .. }));
        assert!(has_for, "should contain a ForStatement, got: {:?}", body);
    }

    // -----------------------------------------------------------------------
    // If-else
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_if_else() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            class IfElse extends SmartContract {
                readonly x: bigint;

                constructor(x: bigint) {
                    super(x);
                }

                public check(a: bigint) {
                    if (a > 0n) {
                        assert(a > 0n);
                    } else {
                        assert(a === 0n);
                    }
                }
            }
        "#;
        let result = parse(source, Some("IfElse.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        let body = &contract.methods[0].body;
        let has_if = body.iter().any(|s| matches!(s, Statement::IfStatement { .. }));
        assert!(has_if, "should contain an IfStatement");
    }

    // -----------------------------------------------------------------------
    // Exported contract class
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_exported_contract() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            export class Exported extends SmartContract {
                readonly val: bigint;

                constructor(val: bigint) {
                    super(val);
                }

                public check() {
                    assert(this.val > 0n);
                }
            }
        "#;
        let result = parse(source, Some("Exported.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.expect("exported class should be found");
        assert_eq!(contract.name, "Exported");
    }

    // N-062: `export default class X extends SmartContract` must be accepted,
    // same as `class X ...` and `export class X ...`. Pre-fix, the parser only
    // recognized `Stmt::Decl(Decl::Class)` and `ModuleDecl::ExportDecl`, so an
    // export-default contract (the only class in the file) fell through to
    // "No class extending ... found" even though the TS reference (which just
    // calls `sourceFile.getClasses()`, export-agnostic) compiles it fine.
    //
    // Proves: a lone `export default class` contract parses with no errors
    // and the right contract name.
    // Does not prove: codegen bytes match the TS reference for this shape
    // (covered by the `EXPORT_DEFAULT` shape added to
    // `n011-ts-class-selection-vm.test.ts`), or anonymous `export default
    // class extends SmartContract { ... }` (no name at all) — out of scope
    // for this item.
    #[test]
    fn test_parse_export_default_contract() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            export default class Exported extends SmartContract {
                readonly val: bigint;

                constructor(val: bigint) {
                    super(val);
                }

                public check() {
                    assert(this.val > 0n);
                }
            }
        "#;
        let result = parse(source, Some("Exported.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.expect("export-default class should be found");
        assert_eq!(contract.name, "Exported");
    }

    // N-062: the previous implementation ran two separate passes — all plain
    // `class X ...` declarations first, then all exported declarations,
    // regardless of where either actually appears in the file — so an
    // exported class occurring BEFORE a plain class in the source could still
    // win the "keep the last match" tie-break, contradicting the TS reference
    // (which walks `sourceFile.getClasses()` in document order and keeps
    // whichever matching class it sees last).
    //
    // Here `export class B` appears first and plain `class A` appears second;
    // the TS reference, scanning in document order, keeps `A`. Pre-fix, Rust's
    // non-exported-pass-then-exported-pass order always overwrote with the
    // exported class last, keeping `B` — the wrong one.
    //
    // Proves: with two valid contract classes, Rust keeps the one that is
    // LAST in source order (matching the TS reference), not the one found by
    // whichever internal pass runs last.
    // Does not prove: the diagnostic's reported location, or behavior with
    // more than two valid classes (covered by existing `THREE_VALID`-style
    // coverage in n011-ts-class-selection-vm.test.ts).
    #[test]
    fn test_export_order_keeps_last_in_source_order() {
        let source = r#"
            import { SmartContract, assert } from 'runar-lang';

            export class B extends SmartContract {
                constructor() {
                    super();
                }

                public unlock(x: bigint) {
                    assert(x === 1n);
                }
            }

            class A extends SmartContract {
                constructor() {
                    super();
                }

                public unlock(x: bigint) {
                    assert(x === 2n);
                }
            }
        "#;
        let result = parse(source, Some("Order.runar.ts"));
        assert!(
            result.errors.iter().any(|e| e.message.contains("Only one SmartContract subclass is allowed per file")),
            "expected the 'only one' diagnostic: {:?}", result.errors
        );
        let contract = result.contract.expect("a contract should still be selected");
        assert_eq!(contract.name, "A", "should keep the LAST class in source order, matching the TS reference");
    }

    // -----------------------------------------------------------------------
    // Type parsing
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_various_param_types() {
        let source = r#"
            import { SmartContract, assert, PubKey, Sig, ByteString, Sha256 } from 'runar-lang';

            class TypeTest extends SmartContract {
                readonly h: Sha256;

                constructor(h: Sha256) {
                    super(h);
                }

                public check(sig: Sig, pubKey: PubKey, data: ByteString, flag: boolean) {
                    assert(flag);
                }
            }
        "#;
        let result = parse(source, Some("TypeTest.runar.ts"));
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        let params = &contract.methods[0].params;
        assert_eq!(params.len(), 4);
        assert!(matches!(&params[0].param_type, TypeNode::Primitive(PrimitiveTypeName::Sig)));
        assert!(matches!(&params[1].param_type, TypeNode::Primitive(PrimitiveTypeName::PubKey)));
        assert!(matches!(&params[2].param_type, TypeNode::Primitive(PrimitiveTypeName::ByteString)));
        assert!(matches!(&params[3].param_type, TypeNode::Primitive(PrimitiveTypeName::Boolean)));
    }
}
