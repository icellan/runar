//! Structured compiler diagnostics.
//!
//! Provides a `Diagnostic` type that mirrors the TypeScript compiler's
//! `CompilerDiagnostic` type: `{ message, loc?, severity }`.

use super::ast::{SourceLocation, TypeNode};
use std::fmt;

/// Severity levels for compiler diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub enum Severity {
    Error,
    Warning,
}

/// A single compiler diagnostic (error or warning).
#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub message: String,
    pub loc: Option<SourceLocation>,
    pub severity: Severity,
}

impl Diagnostic {
    /// Create a new diagnostic.
    pub fn new(message: impl Into<String>, severity: Severity, loc: Option<SourceLocation>) -> Self {
        Self {
            message: message.into(),
            loc,
            severity,
        }
    }

    /// Create an error diagnostic.
    pub fn error(message: impl Into<String>, loc: Option<SourceLocation>) -> Self {
        Self::new(message, Severity::Error, loc)
    }

    /// Create a warning diagnostic.
    pub fn warning(message: impl Into<String>, loc: Option<SourceLocation>) -> Self {
        Self::new(message, Severity::Warning, loc)
    }

    /// Format the diagnostic with optional file:line:column prefix.
    ///
    /// `loc.column` follows the AST's SourceLocation convention (1-based,
    /// F-337 / F-341; 0 = untracked), but the PRINTED column is 0-based
    /// (N-078, R88a), the same conversion codegen/emit.rs makes for source
    /// maps. A position in the first column (internal 1) prints `:0`.
    pub fn format_message(&self) -> String {
        if let Some(ref loc) = self.loc {
            if !loc.file.is_empty() {
                if loc.column > 0 {
                    return format!("{}:{}:{}: {}", loc.file, loc.line, loc.column - 1, self.message);
                }
                return format!("{}:{}: {}", loc.file, loc.line, self.message);
            }
        }
        self.message.clone()
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.format_message())
    }
}

/// F-011's shared diagnostic (the TS reference's `UNTERMINATED_STRING_LITERAL`):
/// every hand-written tokenizer emits it, at the opening quote, for a quoted
/// literal that reaches a line break or end of file before its closing quote.
/// On `.runar.rs`, for Python triple-quoted strings and for `.runar.go`
/// backtick raw strings, which may span lines, only end of file counts.
/// F-0260: a local declaration with no initializer (Solidity `int fee;`,
/// Python bare annotation `fee: Bigint`) is refused. spec/grammar.md's
/// VariableDeclaration production requires `= Expression`; the text is the
/// TS reference's verbatim. Defaulting the local to 0 instead turned
/// `assert(paid >= fee)` into `paid >= 0`.
pub fn missing_initializer_message(name: &str) -> String {
    format!("Variable '{}' must have an initializer", name)
}

/// F-0775: `true` or `false` read as a value in .runar.py. Python has only
/// `True` and `False`; four tiers took the lowercase name for the literal and
/// three left it undefined.
pub const PY_LOWERCASE_BOOL: &str = "true and false are not Python names: write True or False";

/// F-0723: `vector<T>` in .runar.move. A script value has no dynamic length:
/// one tier read the type as T, five as ByteString for any T, and one refused
/// it.
pub const MOVE_NO_VECTOR: &str = "vector<T> is not supported in .runar.move: use ByteString for bytes or FixedArray<T, N> for an array";

/// F-0717: `/*` in .runar.zig. Zig has no block comments, and an unclosed one
/// hid the rest of the file.
pub const ZIG_BLOCK_COMMENT: &str = "Zig has no block comments: use // on each line";

/// F-0717: a token that continues an expression at the start of a line in
/// .runar.go. Go ends the statement at the line break, so `b := a` with `+ 1`
/// below is not `a + 1`. The four tiers without automatic semicolons read it
/// as one statement.
pub const GO_LINE_BREAK: &str = "Go ends the statement at the line break before this token: put the operator at the end of the line above";

/// F-0717: two statements on one line of .runar.go without a `;` between
/// them.
pub const GO_GLUED_STATEMENTS: &str = "expected ';' or a line break between statements";

/// F-0717: a `return` in .runar.go with its value on a later line.
pub const GO_RETURN_LINE_BREAK: &str = "Go ends the return statement at the line break: put the value on the same line as return";

/// F-0793: a `const` declaration inside a .runar.go method.
pub const GO_LOCAL_CONST: &str = "const is not supported in a .runar.go method: declare the value with := or var";

/// F-0038: `var ( ... )` inside a .runar.go method.
pub const GO_VAR_GROUP: &str = "var ( ... ) is not supported in a .runar.go method: write one var statement per name";

/// F-0717: a `,` before the closing `)` or `]` in .runar.sol. Solidity refuses it.
pub const SOL_TRAILING_COMMA: &str = "a trailing comma is not allowed in .runar.sol";

/// F-0793: `for (let i = ...`, `for (let int i = ...` or `for (const i = ...` in .runar.sol.
pub const SOL_FOR_TYPE: &str = "declare the loop variable with its type, as in for (int i = 0; ...)";

/// X-0014: `None` used as a value in .runar.py (`fee = None`, `f(None)`,
/// `return None`, `x == None`, a property `= None`) is refused. Rúnar has no
/// null value; mapping `None` to 0 turned `fee = None; assert(paid >= fee)`
/// into `paid >= 0`. The `-> None` return annotation is not a value and stays
/// legal.
pub const PY_NONE_VALUE: &str = "None is not supported: Rúnar has no null value; initialise with an explicit value";

/// F-0424: source before or after the one contract of a .runar.zig, .runar.sol
/// or .runar.move file, and a stray closing bracket at the top level of a
/// .runar.rs file, used to be skipped, so a method written there was lost.
pub const OUTSIDE_CONTRACT: &str = "unexpected source outside the contract: a contract file holds exactly one contract";

/// F-0424: a second struct in a .runar.move module replaced the first one.
pub const MOVE_SECOND_STRUCT: &str = "more than one struct in the module: a contract module holds exactly one struct";

/// F-0484: the error code of a .runar.move assert is not compiled. Any expression
/// was accepted there, so a check_sig written there was not in the script.
pub const MOVE_ASSERT_CODE: &str = "the error code of a Move assert must be an integer literal";

/// F-0484: `assert_eq!` has no error code; four tiers accepted one.
pub const MOVE_ASSERT_EQ_CODE: &str = "assert_eq! takes two arguments, without an error code";

/// F-0455: &mut on a value parameter of a .runar.move function was dropped, and the
/// TypeScript and Go tiers made the contract stateful for it.
pub const MOVE_MUT_PARAM: &str = "&mut on a parameter that is not the contract receiver: a method gets a copy, so its writes do not reach the caller";

/// F-0483: a second visibility keyword on a .runar.sol function was skipped, so a
/// function also marked private became a spending entry point.
pub const SOL_SECOND_VISIBILITY: &str = "more than one visibility on a function: write exactly one of public, private, external or internal";

/// F-0484: the second argument of a .runar.sol require was parsed and dropped, so
/// a checkSig written there was not in the script.
pub const SOL_REQUIRE_ARGS: &str = "require takes one argument: a second one, such as an error message, is not supported";

/// F-0424: anything else in a .runar.move module, such as a misspelled `public`,
/// was skipped, so a method written there was lost.
pub const MOVE_UNKNOWN_ITEM: &str = "unexpected source in the module: a contract module holds only use lines, one struct and functions";

/// F-0424: a function outside the contract's `impl` block in a .runar.rs file was
/// skipped, so a method written there was lost.
pub const RUST_OUTSIDE_FUNCTION: &str = "function outside the contract's impl block: a method written there would not be part of the contract";

/// F-0424: a .runar.zig struct without the marker is not a contract.
pub const ZIG_MISSING_CONTRACT_MARKER: &str = "missing 'pub const Contract = runar.SmartContract;' or 'runar.StatefulSmartContract;'";

/// F-0427: `as` on a .runar.py import line is refused unless both names mean
/// the same built-in (`py_import_alias_renames`). Import lines are otherwise not
/// read, so `from runar import sha256 as hash160` compiled `hash160(x)` to
/// OP_HASH160 while Python calls sha256.
pub const PY_IMPORT_ALIAS: &str = "import aliases that rename what they import are not supported: Rúnar resolves built-ins by name, so the alias would not mean the imported name; import it without 'as'";

/// False for `require_output_p2pkh as requireOutputP2PKH` (one name in two
/// spellings) and for `bool_cast as bool`, the Python package's name for `bool`.
/// The first letters must agree in case: `Sha256` is a type and `sha256` a hash.
pub fn py_import_alias_renames(name: &str, alias: &str) -> bool {
    let fold = |s: &str| {
        let s = s.replace('_', "");
        s.chars().next().map(|c| (c, s.to_lowercase()))
    };
    fold(name) != fold(alias) && !(name == "bool_cast" && alias == "bool")
}

pub const UNTERMINATED_STRING_LITERAL: &str = "unterminated string literal";

/// F-0016: a `/*` comment that reaches end of input without its `*/`, on the
/// hand-written .runar.go and .runar.java surfaces.
pub const UNTERMINATED_BLOCK_COMMENT: &str = "unterminated block comment";

/// N-121's refusal (user decision R85; the TS reference's `OPTIONAL_CHAINING`)
/// of a `.runar.ts` `?.`, located at the `?`. Only the first `?.` in a file is
/// reported.
pub const OPTIONAL_CHAINING: &str = "optional chaining '?.' is not supported";

/// F-203: a .runar.py string or bytes escape CPython does not define for that
/// literal kind, a `\x` without two hex digits, an octal escape above 0o377,
/// or a str `\N` / `\u` / `\U` escape the surface does not support (the TS
/// reference's `invalidEscapeSequenceMessage`). `escape` is the backslash plus
/// the escape letter, or the whole octal escape.
pub fn invalid_escape_sequence_message(escape: &str) -> String {
    format!("invalid escape sequence '{}'", escape)
}

/// F-203: CPython's refusal of a non-ASCII character inside b'..' / b"..".
pub const PY_BYTES_NON_ASCII: &str = "bytes can only contain ASCII literal characters";

/// F-026: a .runar.zig call argument list or array literal whose elements are
/// not separated by commas (the TS reference's `ZIG_LIST_COMMA`).
pub const ZIG_LIST_COMMA: &str = "expected ',' between list elements";

/// N-410: a .runar.zig struct-body token that is not a `pub const Contract`
/// marker, a method or a `name:` field (the TS reference's
/// `unexpectedStructBodyTokenMessage`). It used to be skipped.
pub fn unexpected_struct_body_token_message(token: &str) -> String {
    format!("Unexpected token in struct body: '{}'", token)
}

/// N-410: a .runar.zig struct-init field without its leading `.` (the TS
/// reference's `ZIG_STRUCT_INIT_DOT`).
pub const ZIG_STRUCT_INIT_DOT: &str = "expected '.' before struct-init field name";

/// F-026: a second .runar.py statement on the same line (the TS reference's
/// `PY_STATEMENT_LINE_BREAK`).
pub const PY_STATEMENT_LINE_BREAK: &str = "expected a line break between statements";

/// The TS reference's refusal of a Java char literal.
pub const JAVA_CHAR_LITERAL: &str = "char literals are unsupported in Rúnar Java contracts";

/// N-053's refusal of a .runar.rb / .runar.py statement whose first token can
/// begin neither a statement nor an expression (the TS reference's
/// `unsupportedStatementMessage`). `token` is the token's source text.
pub fn unsupported_statement_message(token: &str) -> String {
    format!("Unsupported statement starting with '{}'", token)
}

/// F-0916's refusal of a second comparison operator in one .runar.py
/// comparison (the TS reference's PY_CHAINED_COMPARISON).
pub const PY_CHAINED_COMPARISON: &str =
    "chained comparison: Python reads `a == b == c` as `a == b and b == c`; add parentheses or `and`";

/// F-0296's refusal of an unparenthesised expression that the host language of
/// a surface groups differently than the shared precedence ladder does (the TS
/// reference's `hostPrecedenceMessage`).
pub fn host_precedence_message(ext: &str, host: &str, expr: &str) -> String {
    format!(
        "ambiguous operator precedence in {ext}: `{expr}` groups differently in {host} \
         than in Rúnar's other surfaces; add parentheses"
    )
}

/// N-004's refusal of a .runar.rb class-body token that is not `prop`,
/// `runar_public`, `params`, `def` or a bare `private` / `public` marker (the
/// TS reference's `unexpectedClassBodyTokenMessage`). It used to be skipped,
/// so an indented `=begin` (lexed as `=`, `begin`) let a "commented-out"
/// method become the only spend path.
pub fn unexpected_class_body_token_message(token: &str) -> String {
    format!("Unexpected token in class body: '{}'", token)
}

/// N-004's refusal of the first token after a .runar.rb class's `end` (the TS
/// reference's `unexpectedTokenAfterClassMessage`).
pub fn unexpected_token_after_class_message(token: &str) -> String {
    format!("Unexpected token after class end: '{}'", token)
}

/// F-0035's refusal (the TS reference's `parameterRebindInBlockMessage`).
/// `.runar.py` and `.runar.rb` have no declaration keyword, so a plain
/// `name = expr` whose name is not yet a local of the method declares one. When
/// the name is a parameter and the statement sits in an if branch or a loop
/// body, that declaration is block-local and reads after the block see the
/// caller's argument. `name` is the parameter as written in the source.
pub fn parameter_rebind_in_block_message(name: &str) -> String {
    format!(
        "'{}' is a method parameter, and this format has no declaration keyword: \
         assigning to it inside an if branch or loop body would declare a new block-local variable \
         and leave the parameter unchanged after the block. \
         Copy the parameter into a local variable before the block and assign to that instead.",
        name
    )
}

/// F-0429's refusal (the TS reference's `danglingRubyMethodDirectiveMessage`).
/// A `.runar.rb` `runar_public` or `params` line that is not followed by the
/// `def` it describes: kept pending across a `prop`, a bare `private` /
/// `public` marker or the end of the class, it made a later helper a public
/// spending path. `directive` is `runar_public` or `params`.
pub fn dangling_ruby_method_directive_message(directive: &str) -> String {
    format!(
        "'{}' must be followed directly by the 'def' of the method it describes \
         (only 'runar_public', 'params' or 'runar_sighash' may come between); \
         a 'prop', a 'private' or 'public' marker, or the end of the class in between leaves it attached to no method. \
         Move it to the line above the method it describes.",
        directive
    )
}

/// F-0432's refusal (the TS reference's `PY_FROMHEX_STRING_LITERAL`):
/// `.runar.py` `bytes.fromhex(...)` takes exactly one str literal.
pub const PY_FROMHEX_STRING_LITERAL: &str = "expected a string literal in bytes.fromhex()";

/// F-0428's refusal (the TS reference's `loopVariableRebindMessage`). A
/// `.runar.py` / `.runar.rb` `for` loop whose variable already names a
/// parameter or a local of the method: Python and Ruby keep the last iterated
/// value bound after the loop, while Rúnar scopes the loop variable to the
/// unrolled body, so a read after the loop saw the old value. `name` is the
/// loop variable as written in the source.
pub fn loop_variable_rebind_message(name: &str) -> String {
    format!(
        "for-loop variable '{}' already names a parameter or local variable of this method, or a property of the contract: \
         Python and Ruby keep the last iterated value in it after the loop, but Rúnar scopes the loop variable \
         to the loop body, so a read after the loop would see the old value. \
         Give the loop variable a name of its own.",
        name
    )
}

/// N-050's refusal of a static or class-level method (the TS reference's
/// `staticMethodMessage`): `static` on .runar.ts / .runar.java,
/// `@staticmethod` / `@classmethod` on .runar.py, `def self.m` on .runar.rb,
/// and a `pub fn` without a self receiver on .runar.rs / .runar.zig. `name` is
/// the method name as written in the source.
pub fn static_method_message(name: &str) -> String {
    format!("static methods are not allowed in Rúnar contracts; method '{}' is declared static", name)
}

/// F-0362 (round 2): type arguments after `new` in .runar.java. Generic array
/// creation is not legal Java (javac: "generic array creation"), and the
/// arguments used to be skipped.
pub const JAVA_GENERIC_NEW: &str =
    "type arguments are not supported after 'new' (generic array creation is not legal Java)";

/// F-0426: a .runar.java string literal outside `fromHex("...")` and `asm("...", ...)`.
/// Java reads it as text; it used to compile as hex bytes.
pub const JAVA_BARE_STRING: &str =
    "bare String literals are not allowed in contracts; use ByteString.fromHex(\"...\")";

/// F-0363: a .runar.java `x.fromHex("...")` whose receiver is not a Rúnar
/// byte-string type (`T` or `runar.lang.types.T`). The literal fold used to
/// erase any receiver, so `pk.fromHex("..")` or `Foo.fromHex("..")` compiled
/// as the bare literal.
pub const JAVA_FROM_HEX_RECEIVER: &str =
    "fromHex(\"...\") is only supported on a Rúnar byte-string type, e.g. ByteString.fromHex(\"...\")";

/// F-0760: a .runar.java method declared without a body (`void f(...);`,
/// abstract or not). It used to be given an empty body by TS, Go, Zig and Java.
pub fn java_method_without_body_message(name: &str) -> String {
    format!("method '{}' has no body; a .runar.java method must be declared with a body", name)
}

/// F-0758: a top-level declaration after the .runar.java contract class. A
/// .runar.java file declares exactly one class; anything after the contract
/// class's closing brace used to be silently discarded.
pub const JAVA_EXTRA_TOP_LEVEL_DECLARATION: &str =
    "only one class declaration is allowed in a .runar.java file; nothing may follow the contract class";

/// F-0789: the Java `assert` keyword statement in a .runar.java method body.
/// The Rúnar Java subset has no assertion statement (docs/formats/java.md);
/// assertions are assertThat(...).
pub const JAVA_ASSERT_STATEMENT: &str =
    "the Java 'assert' statement is not supported in Rúnar contracts; use assertThat(...)";

/// F-0284: a method whose AST name is `constructor` on any surface but
/// .runar.java (which has its own sentence, F-0358). `constructor` is the AST
/// name of the real constructor, so stack lowering and emit dropped the method
/// by name (an empty script when it was the only one), or the parser installed
/// it in place of the real constructor.
pub const METHOD_NAMED_CONSTRUCTOR: &str =
    "a method named 'constructor' is not allowed: the name is reserved for the contract constructor";

/// F-0358: an ordinary .runar.java method named `constructor`. `constructor`
/// is the AST name of the real constructor, so such a method was installed as
/// the constructor (Go, Python) or dropped from the method list (TS, Rust,
/// Ruby, Java) while Zig kept it. The constructor is declared with the class
/// name.
pub const JAVA_METHOD_NAMED_CONSTRUCTOR: &str =
    "a method named 'constructor' is not allowed in .runar.java; declare the constructor with the class name";

/// F-0340 / F-0359: a `static` field on .runar.java. A static field lives on
/// the class, not the instance, so it is not a contract property; it used to
/// become an ordinary property (a synthesized constructor parameter, or
/// mutable state when stateful). `name` is the field name as written.
pub fn static_field_message(name: &str) -> String {
    format!("static fields are not allowed in Rúnar contracts; field '{}' is declared static", name)
}

/// F-0255: a `public` get/set accessor on .runar.ts (the TS reference's
/// publicAccessorMessage). An accessor is never a contract method; a `public`
/// one reads as a spending path that would not exist.
pub fn public_accessor_message(name: &str) -> String {
    format!(
        "accessor '{}' is declared public: a get/set accessor is not a contract method \
         and never a spending entry point; declare a public method instead",
        name
    )
}

/// N-331's refusal of a method whose RETURN-type annotation names a type that
/// is not a Rúnar type (the TS reference's `checkReturnType`). The AST keeps no
/// return type, so every surface parser calls this where the annotation is
/// spelled. `None` for any other type; `unknown` is the missing-annotation
/// placeholder, diagnosed elsewhere.
///
/// N-332: when `is_public`, any non-void return type is also refused -- public
/// methods are spending entry points and return void (spec/grammar.md:161).
pub fn unknown_return_type_message(t: &TypeNode, method: &str, is_public: bool) -> Option<String> {
    match t {
        TypeNode::Custom(name) if name == "unknown" => None,
        TypeNode::Custom(name) => Some(format!(
            "Type '{}' of the return value of method '{}' is not a Rúnar type",
            name, method
        )),
        TypeNode::Primitive(super::ast::PrimitiveTypeName::Void) => None,
        _ if is_public => Some(public_return_type_message(method)),
        _ => None,
    }
}

/// D12 FE-F4: the declared return type a method node carries, or `None` when
/// the declaration names no usable Rúnar type (an unknown name is refused by
/// `unknown_return_type_message`; the `unknown` placeholder means "not
/// given").
pub fn declared_return_type(t: &TypeNode) -> Option<TypeNode> {
    match t {
        TypeNode::Custom(_) => None,
        _ => Some(t.clone()),
    }
}

/// N-332's refusal of a PUBLIC method that declares a non-void return type (the
/// TS reference's `publicReturnTypeMessage`).
pub fn public_return_type_message(method: &str) -> String {
    format!(
        "Public method '{}' must not declare a return type: public methods are spending entry points and return void (spec/grammar.md:161)",
        method
    )
}

/// N-023's (R49) refusal, on the .runar.java surface, of an assignment (=,
/// op=, ++, --) to a bare property name that no local or parameter shadows
/// (the TS reference's `bareJavaPropertyAssignmentMessage`). In Java that bare
/// name IS the field.
pub fn bare_java_property_assignment_message(name: &str) -> String {
    format!("bare assignment to property '{name}' is not allowed; write `this.{name} = ...`")
}

/// A tokenizer diagnostic at 1-based `line` / 0-based `column` of `file`.
/// The location is stored in the AST's 1-based column convention, which
/// `format_message` prints back 0-based (N-078).
pub fn lex_error(message: &str, file: &str, line: usize, column: usize) -> Diagnostic {
    Diagnostic::error(
        message,
        Some(SourceLocation { file: file.to_string(), line, column: column + 1 }),
    )
}

/// Like [`lex_error`], for a tokenizer that tracks only a char index.
pub fn lex_error_at_index(message: &str, file: &str, chars: &[char], idx: usize) -> Diagnostic {
    let before = &chars[..idx.min(chars.len())];
    let line = 1 + before.iter().filter(|&&c| c == '\n').count();
    let column = before.iter().rev().take_while(|&&c| c != '\n').count();
    lex_error(message, file, line, column)
}

/// F-337: the (1-based line, 1-based column) of each char index in `starts`
/// — the AST's SourceLocation convention (codegen/emit.rs converts to the
/// source map's 0-based column). `starts` must be non-decreasing.
pub fn char_index_positions(chars: &[char], starts: &[usize]) -> Vec<(usize, usize)> {
    let (mut line, mut line_start, mut scanned) = (1usize, 0usize, 0usize);
    starts
        .iter()
        .map(|&idx| {
            let idx = idx.min(chars.len());
            while scanned < idx {
                if chars[scanned] == '\n' {
                    line += 1;
                    line_start = scanned + 1;
                }
                scanned += 1;
            }
            (line, idx - line_start + 1)
        })
        .collect()
}

/// Refusal of a get/set accessor or a static property of a .runar.ts contract
/// that may hold a check (a call, throw or new): it is ignored. `what`:
/// "accessor 'n'" or "static property 'n'". Shared wording, all seven tiers.
pub fn call_in_ignored_member_message(what: &str) -> String {
    format!("{} may hold a check (a call, throw or new), but it is not part of the contract and never runs: the check would be dropped. Declare a method instead", what)
}

/// F-1450: the refusal of an unsigned integer type name on the .runar.rs and
/// .runar.zig surfaces, or None for any other name. Every Script integer is
/// signed and nothing checks its range, so a `u64` would accept -1.
pub fn unsigned_type_message(name: &str) -> Option<String> {
    let width = name.strip_prefix('u')?;
    (width == "size" || (!width.is_empty() && width.bytes().all(|b| b.is_ascii_digit()))).then(|| {
        format!("unsigned integer type '{}' is not supported: Script integers are signed, so a negative value would pass; use i64 or Bigint and assert the range", name)
    })
}

/// Refusal of a .runar.ts method declaration without `{ ... }`.
pub fn method_without_body_message(name: &str) -> String {
    format!("method '{}' has no body, so nothing would be compiled for it", name)
}

/// F-0176: shared wording, all seven tiers.
pub const NON_IDENTIFIER_MEMBER_NAME: &str =
    "a class member name must be an identifier: quoted, numeric and computed member names are not supported";

/// F-0269's refusal of a .runar.ts class member the contract AST has no place
/// for (the TS reference's unsupportedClassMemberMessage).
pub fn unsupported_class_member_message(kind: &str) -> String {
    format!("unsupported class member: {}. A contract class holds only properties, a constructor and methods", kind)
}
