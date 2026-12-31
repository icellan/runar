"""Structured compiler diagnostics."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from runar_compiler.frontend.ast_nodes import CustomType, PrimitiveType, SourceLocation


class Severity:
    ERROR = "error"
    WARNING = "warning"


@dataclass
class Diagnostic:
    """A single compiler diagnostic (error or warning)."""
    message: str
    severity: str  # Severity.ERROR or Severity.WARNING
    loc: Optional[SourceLocation] = None

    def format_message(self) -> str:
        """Format with optional file:line:column prefix.

        The column is 0-based (N-078, R88a), so column 0 is a real position
        and prints as ``:0``; only an unknown line (0) drops the column.
        """
        if self.loc and self.loc.file:
            if self.loc.line > 0:
                return f"{self.loc.file}:{self.loc.line}:{self.loc.column}: {self.message}"
            return f"{self.loc.file}:{self.loc.line}: {self.message}"
        return self.message

    def __str__(self) -> str:
        return self.format_message()


# F-011's shared diagnostic (the TS reference's UNTERMINATED_STRING_LITERAL):
# every hand-written tokenizer emits it, at the opening quote, for a quoted
# literal that reaches a line break or end of file before its closing quote.
# On .runar.rs, for Python triple-quoted strings and for .runar.go backtick
# raw strings, which may span lines, only end of file counts.
UNTERMINATED_STRING_LITERAL = "unterminated string literal"

# F-0183: a .runar.rs or .runar.move block comment still open at end of file
# (those block comments nest, as in rustc and the Move compiler), reported at
# the outermost opener.
UNTERMINATED_BLOCK_COMMENT = "unterminated block comment"

# N-121 (user decision R85; the TS reference's OPTIONAL_CHAINING): a .runar.ts
# ``?.``, located at the ``?``. Only the first ``?.`` in a file is reported.
OPTIONAL_CHAINING = "optional chaining '?.' is not supported"

# F-203 (the TS reference's invalidEscapeSequenceMessage): a .runar.py string
# or bytes escape CPython does not define for that literal kind, a ``\x`` not
# followed by two hex digits, an octal escape above 0o377, or (in a plain
# string) ``\N{..}`` / ``\u`` / ``\U``, which the surface does not support.
# ``escape`` is the backslash plus the escape letter, or the whole octal escape.
def invalid_escape_sequence_message(escape: str) -> str:
    return f"invalid escape sequence '{escape}'"


# F-203: CPython's refusal of a non-ASCII character inside b'..' / b"..".
PY_BYTES_NON_ASCII = "bytes can only contain ASCII literal characters"

# F-026: a .runar.zig call argument list or array literal whose elements are
# not separated by commas (the TS reference's ZIG_LIST_COMMA).
# N-448 (user decision R174): a bare, non-empty string literal used as a
# ByteString value on .runar.go / .runar.zig is refused -- natively it is ASCII
# text but the compiler reads it as hex. Every tier emits these verbatim, at
# the literal's opening quote.
def go_bare_string_literal_message(lit: str) -> str:
    return (
        f'bare string literal "{lit}" is ambiguous in .runar.go source: natively it is ASCII text '
        f'but the compiler reads it as hex \u2014 write runar.HexToBytes("{lit}") for hex bytes '
        f'or runar.ByteString("{lit}") for the text'
    )


def zig_bare_string_literal_message(lit: str) -> str:
    return (
        f'bare string literal "{lit}" is ambiguous in .runar.zig source: natively it is ASCII text '
        f'but the compiler reads it as hex \u2014 write runar.hexToBytes("{lit}") for hex bytes'
    )


ZIG_LIST_COMMA = "expected ',' between list elements"

# F-026: a second .runar.py statement on the same line (the TS reference's
# PY_STATEMENT_LINE_BREAK).
PY_STATEMENT_LINE_BREAK = "expected a line break between statements"

# The TS reference's refusal of a Java char literal.
JAVA_CHAR_LITERAL = "char literals are unsupported in Rúnar Java contracts"


def unsupported_statement_message(token: str) -> str:
    """N-053's refusal of a .runar.rb / .runar.py statement whose first token
    can begin neither a statement nor an expression (the TS reference's
    unsupportedStatementMessage). ``token`` is the token's source text."""
    return f"Unsupported statement starting with '{token}'"


# F-0916's refusal of a second comparison operator in one .runar.py comparison
# (the TS reference's PY_CHAINED_COMPARISON).
PY_CHAINED_COMPARISON = (
    "chained comparison: Python reads `a == b == c` as `a == b and b == c`; "
    "add parentheses or `and`"
)


def host_precedence_message(ext: str, host: str, expr: str) -> str:
    """F-0296's refusal of an unparenthesised expression that the host language
    of a surface groups differently than the shared precedence ladder does (the
    TS reference's hostPrecedenceMessage)."""
    return (
        f"ambiguous operator precedence in {ext}: `{expr}` groups differently in {host} "
        "than in Rúnar's other surfaces; add parentheses"
    )


def unexpected_class_body_token_message(token: str) -> str:
    """N-004's refusal of a .runar.rb class-body token that is not ``prop``,
    ``runar_public``, ``params``, ``def`` or a bare ``private`` / ``public``
    marker (the TS reference's unexpectedClassBodyTokenMessage). It used to be
    skipped, so an indented ``=begin`` (lexed as ``=``, ``begin``) let a
    "commented-out" method become the only spend path."""
    return f"Unexpected token in class body: '{token}'"


def unexpected_token_after_class_message(token: str) -> str:
    """N-004's refusal of the first token after a .runar.rb class's ``end``
    (the TS reference's unexpectedTokenAfterClassMessage)."""
    return f"Unexpected token after class end: '{token}'"


def unexpected_struct_body_token_message(token: str) -> str:
    """N-410's refusal of a .runar.zig struct-body token that is not a
    ``pub const Contract`` marker, a method or a ``name:`` field (the TS
    reference's unexpectedStructBodyTokenMessage). It used to be skipped."""
    return f"Unexpected token in struct body: '{token}'"


# N-410: a .runar.zig struct-init field without its leading ``.`` (the TS
# reference's ZIG_STRUCT_INIT_DOT).
ZIG_STRUCT_INIT_DOT = "expected '.' before struct-init field name"


def public_return_type_message(method: str) -> str:
    """N-332's refusal of a PUBLIC method that declares a non-void return type
    (the TS reference's ``publicReturnTypeMessage``)."""
    return (
        f"Public method '{method}' must not declare a return type: public methods "
        f"are spending entry points and return void (spec/grammar.md:161)"
    )


def unknown_return_type_message(t, method: str, is_public: bool = False) -> Optional[str]:
    """N-331's refusal of a method whose RETURN-type annotation names a type
    that is not a Rúnar type (the TS reference's ``checkReturnType``). The AST
    keeps no return type, so every surface parser calls this where the
    annotation is spelled. ``None`` for any other type; ``unknown`` is the
    missing-annotation placeholder, diagnosed elsewhere.

    N-332: when ``is_public``, any non-void return type is also refused --
    public methods are spending entry points and return void
    (spec/grammar.md:161)."""
    if isinstance(t, CustomType):
        if t.name != "unknown":
            return f"Type '{t.name}' of the return value of method '{method}' is not a Rúnar type"
        return None
    if is_public and not (isinstance(t, PrimitiveType) and t.name == "void"):
        return public_return_type_message(method)
    return None


def declared_return_type(t):
    """D12 FE-F4: the declared return type a method node carries, or ``None``
    when the declaration names no usable Rúnar type (an unknown name is refused
    by ``reject_unknown_return_type``; the parser placeholder ``unknown`` means
    "not given"). The TS reference's ``declaredReturnType``."""
    return None if isinstance(t, CustomType) else t


def reject_unknown_return_type(
    errors: list, t, method: str, loc: Optional[SourceLocation], is_public: bool = False
) -> None:
    """N-331: append the unknown-return-type diagnostic to ``errors`` when
    ``t`` (the parsed return annotation) is not a Rúnar type."""
    msg = unknown_return_type_message(t, method, is_public)
    if msg is not None:
        errors.append(Diagnostic(message=msg, severity=Severity.ERROR, loc=loc))


def missing_initializer_message(name: str) -> str:
    """F-0260: a local declaration with no initializer (``let fee: bigint;``,
    Move ``let fee;``, Solidity ``int fee;``, Go ``var fee runar.Int``, Python
    ``fee: Bigint``) is refused. spec/grammar.md's VariableDeclaration
    production requires ``= Expression``; the text is the TS reference's
    verbatim. Defaulting the local to 0 instead turned ``assert(paid >= fee)``
    into ``paid >= 0``. ``name`` is the variable name as written."""
    return f"Variable '{name}' must have an initializer"


# F-0775: `true` or `false` read as a value in .runar.py. Python has only
# `True` and `False`; four tiers took the lowercase name for the literal and
# three left it undefined.
PY_LOWERCASE_BOOL = "true and false are not Python names: write True or False"

# F-0723: `vector<T>` in .runar.move. A script value has no dynamic length:
# one tier read the type as T, five as ByteString for any T, and one refused
# it.
MOVE_NO_VECTOR = "vector<T> is not supported in .runar.move: use ByteString for bytes or FixedArray<T, N> for an array"

# F-0723: type arguments on a .runar.py type that takes none (`Bigint[3]`,
# `List[Bigint]`). Four tiers skipped the brackets and read `Bigint[3]` as one
# Bigint.
PY_NO_TYPE_ARGS = "only FixedArray[T, N], Readonly[T] and EmbedAlways[T] take type arguments in .runar.py"

# F-0717: `/*` in .runar.zig. Zig has no block comments, and an unclosed one
# hid the rest of the file.
ZIG_BLOCK_COMMENT = "Zig has no block comments: use // on each line"

# F-0717: a token that continues an expression at the start of a line in
# .runar.go. Go ends the statement at the line break, so `b := a` with `+ 1`
# below is not `a + 1`. The four tiers without automatic semicolons read it as
# one statement.
GO_LINE_BREAK = "Go ends the statement at the line break before this token: put the operator at the end of the line above"

# F-0717: two statements on one line of .runar.go without a `;` between them.
GO_GLUED_STATEMENTS = "expected ';' or a line break between statements"

# F-0717: a `return` in .runar.go with its value on a later line.
GO_RETURN_LINE_BREAK = "Go ends the return statement at the line break: put the value on the same line as return"

# F-0793: a `const` declaration inside a .runar.go method.
GO_LOCAL_CONST = "const is not supported in a .runar.go method: declare the value with := or var"

# F-0038: `var ( ... )` inside a .runar.go method.
GO_VAR_GROUP = "var ( ... ) is not supported in a .runar.go method: write one var statement per name"

# F-0717: a `,` before the closing `)` or `]` in .runar.sol. Solidity refuses it.
SOL_TRAILING_COMMA = "a trailing comma is not allowed in .runar.sol"

# F-0793: `for (let i = ...`, `for (let int i = ...` or `for (const i = ...` in .runar.sol.
SOL_FOR_TYPE = "declare the loop variable with its type, as in for (int i = 0; ...)"

# X-0014: ``None`` used as a value in .runar.py (``fee = None``, ``f(None)``,
# ``return None``, ``x == None``, a property ``= None``) is refused. Rúnar has
# no null value; mapping ``None`` to 0 turned ``fee = None; assert(paid >= fee)``
# into ``paid >= 0``. The ``-> None`` return annotation is not a value and
# stays legal.
PY_NONE_VALUE = "None is not supported: Rúnar has no null value; initialise with an explicit value"

# F-0424: source before or after the one contract of a .runar.zig, .runar.sol
# or .runar.move file, and a stray closing bracket at the top level of a
# .runar.rs file, used to be skipped, so a method written there was lost.
OUTSIDE_CONTRACT = "unexpected source outside the contract: a contract file holds exactly one contract"

# F-0424: a second struct in a .runar.move module added its fields to the constructor.
MOVE_SECOND_STRUCT = "more than one struct in the module: a contract module holds exactly one struct"

# F-0484: the error code of a .runar.move assert is not compiled. Any expression
# was accepted there, so a check_sig written there was not in the script.
MOVE_ASSERT_CODE = "the error code of a Move assert must be an integer literal"

# F-0484: assert_eq! has no error code; four tiers accepted one.
MOVE_ASSERT_EQ_CODE = "assert_eq! takes two arguments, without an error code"

# F-0455: &mut on a value parameter of a .runar.move function was dropped, and the
# TypeScript and Go tiers made the contract stateful for it.
MOVE_MUT_PARAM = "&mut on a parameter that is not the contract receiver: a method gets a copy, so its writes do not reach the caller"

# F-0483: a second visibility keyword on a .runar.sol function was skipped, so a
# function also marked private became a spending entry point.
SOL_SECOND_VISIBILITY = "more than one visibility on a function: write exactly one of public, private, external or internal"

# F-0484: the second argument of a .runar.sol require was parsed and dropped, so
# a checkSig written there was not in the script.
SOL_REQUIRE_ARGS = "require takes one argument: a second one, such as an error message, is not supported"

# F-0424: anything else in a .runar.move module, such as a misspelled `public`,
# was skipped, so a method written there was lost.
MOVE_UNKNOWN_ITEM = "unexpected source in the module: a contract module holds only use lines, one struct and functions"

# F-0424: a function outside the contract's `impl` block in a .runar.rs file was
# skipped, so a method written there was lost.
RUST_OUTSIDE_FUNCTION = "function outside the contract's impl block: a method written there would not be part of the contract"

# F-0424: a .runar.zig struct without the marker is not a contract.
ZIG_MISSING_CONTRACT_MARKER = "missing 'pub const Contract = runar.SmartContract;' or 'runar.StatefulSmartContract;'"

# F-0427: ``as`` on a .runar.py import line is refused unless both names mean
# the same built-in (py_import_alias_renames). Import lines are otherwise not
# read, so ``from runar import sha256 as hash160`` compiled ``hash160(x)`` to
# OP_HASH160 while Python calls sha256.
PY_IMPORT_ALIAS = "import aliases that rename what they import are not supported: Rúnar resolves built-ins by name, so the alias would not mean the imported name; import it without 'as'"


def py_import_alias_renames(name: str, alias: str) -> bool:
    """False for ``require_output_p2pkh as requireOutputP2PKH`` (one name in two
    spellings) and for ``bool_cast as bool``, the Python package's name for
    ``bool``. The first letters must agree in case: ``Sha256`` is a type and
    ``sha256`` a hash."""
    def fold(s: str) -> str:
        s = s.replace("_", "")
        return s[:1] + s[1:].lower()

    return fold(name) != fold(alias) and (name, alias) != ("bool_cast", "bool")


def parameter_rebind_in_block_message(name: str) -> str:
    """F-0035's refusal (the TS reference's parameterRebindInBlockMessage).
    ``.runar.py`` and ``.runar.rb`` have no declaration keyword, so a plain
    ``name = expr`` whose name is not yet a local of the method declares one.
    When the name is a parameter and the statement sits in an if branch or a
    loop body, that declaration is block-local and reads after the block see
    the caller's argument. ``name`` is the parameter as written in the source."""
    return (
        f"'{name}' is a method parameter, and this format has no declaration keyword: "
        "assigning to it inside an if branch or loop body would declare a new block-local variable "
        "and leave the parameter unchanged after the block. "
        "Copy the parameter into a local variable before the block and assign to that instead."
    )


# F-0432's refusal (the TS reference's PY_FROMHEX_STRING_LITERAL):
# ``.runar.py`` ``bytes.fromhex(...)`` takes exactly one str literal; a bytes
# literal (CPython raises TypeError) or any other argument is refused.
PY_FROMHEX_STRING_LITERAL = "expected a string literal in bytes.fromhex()"


def dangling_ruby_method_directive_message(directive: str) -> str:
    """F-0429's refusal (the TS reference's danglingRubyMethodDirectiveMessage).
    A ``.runar.rb`` ``runar_public`` or ``params`` line that is not followed by
    the ``def`` it describes: kept pending across a ``prop``, a bare
    ``private`` / ``public`` marker or the end of the class, it made a later
    helper a public spending path. ``directive`` is ``runar_public`` or
    ``params``."""
    return (
        f"'{directive}' must be followed directly by the 'def' of the method it describes "
        "(only 'runar_public', 'params' or 'runar_sighash' may come between); "
        "a 'prop', a 'private' or 'public' marker, or the end of the class in between leaves it attached to no method. "
        "Move it to the line above the method it describes."
    )


def loop_variable_rebind_message(name: str) -> str:
    """F-0428's refusal (the TS reference's loopVariableRebindMessage). A
    ``.runar.py`` / ``.runar.rb`` ``for`` loop whose variable already names a
    parameter or a local of the method: Python and Ruby keep the last iterated
    value bound after the loop, while Rúnar scopes the loop variable to the
    unrolled body, so a read after the loop saw the old value. ``name`` is the
    loop variable as written in the source."""
    return (
        f"for-loop variable '{name}' already names a parameter or local variable of this method, or a property of the contract: "
        "Python and Ruby keep the last iterated value in it after the loop, but Rúnar scopes the loop variable "
        "to the loop body, so a read after the loop would see the old value. "
        "Give the loop variable a name of its own."
    )


def static_method_message(name: str) -> str:
    """N-050's refusal of a static or class-level method (the TS reference's
    staticMethodMessage): ``static`` on .runar.ts / .runar.java,
    ``@staticmethod`` / ``@classmethod`` on .runar.py, ``def self.m`` on
    .runar.rb, and a ``pub fn`` without a self receiver on .runar.rs /
    .runar.zig. ``name`` is the method name as written in the source."""
    return f"static methods are not allowed in Rúnar contracts; method '{name}' is declared static"


# F-0362 (round 2): type arguments after ``new`` in .runar.java. Generic
# array creation is not legal Java (javac: "generic array creation"), and the
# arguments used to be skipped.
JAVA_GENERIC_NEW = (
    "type arguments are not supported after 'new' "
    "(generic array creation is not legal Java)"
)

# F-0363: a .runar.java ``x.fromHex("...")`` whose receiver is not a Rúnar
# byte-string type (``T`` or ``runar.lang.types.T``). The literal fold used to
# erase any receiver, so ``pk.fromHex("..")`` or ``Foo.fromHex("..")``
# compiled as the bare literal.
JAVA_FROM_HEX_RECEIVER = (
    'fromHex("...") is only supported on a Rúnar byte-string type, '
    'e.g. ByteString.fromHex("...")'
)

def java_method_without_body_message(name: str) -> str:
    """F-0760: a .runar.java method declared without a body (`void f(...);`,
    abstract or not). It used to be given an empty body by TS, Go, Zig and Java."""
    return f"method '{name}' has no body; a .runar.java method must be declared with a body"


# F-0758: a top-level declaration after the .runar.java contract class. A
# .runar.java file declares exactly one class; anything after the contract
# class's closing brace used to be silently discarded.
JAVA_EXTRA_TOP_LEVEL_DECLARATION = (
    "only one class declaration is allowed in a .runar.java file; "
    "nothing may follow the contract class"
)


# F-0789: the Java ``assert`` keyword statement in a .runar.java method body.
# The Rúnar Java subset has no assertion statement (docs/formats/java.md);
# assertions are assertThat(...).
JAVA_ASSERT_STATEMENT = (
    "the Java 'assert' statement is not supported in Rúnar contracts; "
    "use assertThat(...)"
)


# F-0284: a method whose AST name is ``constructor`` on any surface but
# .runar.java (which has its own sentence, F-0358). ``constructor`` is the AST
# name of the real constructor, so stack lowering and emit dropped the method
# by name (an empty script when it was the only one), or the parser installed
# it in place of the real constructor.
METHOD_NAMED_CONSTRUCTOR = (
    "a method named 'constructor' is not allowed: "
    "the name is reserved for the contract constructor"
)


# F-0358: an ordinary .runar.java method named ``constructor``.
# ``constructor`` is the AST name of the real constructor, so such a method
# was installed as the constructor (Go, Python) or dropped from the method
# list (TS, Rust, Ruby, Java) while Zig kept it. The constructor is declared
# with the class name.
JAVA_METHOD_NAMED_CONSTRUCTOR = (
    "a method named 'constructor' is not allowed in .runar.java; "
    "declare the constructor with the class name"
)


def static_field_message(name: str) -> str:
    """F-0340 / F-0359: a ``static`` field on .runar.java. A static field
    lives on the class, not the instance, so it is not a contract property;
    it used to become an ordinary property (a synthesized constructor
    parameter, or mutable state when stateful). ``name`` is the field name as
    written in the source."""
    return f"static fields are not allowed in Rúnar contracts; field '{name}' is declared static"


def public_accessor_message(name: str) -> str:
    """F-0255's refusal of a ``public`` get/set accessor on .runar.ts (the TS
    reference's publicAccessorMessage). An accessor is never a contract
    method; a ``public`` one reads as a spending path that would not exist."""
    return (
        f"accessor '{name}' is declared public: a get/set accessor is not a contract method "
        "and never a spending entry point; declare a public method instead"
    )


def member_in_accessor_message(word: str) -> str:
    """F-0193's refusal of a class member keyword (``public`` / ``private`` /
    ``protected`` followed by a name) inside a .runar.ts get/set accessor's
    brackets: the accessor was not closed before the next member."""
    return (
        f"'{word}' inside a get/set accessor starts a class member; "
        "close the accessor's brackets before it"
    )


# F-0176: a .runar.ts class member whose name is quoted, numeric or computed.
# Shared wording with the six other tiers (the TS reference's
# NON_IDENTIFIER_MEMBER_NAME).
NON_IDENTIFIER_MEMBER_NAME = (
    "a class member name must be an identifier: "
    "quoted, numeric and computed member names are not supported"
)


def call_in_ignored_member_message(what: str) -> str:
    """Refusal of a get/set accessor or a static property of a .runar.ts
    contract that may hold a check (a call, throw or new): it is ignored.
    ``what``: "accessor 'n'" or "static property 'n'". Shared wording, all seven
    tiers."""
    return (
        f"{what} may hold a check (a call, throw or new), but it is not part of the contract and never runs: "
        "the check would be dropped. Declare a method instead"
    )


def unsupported_member_message(name: str) -> str:
    """F-0193's refusal of a .runar.ts class member of no shape the
    hand-written parser reads (a property, a method or the constructor)."""
    return f"unsupported class member '{name}': expected a property, a method or the constructor"


def bare_java_property_assignment_message(name: str) -> str:
    """N-023's (R49) refusal, on the .runar.java surface, of an assignment
    (=, op=, ++, --) to a bare property name that no local or parameter
    shadows (the TS reference's bareJavaPropertyAssignmentMessage). In Java
    that bare name IS the field."""
    return f"bare assignment to property '{name}' is not allowed; write `this.{name} = ...`"


def unsigned_type_message(name: str) -> str | None:
    """F-1450: the refusal of an unsigned integer type name on the .runar.rs
    and .runar.zig surfaces, or None for any other name. Every Script integer is
    signed and nothing checks its range, so a ``u64`` would accept -1."""
    if name not in ("u8", "u16", "u32", "u64", "u128", "u256", "usize"):
        return None
    return (f"unsigned integer type '{name}' is not supported: Script integers are signed, so a negative value "
            "would pass; use i64 or Bigint and assert the range")


def lex_error(message: str, file: str, line: int, column: int) -> Diagnostic:
    """A tokenizer diagnostic located at line:column of file."""
    return Diagnostic(message=message, severity=Severity.ERROR,
                      loc=SourceLocation(file=file, line=line, column=column))


_TOKEN_TEXT = {
    "LPAREN": "(", "RPAREN": ")", "LBRACE": "{", "RBRACE": "}", "LBRACKET": "[", "RBRACKET": "]",
    "SEMICOLON": ";", "SEMI": ";", "COMMA": ",", "DOT": ".", "DOTDOT": "..", "COLON": ":",
    "ASSIGN": "=", "EQ": "=", "LT": "<", "GT": ">", "IDENT": "identifier", "EOF": "end of file",
}


def expected_token(kinds: dict, kind: int, tok, file: str) -> Diagnostic:
    """A parser's "wanted this token, found that one" (F-0944), in the TS
    reference's words. ``kinds`` is the parser module's ``globals()``, whose
    ``TOK_*`` constants name the kinds."""
    def text(k: int) -> str:
        name = next((n[4:] for n, v in kinds.items() if n.startswith("TOK_") and v == k), "")
        return _TOKEN_TEXT.get(name, name.lower())

    got = "end of line" if tok.value == "\n" else tok.value or text(tok.kind)
    return lex_error(f"Expected '{text(kind)}', got '{got}'", file, tok.line, tok.col)


def with_lex_errors(result, lex: list):
    """Put a tokenizer's diagnostics (F-011) in front of a ParseResult's own."""
    if lex:
        result.errors = list(lex) + list(result.errors or [])
    return result
