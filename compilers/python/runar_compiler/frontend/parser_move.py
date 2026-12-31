"""Move format parser (.runar.move) for the Runar compiler.

Ported from compilers/go/frontend/parser_move.go.
Hand-written tokenizer + recursive descent parser for Move-style smart
contract syntax.
"""

from __future__ import annotations

from runar_compiler.frontend.diagnostic import declared_return_type  # D12 FE-F4
from runar_compiler.frontend.diagnostic import missing_initializer_message  # F-0260

from runar_compiler.frontend.tail_return import has_value_return, promote_tail_returns
from runar_compiler.frontend.ast_nodes import (
    ContractNode, PropertyNode, MethodNode, ParamNode, SourceLocation,
    PrimitiveType, FixedArrayType, CustomType, TypeNode,
    ArrayLiteralExpr,
    BigIntLiteral, BoolLiteral, ByteStringLiteral, Identifier,
    PropertyAccessExpr, MemberExpr, BinaryExpr, UnaryExpr, CallExpr,
    TernaryExpr, IndexAccessExpr, IncrementExpr, DecrementExpr,
    VariableDeclStmt, AssignmentStmt, ExpressionStmt, IfStmt, ForStmt,
    ReturnStmt, Expression, Statement, is_primitive_type,
)
from runar_compiler.frontend.parser_dispatch import ParseResult
from runar_compiler.frontend.input_limits import NestingCounter, with_nesting_limit  # F-213
from runar_compiler.frontend.int_literal import invalid_integer_literal, lex_number  # F-026
from runar_compiler.frontend.diagnostic import (  # F-011
    MOVE_ASSERT_CODE,
    MOVE_ASSERT_EQ_CODE,
    MOVE_MUT_PARAM,
    MOVE_NO_VECTOR,
    MOVE_SECOND_STRUCT,
    MOVE_UNKNOWN_ITEM,
    OUTSIDE_CONTRACT,
    JAVA_CHAR_LITERAL,
    UNTERMINATED_BLOCK_COMMENT,
    UNTERMINATED_STRING_LITERAL,
    lex_error,
    with_lex_errors,
)
from runar_compiler.frontend.diagnostic import Diagnostic, Severity, reject_unknown_return_type
from runar_compiler.frontend.sighash_directive import (
    lost_directive_message,
    resolve_native_sighash,
    unknown_move_attribute_message,
)
from runar_compiler.frontend.identifier_collision import collision_diagnostics
from runar_compiler.frontend.loop_condition import normalize_loop_condition  # N-115


# ---------------------------------------------------------------------------
# Token types
# ---------------------------------------------------------------------------

TOK_EOF = 0
TOK_IDENT = 1
TOK_NUMBER = 2
TOK_STRING = 3
TOK_LBRACE = 4
TOK_RBRACE = 5
TOK_LPAREN = 6
TOK_RPAREN = 7
TOK_LBRACKET = 8
TOK_RBRACKET = 9
TOK_SEMICOLON = 10
TOK_COMMA = 11
TOK_DOT = 12
TOK_COLON = 13
TOK_COLONCOLON = 14
TOK_ASSIGN = 15
TOK_EQEQ = 16
TOK_NOTEQ = 17
TOK_LT = 18
TOK_LTEQ = 19
TOK_GT = 20
TOK_GTEQ = 21
TOK_PLUS = 22
TOK_MINUS = 23
TOK_STAR = 24
TOK_SLASH = 25
TOK_PERCENT = 26
TOK_BANG = 27
TOK_TILDE = 28
TOK_AMP = 29
TOK_PIPE = 30
TOK_CARET = 31
TOK_AMPAMP = 32
TOK_PIPEPIPE = 33
TOK_PLUSPLUS = 34
TOK_MINUSMINUS = 35
TOK_PLUSEQ = 36
TOK_MINUSEQ = 37
TOK_STAREQ = 38
TOK_SLASHEQ = 39
TOK_PERCENTEQ = 40
TOK_QUESTION = 41
TOK_ARROW = 42
TOK_SHL = 43
TOK_SHR = 44
# N-093: `#[` opens an attribute (`#[embed_always]`, `#[sighash(...)]`).
TOK_HASH = 45


class Token:
    __slots__ = ("kind", "value", "line", "col")

    def __init__(self, kind: int, value: str, line: int, col: int):
        self.kind = kind
        self.value = value
        self.line = line
        self.col = col


# ---------------------------------------------------------------------------
# Name conversion: snake_case to camelCase
# ---------------------------------------------------------------------------

def _snake_to_camel(s: str) -> str:
    parts = s.split("_")
    if len(parts) <= 1:
        return s
    result = parts[0]
    for part in parts[1:]:
        if part:
            result += part[0].upper() + part[1:]
    return result


_MOVE_BUILTIN_MAP: dict[str, str] = {
    "check_sig":       "checkSig",
    "check_multi_sig": "checkMultiSig",
    "check_preimage":  "checkPreimage",
    "hash_160":        "hash160",
    "hash_256":        "hash256",
    "sha_256":         "sha256",
    "ripemd_160":      "ripemd160",
    "num_2_bin":       "num2bin",
    "bin_2_num":       "bin2num",
    "reverse_bytes":   "reverseBytes",
    "hash160":         "hash160",
    "hash256":         "hash256",
    "sha256":          "sha256",
    "ripemd160":       "ripemd160",
    "num2bin":         "num2bin",
    "bin2num":         "bin2num",
    "abs":             "abs",
    "min":             "min",
    "max":             "max",
    "within":          "within",
    "len":             "len",
    "pack":            "pack",
    "unpack":          "unpack",
    # Post-quantum signature verification (FIPS 205 SLH-DSA parameter sets).
    # Both snake_case and pre-camelCased forms are accepted.
    "verify_wots":              "verifyWOTS",
    "verifyWots":               "verifyWOTS",
    "verifyWOTS":               "verifyWOTS",
    "verify_wots_plus":         "verifyWOTSPlus",
    "verifyWotsPlus":           "verifyWOTSPlus",
    "verifyWOTSPlus":           "verifyWOTSPlus",
    "verify_slhdsa_sha2_128s":  "verifySLHDSA_SHA2_128s",
    "verify_slh_dsa_sha2_128s": "verifySLHDSA_SHA2_128s",
    "verifySlhdsaSha2128s":     "verifySLHDSA_SHA2_128s",
    "verifySlhDsaSha2128s":     "verifySLHDSA_SHA2_128s",
    "verify_slhdsa_sha2_128f":  "verifySLHDSA_SHA2_128f",
    "verify_slh_dsa_sha2_128f": "verifySLHDSA_SHA2_128f",
    "verifySlhdsaSha2128f":     "verifySLHDSA_SHA2_128f",
    "verifySlhDsaSha2128f":     "verifySLHDSA_SHA2_128f",
    "verify_slhdsa_sha2_192s":  "verifySLHDSA_SHA2_192s",
    "verify_slh_dsa_sha2_192s": "verifySLHDSA_SHA2_192s",
    "verifySlhdsaSha2192s":     "verifySLHDSA_SHA2_192s",
    "verifySlhDsaSha2192s":     "verifySLHDSA_SHA2_192s",
    "verify_slhdsa_sha2_192f":  "verifySLHDSA_SHA2_192f",
    "verify_slh_dsa_sha2_192f": "verifySLHDSA_SHA2_192f",
    "verifySlhdsaSha2192f":     "verifySLHDSA_SHA2_192f",
    "verifySlhDsaSha2192f":     "verifySLHDSA_SHA2_192f",
    "verify_slhdsa_sha2_256s":  "verifySLHDSA_SHA2_256s",
    "verify_slh_dsa_sha2_256s": "verifySLHDSA_SHA2_256s",
    "verifySlhdsaSha2256s":     "verifySLHDSA_SHA2_256s",
    "verifySlhDsaSha2256s":     "verifySLHDSA_SHA2_256s",
    "verify_slhdsa_sha2_256f":  "verifySLHDSA_SHA2_256f",
    "verify_slh_dsa_sha2_256f": "verifySLHDSA_SHA2_256f",
    "verifySlhdsaSha2256f":     "verifySLHDSA_SHA2_256f",
    "verifySlhDsaSha2256f":     "verifySLHDSA_SHA2_256f",
    # P-256 (NIST secp256r1)
    "p256_add":               "p256Add",
    "p256_mul":               "p256Mul",
    "p256_mul_gen":           "p256MulGen",
    "p256_negate":            "p256Negate",
    "p256_on_curve":          "p256OnCurve",
    "p256_encode_compressed": "p256EncodeCompressed",
    "verify_ecdsa_p256":      "verifyECDSA_P256",
    # P-384 (NIST secp384r1)
    "p384_add":               "p384Add",
    "p384_mul":               "p384Mul",
    "p384_mul_gen":           "p384MulGen",
    "p384_negate":            "p384Negate",
    "p384_on_curve":          "p384OnCurve",
    "p384_encode_compressed": "p384EncodeCompressed",
    "verify_ecdsa_p384":      "verifyECDSA_P384",
    # Pre-camelCased forms also accepted (matches the canonical TS Move parser,
    # whose regex preserves the literal `_P` boundary).
    "verifyECDSA_P256":        "verifyECDSA_P256",
    "verifyECDSA_P384":        "verifyECDSA_P384",
}


def _move_map_builtin(name: str) -> str:
    if name in _MOVE_BUILTIN_MAP:
        return _MOVE_BUILTIN_MAP[name]
    return _snake_to_camel(name)


# ---------------------------------------------------------------------------
# Type mapping
# ---------------------------------------------------------------------------

def _move_map_type(name: str) -> TypeNode:
    # R-183: the seven tiers' Move type tables had drifted. This one accepted
    # `Bigint` but not `Bytes` or `address`.
    if name in ("u64", "u128", "u256", "Int", "Bigint"):
        return PrimitiveType(name="bigint")
    if name in ("bool", "Bool"):
        return PrimitiveType(name="boolean")
    if name in ("vector", "Bytes"):
        return PrimitiveType(name="ByteString")
    if name == "address":
        return PrimitiveType(name="Addr")
    camel = _snake_to_camel(name)
    if is_primitive_type(camel):
        return PrimitiveType(name=camel)
    if is_primitive_type(name):
        return PrimitiveType(name=name)
    return CustomType(name=camel)


# ---------------------------------------------------------------------------
# Tokenizer helpers
# ---------------------------------------------------------------------------

def _is_hex_digit(ch: str) -> bool:
    return ch in "0123456789abcdefABCDEF"


def _is_ident_start(ch: str) -> bool:
    # N-424: ASCII only, as the TS reference; a non-ASCII letter is refused
    # as an unexpected character.
    return ch.isascii() and (ch.isalpha() or ch == "_")


def _is_ident_part(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

def _tokenize(source: str, lex: list | None = None, file_name: str = "") -> list[Token]:
    tokens: list[Token] = []
    lex = lex if lex is not None else []
    line = 1
    col = 0
    i = 0
    n = len(source)

    while i < n:
        ch = source[i]

        # Newlines
        if ch == "\n":
            line += 1
            col = 0
            i += 1
            continue
        if ch == "\r":
            i += 1
            if i < n and source[i] == "\n":
                i += 1
            line += 1
            col = 0
            continue

        # Whitespace
        if ch == " " or ch == "\t":
            i += 1
            col += 1
            continue

        # Single-line comment //
        if i + 1 < n and ch == "/" and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Multi-line comment /* ... */. F-0183: block comments nest, as in the
        # Move compiler: each `/*` opens a level and each `*/` closes one, so a
        # function commented out around an inner comment stays commented out.
        # A comment still open at end of file is refused.
        if i + 1 < n and ch == "/" and source[i + 1] == "*":
            open_line, open_col = line, col
            i += 2
            col += 2
            depth = 1
            while depth > 0 and i < n:
                if i + 1 < n and source[i] == "/" and source[i + 1] == "*":
                    depth += 1
                    i += 2
                    col += 2
                    continue
                if i + 1 < n and source[i] == "*" and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                    col += 2
                    continue
                if source[i] == "\n":
                    line += 1
                    col = 0
                else:
                    col += 1
                i += 1
            if depth > 0:
                lex.append(lex_error(UNTERMINATED_BLOCK_COMMENT, file_name, open_line, open_col))
            continue

        start_col = col

        # N-093: `#[` opens an attribute. A `#` not followed by `[` stays an
        # unknown character below.
        if ch == "#" and i + 1 < n and source[i + 1] == "[":
            tokens.append(Token(TOK_HASH, "#", line, start_col))
            i += 1
            col += 1
            continue

        # String literals
        if ch == '"' or ch == "'":
            quote = ch
            i += 1
            col += 1
            start = i
            # F-011: a single-line literal that reaches a line break (escaped or
            # not) or end of file is unterminated; it must never run on into the
            # following lines.
            while i < n and source[i] != quote and source[i] not in "\r\n":
                if source[i] == "\\":
                    if i + 1 >= n or source[i + 1] in "\r\n":
                        i += 1
                        col += 1
                        break
                    i += 1
                    col += 1
                i += 1
                col += 1
            val = source[start:i]
            if i < n and source[i] == quote:
                i += 1  # skip closing quote
                col += 1
                # N-019: this surface has no quoted literal; a terminated one
                # is refused as an unexpected character (as the TS reference).
                lex.append(lex_error("Unexpected character '%s'" % quote, file_name, line, start_col))
            else:
                lex.append(lex_error(UNTERMINATED_STRING_LITERAL, file_name, line, start_col))
            tokens.append(Token(TOK_STRING, val, line, start_col))
            continue

        # Numbers
        if "0" <= ch <= "9":
            if ch == "0" and i + 1 < n and source[i + 1] == "x":
                # F-026: a lowercase `0x` is a ByteString literal on this
                # surface, whatever its length (as the TS reference).
                i += 2
                col += 2
                hex_start = i
                while i < n and _is_hex_digit(source[i]):
                    i += 1
                    col += 1
                tokens.append(Token(TOK_STRING, source[hex_start:i], line, start_col))
                continue
            # F-026: the whole glued [0-9A-Za-z_] run is one Move literal.
            end, value, _, _ = lex_number("move", source, i, lex, file_name, line, start_col)
            col += end - i
            i = end
            tokens.append(Token(TOK_NUMBER, value, line, start_col))
            continue

        # Identifiers and keywords
        if _is_ident_start(ch):
            start = i
            while i < n and _is_ident_part(source[i]):
                i += 1
                col += 1
            # Handle assert! and assert_eq! macros
            if i < n and source[i] == "!":
                tokens.append(Token(TOK_IDENT, source[start:i] + "!", line, start_col))
                i += 1  # skip '!'
                col += 1
                continue
            tokens.append(Token(TOK_IDENT, source[start:i], line, start_col))
            continue

        # Two-character operators
        if i + 1 < n:
            two = source[i:i + 2]
            two_kind: int | None = {
                "::": TOK_COLONCOLON,
                "==": TOK_EQEQ,
                "!=": TOK_NOTEQ,
                "<=": TOK_LTEQ,
                ">=": TOK_GTEQ,
                "&&": TOK_AMPAMP,
                "||": TOK_PIPEPIPE,
                "++": TOK_PLUSPLUS,
                "--": TOK_MINUSMINUS,
                "+=": TOK_PLUSEQ,
                "-=": TOK_MINUSEQ,
                "*=": TOK_STAREQ,
                "/=": TOK_SLASHEQ,
                "%=": TOK_PERCENTEQ,
                "->": TOK_ARROW,
                "<<": TOK_SHL,
                ">>": TOK_SHR,
            }.get(two)
            if two_kind is not None:
                tokens.append(Token(two_kind, two, line, start_col))
                i += 2
                col += 2
                continue

        # Single-character operators
        one_kind: int | None = {
            "{": TOK_LBRACE,
            "}": TOK_RBRACE,
            "(": TOK_LPAREN,
            ")": TOK_RPAREN,
            "[": TOK_LBRACKET,
            "]": TOK_RBRACKET,
            ";": TOK_SEMICOLON,
            ",": TOK_COMMA,
            ".": TOK_DOT,
            ":": TOK_COLON,
            "=": TOK_ASSIGN,
            "<": TOK_LT,
            ">": TOK_GT,
            "+": TOK_PLUS,
            "-": TOK_MINUS,
            "*": TOK_STAR,
            "/": TOK_SLASH,
            "%": TOK_PERCENT,
            "!": TOK_BANG,
            "~": TOK_TILDE,
            "&": TOK_AMP,
            "|": TOK_PIPE,
            "^": TOK_CARET,
            "?": TOK_QUESTION,
        }.get(ch)
        if one_kind is not None:
            tokens.append(Token(one_kind, ch, line, start_col))
            i += 1
            col += 1
            continue

        # N-214: an unrecognised character is refused, as the TS reference
        # does, rather than skipped: skipping compiled `a + § b` as `a + b`.
        lex.append(lex_error("Unexpected character '%s'" % ch, file_name, line, start_col))
        i += 1
        col += 1

    tokens.append(Token(TOK_EOF, "", line, col))
    return tokens


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class _MoveAttribute:
    """N-093: one parsed `#[...]` attribute (see `_parse_attributes`)."""
    __slots__ = ("kind", "flags", "loc")

    def __init__(self, kind: str, flags: str | None, loc: SourceLocation):
        self.kind = kind  # "embed_always" | "sighash"
        self.flags = flags
        self.loc = loc


class _MoveParser:
    def __init__(self, file_name: str):
        self.file_name = file_name
        self.tokens: list[Token] = []
        self.pos = 0
        self.errors: list[Diagnostic] = []
        # F-017: (source spelling, Rúnar name) of every declared identifier.
        self.declared: list[tuple[str, str]] = []
        # F-213 measure (A): parse nesting (see input_limits.NestingCounter).
        self._nest = NestingCounter()

    def declare(self, raw: str) -> str:
        """Convert a DECLARED identifier and record it for the F-017
        collision rule (see identifier_collision.py)."""
        name = _snake_to_camel(raw)
        self.declared.append((raw, name))
        return name

    def add_error(self, msg: str) -> None:
        self.errors.append(Diagnostic(message=msg, severity=Severity.ERROR))

    # -- Token helpers -------------------------------------------------------

    def peek(self) -> Token:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return Token(TOK_EOF, "", 0, 0)

    def advance(self) -> Token:
        tok = self.peek()
        if self.pos < len(self.tokens):
            self.pos += 1
        return tok

    def expect(self, kind: int) -> Token:
        tok = self.advance()
        if tok.kind != kind:
            self.add_error(
                f"line {tok.line}: expected token kind {kind}, got {tok.kind} ({tok.value!r})"
            )
        return tok

    def expect_ident(self, value: str) -> Token:
        tok = self.advance()
        if tok.kind != TOK_IDENT or tok.value != value:
            self.add_error(f"line {tok.line}: expected '{value}', got {tok.value!r}")
        return tok

    def check(self, kind: int) -> bool:
        return self.peek().kind == kind

    def check_ident(self, value: str) -> bool:
        tok = self.peek()
        return tok.kind == TOK_IDENT and tok.value == value

    def match(self, kind: int) -> bool:
        if self.check(kind):
            self.advance()
            return True
        return False

    def match_ident(self, value: str) -> bool:
        if self.check_ident(value):
            self.advance()
            return True
        return False

    def loc(self) -> SourceLocation:
        tok = self.peek()
        return SourceLocation(file=self.file_name, line=tok.line, column=tok.col)

    # -- Module parsing ------------------------------------------------------

    def parse_module(self) -> ContractNode:
        # F-0424: `use` lines go inside the module.
        while self.check_ident("use"):
            self.errors.append(Diagnostic(message=OUTSIDE_CONTRACT, severity=Severity.ERROR, loc=self.loc()))
            self._skip_use_decl()

        # `unsafe module Name { ... }` marks an UnsafeSmartContract -- the
        # asm-escape-hatch base class. Plain `module Name { ... }` infers
        # SmartContract / StatefulSmartContract structurally as before.
        is_unsafe = self.match_ident("unsafe")

        # module Name { ... }
        # N-490: the synthesized constructor is anchored at the first struct's
        # `struct` keyword (the `resource` token when it stands alone), or at
        # `module` when the contract declares no struct.
        ctor_loc = self.loc()
        saw_struct = False
        if not self.match_ident("module"):
            raise ValueError("expected 'module' keyword")

        name_tok = self.expect(TOK_IDENT)
        module_name = name_tok.value

        self.expect(TOK_LBRACE)

        properties: list[PropertyNode] = []
        methods: list[MethodNode] = []
        parent_class = "SmartContract"  # default
        if is_unsafe:
            parent_class = "UnsafeSmartContract"
        unknown_end = -1  # where the last run of unknown tokens ended

        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            # N-093: attributes before a function (`#[sighash(...)]`). Anything
            # else they precede reads neither directive, so each one is refused.
            attrs = self._parse_attributes()
            if attrs and not (self.check_ident("public") or self.check_ident("fun")):
                self._report_lost_attributes(attrs)

            # Skip use declarations inside the module
            if self.check_ident("use"):
                self._skip_use_decl()
                continue

            # resource struct or struct
            if self.check_ident("resource") or self.check_ident("struct"):
                is_resource = self.check_ident("resource")
                kind_loc = self.loc()
                if is_resource:
                    self.advance()  # skip "resource"
                    if self.check_ident("struct"):
                        kind_loc = self.loc()
                if not saw_struct:
                    saw_struct = True
                    ctor_loc = kind_loc
                else:
                    self.errors.append(Diagnostic(message=MOVE_SECOND_STRUCT, severity=Severity.ERROR, loc=kind_loc))
                props, names_stateful = self._parse_move_struct()
                if not is_unsafe and (
                    is_resource or names_stateful or any(not p.readonly for p in props)
                ):
                    parent_class = "StatefulSmartContract"
                properties.extend(props)
                continue

            # public fun or fun
            if self.check_ident("public") or self.check_ident("fun"):
                method, has_mut = self._parse_move_function(attrs)
                if has_mut and not is_unsafe:
                    parent_class = "StatefulSmartContract"
                methods.append(method)
                continue

            # F-0424: one error for a run of unknown tokens.
            if self.pos != unknown_end:
                self.errors.append(Diagnostic(message=MOVE_UNKNOWN_ITEM, severity=Severity.ERROR, loc=self.loc()))
            self.advance()
            unknown_end = self.pos

        self.expect(TOK_RBRACE)
        if not self.check(TOK_EOF):
            self.errors.append(Diagnostic(message=OUTSIDE_CONTRACT, severity=Severity.ERROR, loc=self.loc()))

        # Build constructor from properties
        constructor = self._build_move_constructor(properties, ctor_loc)

        return ContractNode(
            name=module_name,
            parent_class=parent_class,
            properties=properties,
            constructor=constructor,
            methods=methods,
            source_file=self.file_name,
        )

    def _skip_use_decl(self) -> None:
        # use path::to::module::{Type1, Type2};
        while not self.check(TOK_SEMICOLON) and not self.check(TOK_EOF):
            self.advance()
        self.match(TOK_SEMICOLON)

    # -- Struct parsing ------------------------------------------------------

    def _parse_move_struct(self) -> tuple[list[PropertyNode], bool]:
        """Returns the properties, and whether ``has`` names
        ``StatefulSmartContract`` as the base class (F-0455)."""
        self.expect_ident("struct")

        # struct name
        self.expect(TOK_IDENT)  # skip struct name (same as module name)

        # Optional: has key, store, copy, drop abilities
        names_stateful = False
        if self.check_ident("has"):
            self.advance()
            while self.peek().kind == TOK_IDENT or self.peek().kind == TOK_COMMA:
                if self.advance().value == "StatefulSmartContract":
                    names_stateful = True

        self.expect(TOK_LBRACE)

        props: list[PropertyNode] = []
        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            # N-093: `#[embed_always]` before a field is the native spelling of
            # `@embedAlways`; `#[sighash(...)]` here annotates nothing.
            embed_always = False
            for attr in self._parse_attributes():
                if attr.kind == "embed_always":
                    embed_always = True
                else:
                    self._report_lost_attributes([attr])
            name_tok = self.expect(TOK_IDENT)
            field_name = self.declare(name_tok.value)

            self.expect(TOK_COLON)

            # Detect &mut prefix before parsing the type name
            is_mut = (
                self.check(TOK_AMP)
                and self.pos + 1 < len(self.tokens)
                and self.tokens[self.pos + 1].kind == TOK_IDENT
                and self.tokens[self.pos + 1].value == "mut"
            )
            type_node = self._parse_move_type_node()

            # &mut fields are mutable; all others are readonly
            readonly = not is_mut

            # Parse optional initializer: = value
            initializer = None
            if self.match(TOK_ASSIGN):
                initializer = self._parse_move_expression()

            props.append(PropertyNode(
                name=field_name,
                type=type_node,
                readonly=readonly,
                initializer=initializer,
                embed_always=embed_always,
                source_location=self.loc(),
            ))

            self.match(TOK_COMMA)

        self.expect(TOK_RBRACE)
        return props, names_stateful

    def _parse_move_type_name(self) -> str:
        # Handle & references
        if self.match(TOK_AMP):
            # &mut or &
            self.match_ident("mut")

        name_tok = self.expect(TOK_IDENT)
        name = name_tok.value

        # Handle path types: module::Type
        while self.match(TOK_COLONCOLON):
            next_tok = self.expect(TOK_IDENT)
            name = next_tok.value  # use the final component

        if name != "FixedArray" and self.check(TOK_LT):
            message = MOVE_NO_VECTOR if name == "vector" else f"type '{name}' takes no type arguments"
            self.errors.append(Diagnostic(message=message, severity=Severity.ERROR,
                                          loc=SourceLocation(file=self.file_name, line=name_tok.line, column=name_tok.col)))

        # Handle generic types: Type<T> — balance nested generics, accepting
        # `>>` as a two-`>` close so `FixedArray<FixedArray<T, N>, M>` parses
        # via the legacy name-only path too.
        if self.match(TOK_LT):
            depth = 1
            while depth > 0 and not self.check(TOK_EOF):
                if self.check(TOK_LT):
                    depth += 1
                    self.advance()
                    continue
                if self.check(TOK_GT):
                    depth -= 1
                    self.advance()
                    continue
                if self.check(TOK_SHR):
                    depth -= 2
                    if depth < 0:
                        depth = 0
                    self.advance()
                    continue
                self.advance()

        return name

    def _parse_move_type_node(self) -> TypeNode:
        """Move-style type parser that returns a TypeNode, with full nested
        ``FixedArray<T, N>`` support. The lexer eagerly forms ``>>`` as a
        shift token; ``_consume_move_generic_close`` splits it back into
        two ``>`` when closing a nested generic argument list."""
        if self.match(TOK_AMP):
            self.match_ident("mut")

        name_tok = self.expect(TOK_IDENT)
        name = name_tok.value

        while self.match(TOK_COLONCOLON):
            next_tok = self.expect(TOK_IDENT)
            name = next_tok.value

        if name == "FixedArray" and self.check(TOK_LT):
            self.advance()  # <
            with self._nest.nested(self.loc):
                inner = self._parse_move_type_node()
            self.expect(TOK_COMMA)
            len_tok = self.expect(TOK_NUMBER)
            try:
                length = int(len_tok.value)
                if length < 0:
                    raise ValueError
            except (ValueError, TypeError):
                self.add_error(
                    f"FixedArray length must be a non-negative integer literal, got {len_tok.value!r}"
                )
                length = 0
            self._consume_move_generic_close()
            return FixedArrayType(element=inner, length=length)

        if name == "vector" and self.check(TOK_LT):
            self.errors.append(Diagnostic(message=MOVE_NO_VECTOR, severity=Severity.ERROR, loc=SourceLocation(file=self.file_name, line=name_tok.line, column=name_tok.col)))
            self.advance()
            with self._nest.nested(self.loc):
                self._parse_move_type_node()  # discard inner type
            self._consume_move_generic_close()
            return PrimitiveType(name="ByteString")

        # F-0723: no other type takes arguments. Skip them after the error.
        if self.check(TOK_LT):
            self.errors.append(Diagnostic(message=f"type '{name}' takes no type arguments", severity=Severity.ERROR,
                                          loc=SourceLocation(file=self.file_name, line=name_tok.line, column=name_tok.col)))
            self.advance()
            depth = 1
            while depth > 0 and not self.check(TOK_EOF):
                if self.check(TOK_LT):
                    depth += 1
                    self.advance()
                    continue
                if self.check(TOK_GT):
                    depth -= 1
                    self.advance()
                    continue
                if self.check(TOK_SHR):
                    depth -= 2
                    if depth < 0:
                        depth = 0
                    self.advance()
                    continue
                self.advance()

        return _move_map_type(name)

    def _consume_move_generic_close(self) -> None:
        """Close a generic argument list, splitting ``>>`` into two ``>``."""
        if self.check(TOK_GT):
            self.advance()
            return
        if self.check(TOK_SHR):
            # Rewrite the current `>>` token to `>` in place so the outer
            # close can consume the remaining half.
            tok = self.tokens[self.pos]
            self.tokens[self.pos] = Token(TOK_GT, ">", tok.line, tok.col + 1)
            return
        self.expect(TOK_GT)

    # -- Function parsing ----------------------------------------------------

    def _parse_attributes(self) -> list[_MoveAttribute]:
        """N-093: parse `#[...]` attributes. Only `#[embed_always]` and
        `#[sighash(FLAGS)]` exist; any other attribute is refused (it would
        otherwise be ignored). For `sighash`, `flags` is the `|`-joined
        identifier list, or `None` when the parentheses hold anything else or
        are missing."""
        attrs: list[_MoveAttribute] = []
        while self.check(TOK_HASH):
            loc = self.loc()
            self.advance()
            self.expect(TOK_LBRACKET)
            name = self.advance().value if self.check(TOK_IDENT) else ""
            flags: str | None = None
            has_args = False
            if self.check(TOK_LPAREN):
                has_args = True
                self.advance()
                text = ""
                ok = True
                depth = 1
                while not self.check(TOK_EOF):
                    t = self.peek()
                    if t.kind == TOK_LPAREN:
                        depth += 1
                    if t.kind == TOK_RPAREN:
                        depth -= 1
                        if depth == 0:
                            break
                    if t.kind in (TOK_IDENT, TOK_PIPE):
                        text += t.value
                    else:
                        ok = False
                    self.advance()
                self.expect(TOK_RPAREN)
                flags = text if ok else None
            while not self.check(TOK_RBRACKET) and not self.check(TOK_EOF):
                self.advance()
            self.expect(TOK_RBRACKET)
            if name == "embed_always" and not has_args:
                attrs.append(_MoveAttribute("embed_always", None, loc))
            elif name == "sighash":
                attrs.append(_MoveAttribute("sighash", flags, loc))
            else:
                self.errors.append(Diagnostic(
                    message=unknown_move_attribute_message(name + ("(...)" if has_args else "")),
                    severity=Severity.ERROR, loc=loc))
        return attrs

    def _report_lost_attributes(self, attrs: list[_MoveAttribute]) -> None:
        for attr in attrs:
            self.errors.append(Diagnostic(
                message=lost_directive_message("@sighash" if attr.kind == "sighash" else "@embedAlways"),
                severity=Severity.ERROR, loc=attr.loc))

    def _parse_move_function(self, attrs: list[_MoveAttribute] | None = None) -> tuple[MethodNode, bool]:
        """Returns (method, has_mut_receiver)."""
        attrs = attrs or []
        location = self.loc()
        visibility = "private"

        if self.match_ident("public"):
            visibility = "public"

        self.expect_ident("fun")

        name_tok = self.expect(TOK_IDENT)
        name = self.declare(name_tok.value)

        params, has_mut = self._parse_move_params()

        # Optional return type: : Type
        has_return_type = False
        declared_ret = None
        if self.match(TOK_COLON):
            # N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
            ret_type = self._parse_move_type_node()
            reject_unknown_return_type(self.errors, ret_type, name, location, visibility == "public")
            declared_ret = declared_return_type(ret_type)
            has_return_type = True

        body = self._parse_move_block()
        # Every nested block folded itself on the way up, so a stub that
        # survives to here -- at ANY depth -- is a `while` the bounded-loop
        # model cannot represent. Refuse it rather than lower a dummy iterator.
        unfolded: list[Statement] = []
        _collect_unfolded_move_whiles(body, unfolded)
        for _ in unfolded:
            self.add_error(MOVE_WHILE_SHAPE_DIAGNOSTIC)

        # Move allows an implicit return of the final expression when the
        # function declares a return type. Convert the trailing expression
        # statement into an explicit return statement so the type checker
        # can infer the method's return type.
        # N-511: also through the arms of a trailing if/else.
        if has_return_type:
            promote_tail_returns(body)

        # N-093: `#[sighash(FLAGS)]` on the function; `#[embed_always]` here
        # annotates nothing.
        self._report_lost_attributes([a for a in attrs if a.kind != "sighash"])
        sighash = resolve_native_sighash(
            name, visibility == "public", [a.flags for a in attrs if a.kind == "sighash"],
        )
        if sighash is not None and sighash.error is not None:
            self.errors.append(Diagnostic(message=sighash.error, severity=Severity.ERROR, loc=location))

        return MethodNode(
            name=name,
            params=params,
            body=body,
            visibility=visibility,
            sighash_type=sighash.value if sighash is not None else None,
            return_type=declared_ret,
            source_location=location,
        ), has_mut

    def _parse_assert_code(self) -> None:
        """Skip the optional error code of assert!, an integer literal (F-0484)."""
        if not self.match(TOK_COMMA):
            return
        loc = self.loc()
        if not isinstance(self._parse_move_expression(), BigIntLiteral):
            self.errors.append(Diagnostic(message=MOVE_ASSERT_CODE, severity=Severity.ERROR, loc=loc))

    def _parse_move_params(self) -> tuple[list[ParamNode], bool]:
        """Returns (params, has_mut_receiver)."""
        self.expect(TOK_LPAREN)
        params: list[ParamNode] = []
        has_mut_receiver = False

        while not self.check(TOK_RPAREN) and not self.check(TOK_EOF):
            # Skip &self, self, &mut self, contract: &ContractName
            if self.check_ident("self"):
                self.advance()
                if self.match(TOK_COMMA):
                    continue
                break

            # Check for & prefix
            is_mut = False
            if self.check(TOK_AMP):
                self.advance()
                if self.match_ident("mut"):
                    is_mut = True

            name_loc = self.loc()
            name_tok = self.expect(TOK_IDENT)
            param_name = name_tok.value

            self.expect(TOK_COLON)

            # Check for & in type
            type_is_mut = False
            if self.check(TOK_AMP):
                self.advance()
                if self.match_ident("mut"):
                    type_is_mut = True

            type_name = self._parse_move_type_name()

            # Skip self/contract parameters
            if param_name in ("self", "contract"):
                if is_mut or type_is_mut:
                    has_mut_receiver = True
                if self.match(TOK_COMMA):
                    continue
                break

            if is_mut or type_is_mut:
                self.errors.append(Diagnostic(message=MOVE_MUT_PARAM, severity=Severity.ERROR, loc=name_loc))
            camel_name = self.declare(param_name)
            params.append(ParamNode(
                name=camel_name,
                type=_move_map_type(type_name),
            ))

            if not self.match(TOK_COMMA):
                break

        self.expect(TOK_RPAREN)
        return params, has_mut_receiver

    # -- Block parsing -------------------------------------------------------

    def _parse_move_block(self) -> list[Statement]:
        self.expect(TOK_LBRACE)
        stmts: list[Statement] = []
        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            # Skip bare semicolons (e.g. after if {} else {};)
            if self.match(TOK_SEMICOLON):
                continue
            stmt = self._parse_move_statement()
            if stmt is not None:
                stmts.append(stmt)
        self.expect(TOK_RBRACE)
        return _fold_move_while_as_for(stmts)

    # -- Statement parsing ---------------------------------------------------

    def _parse_move_statement(self) -> Statement | None:
        with self._nest.nested(self.loc):
            return self._parse_move_statement_inner()

    def _parse_move_statement_inner(self) -> Statement | None:
        location = self.loc()

        # let [mut] name [: Type] = expr;
        if self.check_ident("let"):
            return self._parse_move_let_decl(location)

        # assert!(expr, code) or assert_eq!(a, b)
        if self.check_ident("assert!") or self.check_ident("assert_eq!"):
            return self._parse_move_assert(location)

        # if condition { ... } [else { ... }]
        if self.check_ident("if"):
            return self._parse_move_if(location)

        # while
        if self.check_ident("while"):
            return self._parse_move_while(location)

        # loop
        if self.check_ident("loop"):
            return self._parse_move_loop(location)

        # return expr;
        if self.check_ident("return"):
            return self._parse_move_return(location)

        # Expression statement or assignment
        return self._parse_move_expr_statement(location)

    def _parse_move_let_decl(self, loc: SourceLocation) -> Statement:
        self.expect_ident("let")

        mutable = False
        if self.match_ident("mut"):
            mutable = True

        name_tok = self.expect(TOK_IDENT)
        var_name = self.declare(name_tok.value)

        type_node: TypeNode | None = None
        if self.match(TOK_COLON):
            type_name = self._parse_move_type_name()
            type_node = _move_map_type(type_name)

        init: Expression
        if self.match(TOK_ASSIGN):
            init = self._parse_move_expression()
        else:
            # F-0260: refused (spec/grammar.md requires an initializer); the
            # zero placeholder only keeps the AST well-formed after the error.
            self.errors.append(Diagnostic(
                message=missing_initializer_message(name_tok.value), severity=Severity.ERROR, loc=loc,
            ))
            init = BigIntLiteral(value=0)

        self.expect(TOK_SEMICOLON)

        return VariableDeclStmt(
            name=var_name,
            type=type_node,
            mutable=mutable,
            init=init,
            source_location=loc,
        )

    def _parse_move_assert(self, loc: SourceLocation) -> Statement:
        tok = self.advance()  # consume assert! or assert_eq!

        self.expect(TOK_LPAREN)

        if tok.value == "assert_eq!":
            # assert_eq!(a, b) -> assert(a === b)
            start = self.loc()
            left = self._parse_move_expression()
            self.expect(TOK_COMMA)
            right = self._parse_move_expression()
            if self.match(TOK_COMMA):
                self.errors.append(Diagnostic(message=MOVE_ASSERT_EQ_CODE, severity=Severity.ERROR, loc=self.loc()))
                self._parse_move_expression()
            self.expect(TOK_RPAREN)
            self.expect(TOK_SEMICOLON)

            return ExpressionStmt(
                expr=CallExpr(
                    callee=Identifier(name="assert"),
                    args=[BinaryExpr(op="===", left=left, right=right)],
                ),
                source_location=loc,
            )

        # assert!(expr, code)
        expr = self._parse_move_expression()
        # Skip optional error code
        self._parse_assert_code()
        self.expect(TOK_RPAREN)
        self.expect(TOK_SEMICOLON)

        return ExpressionStmt(
            expr=CallExpr(callee=Identifier(name="assert"), args=[expr]),
            source_location=loc,
        )

    def _parse_move_if(self, loc: SourceLocation) -> Statement:
        self.expect_ident("if")

        # Move uses parens around conditions optionally
        has_paren = self.match(TOK_LPAREN)
        condition = self._parse_move_expression()
        if has_paren:
            self.expect(TOK_RPAREN)

        then_block = self._parse_move_block()

        else_block: list[Statement] = []
        if self.match_ident("else"):
            if self.check_ident("if"):
                with self._nest.nested(self.loc):
                    else_stmt = self._parse_move_if(self.loc())
                else_block = [else_stmt]
            else:
                else_block = self._parse_move_block()

        return IfStmt(
            condition=condition,
            then=then_block,
            else_=else_block,
            source_location=loc,
        )

    def _parse_move_while(self, loc: SourceLocation) -> Statement:
        self.expect_ident("while")

        has_paren = self.match(TOK_LPAREN)
        condition = self._parse_move_expression()
        if has_paren:
            self.expect(TOK_RPAREN)

        body = self._parse_move_block()

        # Convert while loop to a for loop with no init/update for AST compatibility
        return ForStmt(
            init=VariableDeclStmt(
                name=MOVE_WHILE_STUB_ITER, mutable=True, init=BigIntLiteral(value=0), source_location=loc,
            ),
            condition=condition,
            update=ExpressionStmt(expr=BigIntLiteral(value=0), source_location=loc),
            body=body,
            source_location=loc,
        )

    def _parse_move_loop(self, loc: SourceLocation) -> Statement:
        self.expect_ident("loop")

        body = self._parse_move_block()

        # Convert loop {} to for(;;) {} -- infinite loop with true condition
        return ForStmt(
            init=VariableDeclStmt(
                name="_l", mutable=True, init=BigIntLiteral(value=0), source_location=loc,
            ),
            condition=BoolLiteral(value=True),
            update=ExpressionStmt(expr=BigIntLiteral(value=0), source_location=loc),
            body=body,
            source_location=loc,
        )

    def _parse_move_return(self, loc: SourceLocation) -> Statement:
        self.expect_ident("return")
        value: Expression | None = None
        if not self.check(TOK_SEMICOLON) and not self.check(TOK_RBRACE):
            value = self._parse_move_expression()
        self.match(TOK_SEMICOLON)
        return ReturnStmt(value=value, source_location=loc)

    def _parse_move_expr_statement(self, loc: SourceLocation) -> Statement | None:
        expr = self._parse_move_expression()
        if expr is None:
            self.advance()
            return None

        # Check for assignment: expr = value
        if self.match(TOK_ASSIGN):
            value = self._parse_move_expression()
            self.expect(TOK_SEMICOLON)
            return AssignmentStmt(target=expr, value=value, source_location=loc)

        # Check for compound assignment
        compound_ops: dict[int, str] = {
            TOK_PLUSEQ: "+",
            TOK_MINUSEQ: "-",
            TOK_STAREQ: "*",
            TOK_SLASHEQ: "/",
            TOK_PERCENTEQ: "%",
        }
        for kind, bin_op in compound_ops.items():
            if self.match(kind):
                right = self._parse_move_expression()
                self.expect(TOK_SEMICOLON)
                value = BinaryExpr(op=bin_op, left=expr, right=right)
                return AssignmentStmt(target=expr, value=value, source_location=loc)

        self.match(TOK_SEMICOLON)
        return ExpressionStmt(expr=expr, source_location=loc)

    # -- Expression parsing (recursive descent with precedence) ---------------

    def _parse_move_expression(self) -> Expression:
        with self._nest.nested(self.loc):
            return self._parse_move_or()

    def _parse_move_or(self) -> Expression:
        start = self.loc()
        left = self._parse_move_and()
        while self.match(TOK_PIPEPIPE):
            right = self._parse_move_and()
            left = BinaryExpr(op="||", left=left, right=right, source_location=start)
        return left

    def _parse_move_and(self) -> Expression:
        start = self.loc()
        left = self._parse_move_bitwise_or()
        while self.match(TOK_AMPAMP):
            right = self._parse_move_bitwise_or()
            left = BinaryExpr(op="&&", left=left, right=right, source_location=start)
        return left

    def _parse_move_bitwise_or(self) -> Expression:
        start = self.loc()
        left = self._parse_move_bitwise_xor()
        while self.match(TOK_PIPE):
            right = self._parse_move_bitwise_xor()
            left = BinaryExpr(op="|", left=left, right=right, source_location=start)
        return left

    def _parse_move_bitwise_xor(self) -> Expression:
        start = self.loc()
        left = self._parse_move_bitwise_and()
        while self.match(TOK_CARET):
            right = self._parse_move_bitwise_and()
            left = BinaryExpr(op="^", left=left, right=right, source_location=start)
        return left

    def _parse_move_bitwise_and(self) -> Expression:
        start = self.loc()
        left = self._parse_move_equality()
        while self.match(TOK_AMP):
            right = self._parse_move_equality()
            left = BinaryExpr(op="&", left=left, right=right, source_location=start)
        return left

    def _parse_move_equality(self) -> Expression:
        start = self.loc()
        left = self._parse_move_comparison()
        while True:
            if self.match(TOK_EQEQ):
                right = self._parse_move_comparison()
                left = BinaryExpr(op="===", left=left, right=right, source_location=start)  # Map == to ===
            elif self.match(TOK_NOTEQ):
                right = self._parse_move_comparison()
                left = BinaryExpr(op="!==", left=left, right=right, source_location=start)  # Map != to !==
            else:
                break
        return left

    def _parse_move_comparison(self) -> Expression:
        start = self.loc()
        left = self._parse_move_shift()
        while True:
            if self.match(TOK_LT):
                right = self._parse_move_shift()
                left = BinaryExpr(op="<", left=left, right=right, source_location=start)
            elif self.match(TOK_LTEQ):
                right = self._parse_move_shift()
                left = BinaryExpr(op="<=", left=left, right=right, source_location=start)
            elif self.match(TOK_GT):
                right = self._parse_move_shift()
                left = BinaryExpr(op=">", left=left, right=right, source_location=start)
            elif self.match(TOK_GTEQ):
                right = self._parse_move_shift()
                left = BinaryExpr(op=">=", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_move_shift(self) -> Expression:
        start = self.loc()
        left = self._parse_move_additive()
        while True:
            if self.match(TOK_SHL):
                right = self._parse_move_additive()
                left = BinaryExpr(op="<<", left=left, right=right, source_location=start)
            elif self.match(TOK_SHR):
                right = self._parse_move_additive()
                left = BinaryExpr(op=">>", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_move_additive(self) -> Expression:
        start = self.loc()
        left = self._parse_move_multiplicative()
        while True:
            if self.match(TOK_PLUS):
                right = self._parse_move_multiplicative()
                left = BinaryExpr(op="+", left=left, right=right, source_location=start)
            elif self.match(TOK_MINUS):
                right = self._parse_move_multiplicative()
                left = BinaryExpr(op="-", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_move_multiplicative(self) -> Expression:
        start = self.loc()
        left = self._parse_move_unary()
        while True:
            if self.match(TOK_STAR):
                right = self._parse_move_unary()
                left = BinaryExpr(op="*", left=left, right=right, source_location=start)
            elif self.match(TOK_SLASH):
                right = self._parse_move_unary()
                left = BinaryExpr(op="/", left=left, right=right, source_location=start)
            elif self.match(TOK_PERCENT):
                right = self._parse_move_unary()
                left = BinaryExpr(op="%", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_move_unary(self) -> Expression:
        op_loc = self.loc()
        if self.match(TOK_BANG):
            with self._nest.nested(self.loc):
                operand = self._parse_move_unary()
            return UnaryExpr(op="!", operand=operand, source_location=op_loc)
        if self.match(TOK_MINUS):
            with self._nest.nested(self.loc):
                operand = self._parse_move_unary()
            return UnaryExpr(op="-", operand=operand, source_location=op_loc)
        if self.match(TOK_TILDE):
            with self._nest.nested(self.loc):
                operand = self._parse_move_unary()
            return UnaryExpr(op="~", operand=operand, source_location=op_loc)
        # Skip & (reference) -- it's a no-op in the Runar context
        if self.match(TOK_AMP):
            self.match_ident("mut")  # &mut expr -- skip both
            with self._nest.nested(self.loc):
                return self._parse_move_unary()
        # Dereference * -- also a no-op
        if self.check(TOK_STAR) and self._is_deref():
            self.advance()
            with self._nest.nested(self.loc):
                return self._parse_move_unary()
        return self._parse_move_postfix()

    def _is_deref(self) -> bool:
        # Simple heuristic: if * is followed by an identifier or (, it's a dereference
        if self.pos + 1 < len(self.tokens):
            nxt = self.tokens[self.pos + 1]
            return nxt.kind == TOK_IDENT or nxt.kind == TOK_LPAREN
        return False

    def _parse_move_postfix(self) -> Expression:
        expr = self._parse_move_primary()
        while True:
            if self.match(TOK_DOT):
                prop_tok = self.expect(TOK_IDENT)
                prop_name = _snake_to_camel(prop_tok.value)

                # Check if this is a method call
                if self.check(TOK_LPAREN):
                    args = self._parse_move_call_args()
                    # Handle contract.field -> PropertyAccessExpr
                    if isinstance(expr, Identifier) and expr.name in ("self", "contract"):
                        # contract.method() or self.method()
                        expr = CallExpr(
                            callee=MemberExpr(
                                object=Identifier(name="this"),
                                property=prop_name,
                            ),
                            args=args,
                        )
                    else:
                        expr = CallExpr(
                            callee=MemberExpr(object=expr, property=prop_name),
                            args=args,
                        )
                else:
                    # Property access
                    if isinstance(expr, Identifier) and expr.name in ("self", "contract"):
                        expr = PropertyAccessExpr(property=prop_name)
                    else:
                        expr = MemberExpr(object=expr, property=prop_name)

            elif self.match(TOK_LBRACKET):
                index = self._parse_move_expression()
                self.expect(TOK_RBRACKET)
                expr = IndexAccessExpr(object=expr, index=index)

            elif self.match(TOK_PLUSPLUS):
                expr = IncrementExpr(operand=expr, prefix=False)

            elif self.match(TOK_MINUSMINUS):
                expr = DecrementExpr(operand=expr, prefix=False)

            else:
                break
        return expr

    def _parse_move_primary(self) -> Expression:
        tok = self.peek()

        if tok.kind == TOK_NUMBER:
            self.advance()
            return _parse_move_number(tok.value)

        if tok.kind == TOK_STRING:
            self.advance()
            return ByteStringLiteral(value=tok.value, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col))

        if tok.kind == TOK_IDENT:
            self.advance()
            name = tok.value

            # Boolean literals
            if name == "true":
                return BoolLiteral(value=True)
            if name == "false":
                return BoolLiteral(value=False)
            if name in ("self", "contract"):
                return Identifier(name=name)

            # Handle path access: module::function(...)
            if self.match(TOK_COLONCOLON):
                next_tok = self.expect(TOK_IDENT)
                name = next_tok.value
                # Continue consuming :: segments
                while self.match(TOK_COLONCOLON):
                    next_tok = self.expect(TOK_IDENT)
                    name = next_tok.value

            # Map builtins
            mapped_name = _move_map_builtin(name)

            # Function call
            if self.check(TOK_LPAREN):
                args = self._parse_move_call_args()
                # Free helper functions in Move take `contract: &Self` as the
                # first argument. The parser drops `contract` from helper
                # parameter lists on the definition side, so strip a matching
                # `contract`/`self` identifier as the first argument at call
                # sites too.
                if args and isinstance(args[0], Identifier) and args[0].name in ("contract", "self"):
                    args = args[1:]
                return CallExpr(callee=Identifier(name=mapped_name, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col)), args=args)

            return Identifier(name=mapped_name, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col))

        if tok.kind == TOK_LPAREN:
            self.advance()
            expr = self._parse_move_expression()
            self.expect(TOK_RPAREN)
            return expr

        if tok.kind == TOK_LBRACKET:
            return self._parse_move_array_literal()

        self.add_error(f"line {tok.line}: unexpected token {tok.value!r}")
        self.advance()
        return BigIntLiteral(value=0)

    def _parse_move_array_literal(self) -> Expression:
        """Parse a bare array literal `[a, b, c]` and emit an ArrayLiteralExpr."""
        self.expect(TOK_LBRACKET)
        elements: list[Expression] = []
        while not self.check(TOK_RBRACKET) and not self.check(TOK_EOF):
            elements.append(self._parse_move_expression())
            if not self.match(TOK_COMMA):
                break
        self.expect(TOK_RBRACKET)
        return ArrayLiteralExpr(elements=elements)

    def _parse_move_call_args(self) -> list[Expression]:
        self.expect(TOK_LPAREN)
        args: list[Expression] = []
        while not self.check(TOK_RPAREN) and not self.check(TOK_EOF):
            arg = self._parse_move_expression()
            args.append(arg)
            if not self.match(TOK_COMMA):
                break
        self.expect(TOK_RPAREN)
        return args

    # -- Constructor builder -------------------------------------------------

    def _build_move_constructor(self, properties: list[PropertyNode], loc: SourceLocation) -> MethodNode:
        # Only include properties without initializers as constructor params
        uninit_props = [p for p in properties if p.initializer is None]

        params: list[ParamNode] = []
        for prop in uninit_props:
            params.append(ParamNode(name=prop.name, type=prop.type))

        super_args: list[Expression] = [
            Identifier(name=prop.name) for prop in uninit_props
        ]

        body: list[Statement] = [
            ExpressionStmt(
                expr=CallExpr(
                    callee=Identifier(name="super"),
                    args=super_args,
                ),
                source_location=loc,
            ),
        ]
        # Add property assignments: this.prop = prop (only non-initialized)
        for prop in uninit_props:
            body.append(
                AssignmentStmt(
                    target=PropertyAccessExpr(property=prop.name),
                    value=Identifier(name=prop.name),
                    source_location=loc,
                )
            )

        return MethodNode(
            name="constructor",
            params=params,
            body=body,
            visibility="public",
            source_location=loc,
        )


# ---------------------------------------------------------------------------
# Bounded-loop folding
# ---------------------------------------------------------------------------

#: Iterator name of the synthetic ForStmt ``_parse_move_while`` emits for a
#: ``while`` that has not yet been folded into a counting loop. It is a
#: placeholder, never a real induction variable -- a surviving one is refused.
MOVE_WHILE_STUB_ITER = "_w"

#: Emitted for a ``while`` that is not a representable bounded counting loop.
MOVE_WHILE_SHAPE_DIAGNOSTIC = (
    "Move `while` must be a bounded counting loop: "
    "`let i = K; while (i < N) { ...; i = i + 1; }`, or the counting-down form "
    "`let i = K; while (i > N) { ...; i = i - 1; }`. The iterator declaration, "
    "the comparison direction and a unit step must all agree."
)


# ---------------------------------------------------------------------------
# Number parsing
# ---------------------------------------------------------------------------

def _fold_move_while_as_for(stmts: list[Statement]) -> list[Statement]:
    """Fold the canonical Move bounded-loop patterns into a single ForStmt.

    ::

        let i: Int = K;          let i: Int = K;
        while (i < N) {          while (i > N) {
          ...                      ...
          i = i + 1;               i = i - 1;
        }                        }

    so downstream ANF lowering produces identical bounded-loop IR across all
    formats.

    The COUNTING-DOWN column used to be missing: the fold matched
    ``last.value.op == "+"`` only, so ``i = i - 1`` fell through to the
    unfolded stub -- a ForStmt over the dummy iterator ``_w = 0`` -- and ANF
    lowering read start 0 off the dummy, inferred step -1 from the ``>``, and
    computed a trip count of 0. The loop body, and every assertion in it, was
    dropped with no diagnostic.

    The step must be a literal 1 whose SIGN agrees with the comparison
    direction. ``i = i + 2`` used to fold to ``i++`` and silently run the
    wrong iterator values; ``i = i - 1`` under ``i < N`` never terminates.
    """
    out: list[Statement] = []
    i = 0
    while i < len(stmts):
        s = stmts[i]
        if i + 1 < len(stmts) and isinstance(s, VariableDeclStmt) and _is_move_while_stub(stmts[i + 1]):
            folded = _fold_move_counting_while(s, stmts[i + 1])
            if folded is not None:
                out.append(folded)
                i += 2
                continue
        out.append(s)
        i += 1
    return out


def _is_move_while_stub(stmt: Statement) -> bool:
    """Whether ``stmt`` is the shape ``_parse_move_while`` emits unfolded."""
    return (
        isinstance(stmt, ForStmt)
        and isinstance(stmt.init, VariableDeclStmt)
        and stmt.init.name == MOVE_WHILE_STUB_ITER
    )


def _fold_move_counting_while(decl: VariableDeclStmt, stub: ForStmt) -> Statement | None:
    """Fold ``decl`` + a ``while`` stub into a real counting ForStmt.

    Returns ``None`` when the pair is not a representable counting loop.
    """
    iter_name = decl.name
    # N-115: `while (5 > i)` folds exactly like `while (i < 5)`.
    cond = normalize_loop_condition(stub.condition, iter_name)
    if not isinstance(cond, BinaryExpr):
        return None
    if not (isinstance(cond.left, Identifier) and cond.left.name == iter_name):
        return None

    # `<`/`<=` counts up, `>`/`>=` counts down. Any other comparison is not a
    # loop bound the unrolled model can represent.
    if cond.op in ("<", "<="):
        ascending = True
    elif cond.op in (">", ">="):
        ascending = False
    else:
        return None

    # The step is the last statement of the while body.
    if not stub.body:
        return None
    last = stub.body[-1]
    if not isinstance(last, AssignmentStmt):
        return None
    if not (isinstance(last.target, Identifier) and last.target.name == iter_name):
        return None
    if not isinstance(last.value, BinaryExpr) or last.value.op not in ("+", "-"):
        return None

    def is_iter(e: Expression) -> bool:
        return isinstance(e, Identifier) and e.name == iter_name

    def is_one(e: Expression) -> bool:
        return isinstance(e, BigIntLiteral) and e.value == 1

    # Accept `i + 1`, `1 + i` (addition only) and `i - 1`.
    if last.value.op == "+":
        unit_step = (is_iter(last.value.left) and is_one(last.value.right)) or (
            is_one(last.value.left) and is_iter(last.value.right)
        )
    else:
        unit_step = is_iter(last.value.left) and is_one(last.value.right)
    if not unit_step:
        return None
    # The step's sign must agree with the comparison direction.
    if ascending != (last.value.op == "+"):
        return None

    update_expr: Expression
    if ascending:
        update_expr = IncrementExpr(operand=Identifier(name=iter_name), prefix=False)
    else:
        update_expr = DecrementExpr(operand=Identifier(name=iter_name), prefix=False)

    return ForStmt(
        init=VariableDeclStmt(
            name=iter_name,
            type=decl.type,
            mutable=True,
            init=decl.init,
            source_location=decl.source_location,
        ),
        condition=cond,
        update=ExpressionStmt(expr=update_expr, source_location=stub.source_location),
        body=list(stub.body[:-1]),
        source_location=stub.source_location,
    )


def _collect_unfolded_move_whiles(stmts: list[Statement], out: list[Statement]) -> None:
    """Collect every ``while`` stub that survived the fold, at any depth.

    A surviving stub is not a loop -- it is a ForStmt over a dummy iterator,
    and every downstream pass reads a trip count off it as if it were real.
    Refusing is the only honest outcome.
    """
    for stmt in stmts:
        if isinstance(stmt, ForStmt):
            if _is_move_while_stub(stmt):
                out.append(stmt)
            _collect_unfolded_move_whiles(list(stmt.body), out)
        elif isinstance(stmt, IfStmt):
            _collect_unfolded_move_whiles(list(stmt.then), out)
            if stmt.else_:
                _collect_unfolded_move_whiles(list(stmt.else_), out)


def _parse_move_number(s: str) -> Expression:
    # Strip type suffixes like u64, u128, etc.
    for suffix in ("u256", "u128", "u64", "u32", "u16", "u8"):
        if s.endswith(suffix):
            s = s[: -len(suffix)]
            break
    try:
        val = int(s, 0)
    except ValueError:
        val = 0
    return BigIntLiteral(value=val)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_move(source: str, file_name: str) -> ParseResult:
    """F-011: run the parser below and keep its tokenizer's diagnostics."""
    # DoS-bound size guard, enforced at every exported parser entry, not
    # just parse_source. N-136.
    from runar_compiler.frontend.input_limits import assert_source_bytes_under_limit
    assert_source_bytes_under_limit(source)
    # X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
    from runar_compiler.frontend.parser_dispatch import lone_cr_guard_result
    lone_cr = lone_cr_guard_result(source)
    if lone_cr is not None:
        return lone_cr
    lex: list = []
    return with_lex_errors(
        with_nesting_limit(file_name, lambda: _parse_move_tokens(source, file_name, lex)), lex
    )


def _parse_move_tokens(source: str, file_name: str, lex: list) -> ParseResult:
    """Parse a Move-syntax Runar contract (.runar.move)."""
    p = _MoveParser(file_name)
    p.tokens = _tokenize(source, lex, file_name)
    p.pos = 0

    try:
        contract = p.parse_module()
    except ValueError as e:
        return ParseResult(errors=[Diagnostic(message=str(e), severity=Severity.ERROR)])

    p.errors.extend(collision_diagnostics(p.declared))
    if p.errors:
        return ParseResult(contract=contract, errors=p.errors)
    return ParseResult(contract=contract)
