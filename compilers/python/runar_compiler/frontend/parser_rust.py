"""Rust DSL parser (.runar.rs) for the Runar compiler.

Ported from compilers/rust/src/frontend/parser_rustmacro.rs.
Hand-written tokenizer + recursive descent parser.
"""

from __future__ import annotations

from runar_compiler.frontend.diagnostic import declared_return_type  # D12 FE-F4

from runar_compiler.frontend.tail_return import has_value_return, promote_tail_returns
from runar_compiler.frontend.ast_nodes import (
    ContractNode, PropertyNode, MethodNode, ParamNode, SourceLocation,
    PrimitiveType, FixedArrayType, CustomType, TypeNode,
    BigIntLiteral, BoolLiteral, ByteStringLiteral, Identifier,
    ArrayLiteralExpr,
    PropertyAccessExpr, MemberExpr, BinaryExpr, UnaryExpr, CallExpr,
    TernaryExpr, IndexAccessExpr, IncrementExpr, DecrementExpr,
    VariableDeclStmt, AssignmentStmt, ExpressionStmt, IfStmt, ForStmt,
    ReturnStmt, Expression, Statement, is_primitive_type,
)
from runar_compiler.frontend.parser_dispatch import ParseResult
from runar_compiler.frontend.constructor_writes import INIT_STATEMENT_MESSAGE
from runar_compiler.frontend.input_limits import NestingCounter, SourceNestingError, with_nesting_limit  # F-213
from runar_compiler.frontend.int_literal import invalid_integer_literal, lex_number  # F-026
from runar_compiler.frontend.diagnostic import (  # F-011
    OUTSIDE_CONTRACT,
    RUST_OUTSIDE_FUNCTION,
    unsigned_type_message,
    JAVA_CHAR_LITERAL,
    UNTERMINATED_BLOCK_COMMENT,
    UNTERMINATED_STRING_LITERAL,
    expected_token,
    lex_error,
    with_lex_errors,
)
from runar_compiler.frontend.diagnostic import Diagnostic, Severity, reject_unknown_return_type, static_method_message
from runar_compiler.frontend.identifier_collision import collision_diagnostics
from runar_compiler.frontend.sighash_directive import lost_directive_message, resolve_native_sighash


# ---------------------------------------------------------------------------
# Token types
# ---------------------------------------------------------------------------

# X-0052: which impl blocks may hold contract methods. Same sentences in all
# seven tiers.
_NESTED_IMPL_MESSAGE = (
    "impl block inside another item (module, function or macro): a contract's "
    "impl blocks must be at the top level of the file"
)
_SECOND_CONTRACT_MESSAGE = (
    "more than one contract struct in the file: a contract file holds exactly one contract struct"
)
_NESTED_CONTRACT_MESSAGE = (
    "contract struct inside another item (module, function or macro): the contract struct must be at the top level of the file"
)
# F-0425: an attribute the parser does not know is refused, not dropped. A
# misspelled #[readonly] made the field mutable state, and with it the contract
# a stateful one; a misspelled #[sighash(...)] lost the sighash type.
_UNSUPPORTED_FIELD_ATTR = "unsupported attribute #[{}] on a contract field (expected readonly or embed_always)"
_UNSUPPORTED_METHOD_ATTR = "unsupported attribute #[{}] on a contract method (expected sighash)"
_UNSUPPORTED_CFG_MESSAGE = (
    "conditional compilation (cfg, cfg_attr) is not supported here: only #[cfg(test)] is, and the item "
    "under it is not part of the contract"
)
# F-0215: every tier's .runar.rs parser emits these verbatim.
_INCREMENT_MESSAGE = "'++' is not supported in .runar.rs source; write x += 1 to increment"
_DECREMENT_MESSAGE = "'--' is not supported in .runar.rs source; write x -= 1 to decrement, or -(-x) to negate twice"
_RAW_STRING_MESSAGE = 'raw string literals (r"...", br"...", cr"...) are not supported: write an ordinary string'

# D10 -- the diagnostic every tier shares. A `tx_preimage` field is the
# implicit preimage of a stateful contract; in a contract that resolves to
# stateless nothing checks it against the spending transaction.
STATELESS_TX_PREIMAGE_MESSAGE = (
    "a stateless contract cannot declare tx_preimage: nothing checks it against the spending transaction, "
    "so every field read from it is unverified; use #[runar::stateful_contract], or take the preimage as a "
    "method parameter and assert!(check_preimage(&preimage))"
)

TOK_EOF = 0
TOK_IDENT = 1
TOK_NUMBER = 2
TOK_HEX_STRING = 3
TOK_LPAREN = 4
TOK_RPAREN = 5
TOK_LBRACE = 6
TOK_RBRACE = 7
TOK_LBRACKET = 8
TOK_RBRACKET = 9
TOK_SEMI = 10
TOK_COMMA = 11
TOK_DOT = 12
TOK_COLON = 13
TOK_COLONCOLON = 14
TOK_ARROW = 15
TOK_PLUS = 16
TOK_MINUS = 17
TOK_STAR = 18
TOK_SLASH = 19
TOK_PERCENT = 20
TOK_EQEQ = 21
TOK_BANGEQ = 22
TOK_LT = 23
TOK_LTEQ = 24
TOK_GT = 25
TOK_GTEQ = 26
TOK_AMPAMP = 27
TOK_PIPEPIPE = 28
TOK_AMP = 29
TOK_PIPE = 30
TOK_CARET = 31
TOK_TILDE = 32
TOK_BANG = 33
TOK_EQ = 34
TOK_PLUSEQ = 35
TOK_MINUSEQ = 36
TOK_HASH_BRACKET = 37
# Keywords
TOK_USE = 50
TOK_STRUCT = 51
TOK_IMPL = 52
TOK_FN = 53
TOK_PUB = 54
TOK_LET = 55
TOK_MUT = 56
TOK_IF = 57
TOK_ELSE = 58
TOK_FOR = 59
TOK_RETURN = 60
TOK_IN = 61
TOK_TRUE = 62
TOK_FALSE = 63
TOK_SELF = 64
TOK_ASSERT_MACRO = 65
TOK_ASSERT_EQ_MACRO = 66
TOK_LSHIFT = 67
TOK_RSHIFT = 68
TOK_DOTDOT = 69


class Token:
    __slots__ = ("kind", "value", "line", "col", "raw", "neg_only")

    def __init__(self, kind: int, value: str, line: int, col: int, raw: str = "", neg_only: bool = False):
        self.kind = kind
        self.value = value
        self.line = line
        self.col = col
        # F-026: a number token's text as written, and whether it is valid
        # only under a unary minus.
        self.raw = raw
        self.neg_only = neg_only


# ---------------------------------------------------------------------------
# Name conversion: snake_case -> camelCase
# ---------------------------------------------------------------------------

_SPECIAL_BUILTINS: dict[str, str] = {
    "bool_cast": "bool",
    "verify_wots": "verifyWOTS",
    "verify_wots_plus": "verifyWOTSPlus",
    "verify_slh_dsa_sha2_128s": "verifySLHDSA_SHA2_128s",
    "verify_slh_dsa_sha2_128f": "verifySLHDSA_SHA2_128f",
    "verify_slh_dsa_sha2_192s": "verifySLHDSA_SHA2_192s",
    "verify_slh_dsa_sha2_192f": "verifySLHDSA_SHA2_192f",
    "verify_slh_dsa_sha2_256s": "verifySLHDSA_SHA2_256s",
    "verify_slh_dsa_sha2_256f": "verifySLHDSA_SHA2_256f",
    "bin_2_num": "bin2num",
    # The arbitrary-precision encoder spellings from packages/runar-rs. Mapped
    # here, BEFORE camelisation, so the answer does not depend on this tier's
    # snake_to_camel. Without them the typechecker answers "unknown function"
    # -- a TYPECHECK diagnostic, which --parse-only cannot see. R-RustBigint.
    "bin2num_big": "bin2num",
    "num2bin_big": "num2bin",
    "int_2_str": "int2str",
    "to_byte_string": "toByteString",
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
}


def _literal_int_value(expr: Expression | None) -> int | None:
    """The integer value of a literal expression, or None when it is not one.

    A negative literal arrives either as a unary minus over a positive one or
    as a directly-negative BigIntLiteral, so both shapes have to be walked --
    the same walk ANF lowering does, for the same reason (N-138).
    """
    if isinstance(expr, BigIntLiteral):
        return expr.value
    if isinstance(expr, UnaryExpr) and expr.op == "-":
        inner = _literal_int_value(expr.operand)
        return None if inner is None else -inner
    return None


def _snake_to_camel(name: str) -> str:
    """Convert snake_case to camelCase."""
    parts = name.split("_")
    if len(parts) <= 1:
        return name
    result = parts[0]
    for part in parts[1:]:
        if part:
            result += part[0].upper() + part[1:]
    return result


def _map_rust_builtin(name: str) -> str:
    """Map a Rust snake_case builtin name to the Runar camelCase equivalent."""
    if name in _SPECIAL_BUILTINS:
        return _SPECIAL_BUILTINS[name]

    camel = _snake_to_camel(name)

    # Known builtins where snake_to_camel produces the correct result
    _KNOWN: set[str] = {
        "hash160", "hash256", "sha256", "ripemd160",
        "checkSig", "checkMultiSig", "checkPreimage",
        "verifyRabinSig",
        "num2bin", "bin2num", "int2str",
        "extractLocktime", "extractOutputHash", "extractVersion",
        "extractHashPrevouts", "extractHashSequence", "extractOutpoint",
        "extractInputIndex", "extractScriptCode", "extractAmount",
        "extractSequence", "extractOutputs", "extractSigHashType",
        "addOutput", "addRawOutput", "addDataOutput",
        "reverseBytes", "toByteString",
    }
    if camel in _KNOWN:
        return camel

    return camel


# ---------------------------------------------------------------------------
# Type mapping
# ---------------------------------------------------------------------------

_TYPE_MAP: dict[str, str] = {
    "Bigint": "bigint",
    # `BigintBig` is packages/runar-rs's num_bigint::BigInt, the wide half of a
    # pair whose narrow half (`Bigint` = i64) REFUSES what it cannot represent.
    # A different Rust runtime type, the same Script primitive: reaching for it
    # must not change one emitted byte. R-RustBigint.
    "BigintBig": "bigint",
    "Int": "bigint",
    "i64": "bigint",
    "i128": "bigint",
    "bigint": "bigint",
    "Bool": "boolean",
    "bool": "boolean",
    "boolean": "boolean",
    "ByteString": "ByteString",
    "PubKey": "PubKey",
    "Sig": "Sig",
    "Sha256": "Sha256",
    "Sha256Digest": "Sha256",
    "Ripemd160": "Ripemd160",
    "Addr": "Addr",
    "SigHashPreimage": "SigHashPreimage",
    "RabinSig": "RabinSig",
    "RabinPubKey": "RabinPubKey",
    "Point": "Point",
    "P256Point": "P256Point",
    "P384Point": "P384Point",
}


def _map_rust_type(name: str) -> str:
    if name in _TYPE_MAP:
        return _TYPE_MAP[name]
    return name


def _parse_type_name(name: str) -> TypeNode:
    mapped = _map_rust_type(name)
    if is_primitive_type(mapped):
        return PrimitiveType(name=mapped)
    return CustomType(name=mapped)


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

_KEYWORDS: dict[str, int] = {
    "use": TOK_USE,
    "struct": TOK_STRUCT,
    "impl": TOK_IMPL,
    "fn": TOK_FN,
    "pub": TOK_PUB,
    "let": TOK_LET,
    "mut": TOK_MUT,
    "if": TOK_IF,
    "else": TOK_ELSE,
    "for": TOK_FOR,
    "return": TOK_RETURN,
    "in": TOK_IN,
    "true": TOK_TRUE,
    "false": TOK_FALSE,
    "self": TOK_SELF,
}


def _is_hex_digit(ch: str) -> bool:
    return ch in "0123456789abcdefABCDEF"


def _tokenize(source: str, lex: list | None = None, file_name: str = "") -> list[Token]:
    tokens: list[Token] = []
    lex = lex if lex is not None else []
    chars = source
    n = len(chars)
    pos = 0
    line = 1
    col = 0

    while pos < n:
        ch = chars[pos]

        # Whitespace
        if ch in (" ", "\t", "\r", "\n"):
            if ch == "\n":
                line += 1
                col = 0
            else:
                col += 1
            pos += 1
            continue

        # Line comments
        if ch == "/" and pos + 1 < n and chars[pos + 1] == "/":
            while pos < n and chars[pos] != "\n":
                pos += 1
            continue

        # Block comments. F-0183: they nest, as in rustc: each `/*` opens a
        # level and each `*/` closes one, so a method commented out around an
        # inner comment stays commented out. A comment still open at end of
        # file is refused, never ended silently.
        if ch == "/" and pos + 1 < n and chars[pos + 1] == "*":
            open_line, open_col = line, col
            pos += 2
            col += 2
            depth = 1
            while depth > 0 and pos < n:
                # N-406: a newline resets the column; it is not counted again.
                if chars[pos] == "\n":
                    line += 1
                    col = 0
                    pos += 1
                    continue
                if pos + 1 < n and chars[pos] == "/" and chars[pos + 1] == "*":
                    depth += 1
                    pos += 2
                    col += 2
                    continue
                if pos + 1 < n and chars[pos] == "*" and chars[pos + 1] == "/":
                    depth -= 1
                    pos += 2
                    col += 2
                    continue
                pos += 1
                col += 1
            if depth > 0:
                lex.append(lex_error(UNTERMINATED_BLOCK_COMMENT, file_name, open_line, open_col))
            continue

        l = line
        c = col

        # #[ attribute
        if ch == "#" and pos + 1 < n and chars[pos + 1] == "[":
            tokens.append(Token(TOK_HASH_BRACKET, "#[", l, c))
            pos += 2
            col += 2
            continue

        # Two-character operators
        if pos + 1 < n:
            two = chars[pos:pos + 2]
            two_kind = {
                "::": TOK_COLONCOLON,
                "->": TOK_ARROW,
                "==": TOK_EQEQ,
                "!=": TOK_BANGEQ,
                "<=": TOK_LTEQ,
                ">=": TOK_GTEQ,
                "&&": TOK_AMPAMP,
                "||": TOK_PIPEPIPE,
                "+=": TOK_PLUSEQ,
                "-=": TOK_MINUSEQ,
                "<<": TOK_LSHIFT,
                ">>": TOK_RSHIFT,
                "..": TOK_DOTDOT,
            }.get(two)
            if two_kind is not None:
                tokens.append(Token(two_kind, two, l, c))
                pos += 2
                col += 2
                continue

        # F-0215: `++` and `--` are refused wherever they stand, then read as two signs.
        if ch in "+-" and pos + 1 < n and chars[pos + 1] == ch:
            kind, msg = (TOK_PLUS, _INCREMENT_MESSAGE) if ch == "+" else (TOK_MINUS, _DECREMENT_MESSAGE)
            lex.append(lex_error(msg, file_name, l, c))
            tokens += [Token(kind, ch, l, c), Token(kind, ch, l, c + 1)]
            pos += 2
            col += 2
            continue

        # Single-character tokens
        single_map = {
            "(": TOK_LPAREN,
            ")": TOK_RPAREN,
            "{": TOK_LBRACE,
            "}": TOK_RBRACE,
            "[": TOK_LBRACKET,
            "]": TOK_RBRACKET,
            ";": TOK_SEMI,
            ",": TOK_COMMA,
            ".": TOK_DOT,
            ":": TOK_COLON,
            "+": TOK_PLUS,
            "-": TOK_MINUS,
            "*": TOK_STAR,
            "/": TOK_SLASH,
            "%": TOK_PERCENT,
            "<": TOK_LT,
            ">": TOK_GT,
            "&": TOK_AMP,
            "|": TOK_PIPE,
            "^": TOK_CARET,
            "~": TOK_TILDE,
            "!": TOK_BANG,
            "=": TOK_EQ,
        }
        single_kind = single_map.get(ch)
        if single_kind is not None:
            tokens.append(Token(single_kind, ch, l, c))
            pos += 1
            col += 1
            continue

        # Hex literal: 0x...
        # (lowercase x only, as the TS reference: `0X` is an invalid integer)
        if ch == "0" and pos + 1 < n and chars[pos + 1] == "x":
            pos += 2
            col += 2
            start = pos
            while pos < n and _is_hex_digit(chars[pos]):
                pos += 1
                col += 1
            val = chars[start:pos]
            tokens.append(Token(TOK_HEX_STRING, val, l, c))
            continue

        # Double-quoted string literal — treated as hex ByteString like in TS/Sol/Move
        if ch == '"':
            pos += 1
            col += 1
            start = pos
            while pos < n and chars[pos] != '"':
                # A backslash escapes the next character (as in the TS
                # reference), so `\"` does not close the literal.
                if chars[pos] == "\\" and pos + 1 < n:
                    pos += 1
                    col += 1
                if chars[pos] == "\n":
                    line += 1
                    col = 0
                else:
                    col += 1
                pos += 1
            val = chars[start:pos]
            # F-011: Rust strings may span lines, so only end of file leaves
            # one unterminated.
            if pos < n:
                pos += 1  # skip closing quote
                col += 1
            else:
                lex.append(lex_error(UNTERMINATED_STRING_LITERAL, file_name, l, c))
            tokens.append(Token(TOK_HEX_STRING, val, l, c))
            continue

        # Number (F-026): the whole glued [0-9A-Za-z_] run is one Rust integer
        # literal (a lowercase `0x` was taken above as a ByteString).
        if "0" <= ch <= "9":
            end, val, lit, raw = lex_number("rs", chars, pos, lex, file_name, l, c)
            col += end - pos
            pos = end
            tokens.append(Token(TOK_NUMBER, val, l, c, raw, bool(lit and lit.neg_only)))
            continue

        # Identifier / keyword
        # N-407: ASCII only, as the TS reference; a non-ASCII letter is refused
        # as an unexpected character.
        if ch.isascii() and (ch.isalpha() or ch == "_"):
            start = pos
            while pos < n and chars[pos].isascii() and (chars[pos].isalnum() or chars[pos] == "_"):
                pos += 1
                col += 1
            word = chars[start:pos]

            # Check for assert!/assert_eq!
            if word in ("assert", "assert_eq") and pos < n and chars[pos] == "!":
                pos += 1
                col += 1
                if word == "assert":
                    tokens.append(Token(TOK_ASSERT_MACRO, "assert!", l, c))
                else:
                    tokens.append(Token(TOK_ASSERT_EQ_MACRO, "assert_eq!", l, c))
                continue

            # X-0052: a raw string has no escapes, so read as an ordinary string
            # `r"\"` ran on and the text of the next string became code.
            if word in ("r", "br", "cr"):
                q = pos
                while q < n and chars[q] == "#":
                    q += 1
                if q < n and chars[q] == '"':
                    lex.append(lex_error(_RAW_STRING_MESSAGE, file_name, l, c))

            kw_kind = _KEYWORDS.get(word)
            if kw_kind is not None:
                tokens.append(Token(kw_kind, word, l, c))
            else:
                tokens.append(Token(TOK_IDENT, word, l, c))
            continue

        # N-214: an unrecognised character is refused, as the TS reference
        # does, rather than skipped: skipping compiled `a + § b` as `a + b`.
        lex.append(lex_error("Unexpected character '%s'" % ch, file_name, l, c))
        pos += 1
        col += 1

    tokens.append(Token(TOK_EOF, "", line, col))
    return tokens


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class _RustParser:
    def __init__(self, file_name: str):
        self.file_name = file_name
        self.tokens: list[Token] = []
        self.pos = 0
        self.errors: list[Diagnostic] = []
        # F-017: (source spelling, Rúnar name) of every declared identifier.
        self.declared: list[tuple[str, str]] = []
        # F-213 measure (A): parse nesting (see input_limits.NestingCounter).
        self._nest = NestingCounter()
        # The text of the attribute parsed last, for the exact comparison with
        # a known attribute and for messages: names, `::` and parentheses, cut
        # off with ` ...` at anything else. The compact text skips the rest,
        # so `#[readonly = false]` read as `#[readonly]` (F-0425).
        self.attr_text = ""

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
        return self.tokens[-1] if self.tokens else Token(TOK_EOF, "", 0, 0)

    def advance(self) -> Token:
        tok = self.peek()
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def expect(self, kind: int) -> Token:
        tok = self.peek()
        if tok.kind != kind:
            self.errors.append(expected_token(globals(), kind, tok, self.file_name))
        return self.advance()

    def check(self, kind: int) -> bool:
        return self.peek().kind == kind

    def match_tok(self, kind: int) -> bool:
        if self.check(kind):
            self.advance()
            return True
        return False

    def loc(self) -> SourceLocation:
        tok = self.peek()
        return SourceLocation(file=self.file_name, line=tok.line, column=tok.col)

    # -- Attribute parsing ---------------------------------------------------

    def _parse_directive_attribute(self) -> tuple[str, str | None, str, SourceLocation]:
        """N-093: classify a field/method attribute as one of the two
        directives. ``#[embed_always]`` and ``#[sighash(FLAGS)]`` (optionally
        ``runar::``-qualified) are the native spellings of ``@embedAlways`` /
        ``@sighash``. Returns ``(kind, flags, content, loc)`` where ``kind`` is
        ``"embed_always"``, ``"sighash"`` or ``"other"``; for ``sighash``,
        ``flags`` is the ``|``-joined identifier list, or ``None`` when the
        parentheses are missing or hold any other token. ``content`` is the
        compact attribute text exactly as ``parse_attribute`` returns it."""
        loc = self.loc()
        start = self.pos
        content = self.parse_attribute()
        toks = self.tokens[start + 1:self.pos - 1]  # inside `#[` ... `]`
        i = 0
        if (
            len(toks) >= 2 and toks[0].kind == TOK_IDENT and toks[0].value == "runar"
            and toks[1].kind == TOK_COLONCOLON
        ):
            i = 2
        name = toks[i].value if i < len(toks) and toks[i].kind == TOK_IDENT else ""
        rest = toks[i + 1:]
        if name == "embed_always" and not rest:
            return ("embed_always", None, content, loc)
        if name == "sighash":
            inner = rest[1:-1]
            ok = (
                len(rest) >= 2 and rest[0].kind == TOK_LPAREN and rest[-1].kind == TOK_RPAREN
                and all(t.kind in (TOK_IDENT, TOK_PIPE) for t in inner)
            )
            return ("sighash", "".join(t.value for t in inner) if ok else None, content, loc)
        return ("other", None, content, loc)

    def _set_attr_text(self, toks: list[Token]) -> None:
        self.attr_text = ""
        for i, t in enumerate(toks):
            known = t.kind in (TOK_IDENT, TOK_COLONCOLON, TOK_LPAREN, TOK_RPAREN)
            if not known or (i > 0 and t.kind == TOK_IDENT and toks[i - 1].kind == TOK_IDENT):
                self.attr_text += " ..." if self.attr_text else "..."
                return
            self.attr_text += t.value

    def parse_attribute(self) -> str:
        """Parse #[...] attribute content. The #[ token is already current."""
        self.advance()  # consume #[
        start = self.pos
        attr = ""
        depth = 1
        while depth > 0 and not self.check(TOK_EOF):
            tok = self.peek()
            if tok.kind == TOK_LBRACKET:
                depth += 1
                self.advance()
            elif tok.kind == TOK_RBRACKET:
                depth -= 1
                if depth == 0:
                    self._set_attr_text(self.tokens[start:self.pos])
                    self.advance()
                    break
                self.advance()
            elif tok.kind == TOK_IDENT:
                attr += tok.value
                self.advance()
            elif tok.kind == TOK_COLONCOLON:
                attr += "::"
                self.advance()
            elif tok.kind == TOK_LPAREN:
                attr += "("
                self.advance()
            elif tok.kind == TOK_RPAREN:
                attr += ")"
                self.advance()
            else:
                self.advance()
        return attr

    # -- Type parsing --------------------------------------------------------

    def parse_rust_type(self) -> TypeNode:
        tok = self.peek()

        # Fixed-size array: `[T; N]`. Recurses on the element, so the nested
        # `[[Bigint; 2]; 2]` surface produces the same
        # FixedArrayType(element=FixedArrayType(...)) shape the TS / Rust /
        # Ruby tiers build.
        if tok.kind == TOK_LBRACKET:
            self.advance()
            with self._nest.nested(self.loc):
                element = self.parse_rust_type()
            self.expect(TOK_SEMI)
            length_tok = self.expect(TOK_NUMBER)
            try:
                length = int(length_tok.value)
            except ValueError:
                length = 0
                self.add_error(f"line {length_tok.line}: array length must be integer")
            self.expect(TOK_RBRACKET)
            return FixedArrayType(element=element, length=length)

        if tok.kind == TOK_IDENT:
            name = tok.value
            unsigned = unsigned_type_message(name)
            if unsigned:
                self.errors.append(Diagnostic(message=unsigned, severity=Severity.ERROR, loc=self.loc()))
                self.advance()
                return PrimitiveType(name="bigint")
            self.advance()

            # Handle FixedArray<T, N> syntax (Vec<T> is not FixedArray)
            if name == "FixedArray" and self.check(TOK_LT):
                self.advance()  # consume <
                with self._nest.nested(self.loc):
                    elem_type = self.parse_rust_type()
                self.expect(TOK_COMMA)
                size_tok = self.expect(TOK_NUMBER)
                try:
                    size = int(size_tok.value)
                except ValueError:
                    size = 0
                    self.add_error(f"line {size_tok.line}: FixedArray size must be integer")
                self.expect(TOK_GT)
                return FixedArrayType(element=elem_type, length=size)

            # F-0723: no other type takes arguments. Skip them after the error.
            if self.check(TOK_LT):
                self.add_error(f"type '{name}' takes no type arguments")
                self.advance()
                depth = 1
                while depth > 0 and not self.check(TOK_EOF):
                    if self.check(TOK_LT):
                        depth += 1
                    elif self.check(TOK_GT):
                        depth -= 1
                        if depth == 0:
                            self.advance()
                            break
                    self.advance()

            return _parse_type_name(name)

        self.advance()
        return CustomType(name="unknown")

    # -- Top-level parsing ---------------------------------------------------

    def parse_contract(self) -> ContractNode:
        # Skip use declarations
        while self.check(TOK_USE):
            while not self.check(TOK_SEMI) and not self.check(TOK_EOF):
                self.advance()
            if self.check(TOK_SEMI):
                self.advance()

        properties: list[PropertyNode] = []
        contract_name = ""
        parent_class = "SmartContract"
        methods: list[MethodNode] = []
        # N-490: the synthesized constructor is anchored at the contract's
        # `struct` keyword, not a fake 1:0.
        ctor_loc = SourceLocation(file=self.file_name, line=1, column=0)
        # D10: where a `tx_preimage` field was declared, if one was.
        tx_preimage_loc: SourceLocation | None = None
        # X-0052: the type each impl block names, checked once the contract is known.
        impl_types: list[tuple[str, SourceLocation]] = []
        depth = 0  # open brackets of the items being skipped
        outside_function = False

        while not self.check(TOK_EOF):
            # Attribute: #[...]
            if self.check(TOK_HASH_BRACKET):
                attr = self.parse_attribute()

                if self.attr_text in (
                    "runar::contract",
                    "runar::stateful_contract",
                    "runar::unsafe_contract",
                ):
                    # X-0052: exactly one contract struct, at the top level.
                    if contract_name:
                        self.errors.append(Diagnostic(
                            message=_SECOND_CONTRACT_MESSAGE, severity=Severity.ERROR, loc=self.loc()))
                    if depth != 0:
                        self.errors.append(Diagnostic(
                            message=_NESTED_CONTRACT_MESSAGE, severity=Severity.ERROR, loc=self.loc()))
                    if attr == "runar::stateful_contract":
                        parent_class = "StatefulSmartContract"
                    elif attr == "runar::unsafe_contract":
                        parent_class = "UnsafeSmartContract"

                    # Parse struct
                    if self.check(TOK_PUB):
                        self.advance()
                    ctor_loc = self.loc()
                    self.expect(TOK_STRUCT)

                    name_tok = self.peek()
                    if name_tok.kind == TOK_IDENT:
                        contract_name = name_tok.value
                        self.advance()

                    self.expect(TOK_LBRACE)

                    while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
                        # Field attributes, any number and order: #[readonly],
                        # and N-093's #[embed_always] (the native spelling of
                        # `@embedAlways`). A #[sighash(...)] here annotates
                        # nothing and is refused.
                        readonly = False
                        embed_always = False
                        while self.check(TOK_HASH_BRACKET):
                            kind, _, field_attr, attr_loc = self._parse_directive_attribute()
                            if kind == "embed_always":
                                embed_always = True
                            elif kind == "sighash":
                                self.errors.append(Diagnostic(
                                    message=lost_directive_message("@sighash"),
                                    severity=Severity.ERROR, loc=attr_loc))
                            elif self.attr_text == "readonly":
                                readonly = True
                            elif field_attr.startswith(("cfg(", "cfg_attr(")):
                                self.errors.append(Diagnostic(
                                    message=_UNSUPPORTED_CFG_MESSAGE, severity=Severity.ERROR, loc=self.loc()))
                            else:
                                self.errors.append(Diagnostic(
                                    message=_UNSUPPORTED_FIELD_ATTR.format(self.attr_text),
                                    severity=Severity.ERROR, loc=self.loc()))

                        # Skip optional `pub` visibility modifier
                        if self.check(TOK_PUB):
                            self.advance()

                        field_loc = self.loc()
                        field_tok = self.peek()
                        if field_tok.kind == TOK_IDENT:
                            field_name = field_tok.value
                            self.advance()
                            self.expect(TOK_COLON)
                            field_type = self.parse_rust_type()
                            self.match_tok(TOK_COMMA)

                            # Skip txPreimage — implicit stateful param, not a contract property.
                            # D10: remember where it was declared; a contract that resolves
                            # to stateless is refused below.
                            camel_name = self.declare(field_name)
                            if camel_name == "txPreimage":
                                tx_preimage_loc = field_loc
                            if camel_name != "txPreimage":
                                properties.append(PropertyNode(
                                    name=camel_name,
                                    type=field_type,
                                    readonly=readonly,
                                    embed_always=embed_always,
                                    source_location=field_loc,
                                ))
                        else:
                            self.advance()

                    self.expect(TOK_RBRACE)

                elif attr.startswith("runar::methods"):
                    # #[runar::methods] is no longer supported — bare `impl`
                    # blocks are discovered directly. Emit a migration
                    # diagnostic; the `impl` branch below still parses the block.
                    self.add_error(
                        "#[runar::methods] is no longer supported — write a bare "
                        "'impl ContractName { ... }' block instead"
                    )
                    continue
                elif attr == "cfg(test)":
                    # X-0052: conditional compilation decides what is in the contract.
                    self.skip_test_only_item()
                elif attr.startswith(("cfg(", "cfg_attr(")) and depth == 0:
                    self.errors.append(Diagnostic(
                        message=_UNSUPPORTED_CFG_MESSAGE, severity=Severity.ERROR, loc=self.loc()))
                else:
                    # Unknown attribute, skip
                    continue
            elif self.check(TOK_IMPL):
                if depth != 0:
                    self.errors.append(Diagnostic(
                        message=_NESTED_IMPL_MESSAGE, severity=Severity.ERROR, loc=self.loc()))
                    self.advance()
                    continue
                if self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].kind == TOK_IDENT:
                    impl_types.append((self.tokens[self.pos + 1].value, self.loc()))
                methods.extend(self.parse_impl_block())
            else:
                if self.peek().kind in (TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE):
                    depth += 1
                elif self.peek().kind in (TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE):
                    if depth == 0:
                        self.errors.append(Diagnostic(message=OUTSIDE_CONTRACT, severity=Severity.ERROR, loc=self.loc()))
                    else:
                        depth -= 1
                elif self.check(TOK_FN) or (self.check(TOK_SELF) and not outside_function):
                    # F-0424: a method here is lost. `self` catches one whose `fn` is misspelled.
                    outside_function = True
                    self.errors.append(Diagnostic(message=RUST_OUTSIDE_FUNCTION, severity=Severity.ERROR, loc=self.loc()))
                self.advance()

        # Determine parent class from property mutability. The explicit
        # `#[runar::unsafe_contract]` attribute is authoritative and must
        # not be silently overridden by this structural inference (F-204).
        if parent_class != "UnsafeSmartContract" and any(not p.readonly for p in properties):
            parent_class = "StatefulSmartContract"

        # D10: tx_preimage is the implicit preimage of a STATEFUL contract,
        # checked at every public method's entry. A contract that resolves to
        # stateless never checks it.
        if tx_preimage_loc is not None and parent_class != "StatefulSmartContract":
            self.errors.append(Diagnostic(
                message=STATELESS_TX_PREIMAGE_MESSAGE, severity=Severity.ERROR, loc=tx_preimage_loc))

        if not contract_name:
            self.add_error("no Rúnar contract struct found in Rust source")
            return ContractNode(
                name="",
                parent_class=parent_class,
                properties=properties,
                constructor=MethodNode(
                    name="constructor",
                    visibility="public",
                    source_location=SourceLocation(file=self.file_name, line=1, column=0),
                ),
                methods=methods,
                source_file=self.file_name,
            )

        for name, impl_loc in impl_types:
            if name != contract_name:
                self.errors.append(Diagnostic(
                    message=(
                        f"impl block for '{name}' is not allowed in a contract file: only the "
                        f"contract struct '{contract_name}' may have impl blocks; move it to another file"
                    ),
                    severity=Severity.ERROR, loc=impl_loc))

        # Extract init() method as property initializers, if present.
        # init() is a special private method that sets default values.
        final_methods: list[MethodNode] = []
        for m in methods:
            if m.name == "init" and len(m.params) == 0:
                # N-093: init() is not a spending entry point, so a #[sighash]
                # on it would be dropped with the method.
                if m.sighash_type is not None:
                    self.errors.append(Diagnostic(
                        message=lost_directive_message("@sighash"),
                        severity=Severity.ERROR, loc=m.source_location))
                for stmt in m.body:
                    prop = None
                    if isinstance(stmt, AssignmentStmt) and isinstance(stmt.target, PropertyAccessExpr):
                        prop = next((p for p in properties if p.name == stmt.target.property), None)
                    if prop is None:
                        self.errors.append(Diagnostic(
                            message=INIT_STATEMENT_MESSAGE,
                            severity=Severity.ERROR, loc=stmt.source_location))
                    else:
                        prop.initializer = stmt.value
            else:
                final_methods.append(m)
        methods = final_methods

        # Build auto-generated constructor (only non-initialized properties)
        uninit_props = [p for p in properties if p.initializer is None]

        # super(...) call as first statement
        super_args: list[Expression] = [
            Identifier(name=p.name) for p in uninit_props
        ]
        super_call = ExpressionStmt(
            expr=CallExpr(
                callee=Identifier(name="super"),
                args=super_args,
            ),
            source_location=ctor_loc,
        )

        # Property assignments: this.x = x (only non-initialized)
        ctor_body: list[Statement] = [super_call]
        for p in uninit_props:
            ctor_body.append(AssignmentStmt(
                target=PropertyAccessExpr(property=p.name),
                value=Identifier(name=p.name),
                source_location=ctor_loc,
            ))

        constructor = MethodNode(
            name="constructor",
            params=[ParamNode(name=p.name, type=p.type) for p in uninit_props],
            body=ctor_body,
            visibility="public",
            source_location=ctor_loc,
        )

        return ContractNode(
            name=contract_name,
            parent_class=parent_class,
            properties=properties,
            constructor=constructor,
            methods=methods,
            source_file=self.file_name,
        )

    # -- Impl block parsing --------------------------------------------------

    def skip_test_only_item(self) -> None:
        """X-0052: skip the item under ``#[cfg(test)]``. rustc leaves it out of
        the contract, so its impl blocks and functions are not contract
        methods. ``const``, ``static``, ``use`` and ``type`` items end at their
        ``;``: a ``}`` at depth 0 can close a block operand (``{1} + {2}``). Any
        other item also ends at the ``}`` of its body."""
        loc = self.loc()
        depth = 0
        item = "unknown"  # then "const", "semi" or "block"
        while not self.check(TOK_EOF):
            kind = self.peek().kind
            value = self.peek().value
            if depth == 0 and item == "const":
                item = "block" if value in ("fn", "unsafe", "async", "extern") else "semi"
            elif depth == 0 and item == "unknown" and kind not in (TOK_HASH_BRACKET, TOK_LPAREN, TOK_PUB):
                item = "const" if value == "const" else "semi" if value in ("static", "use", "type") else "block"
            if kind in (TOK_LPAREN, TOK_LBRACKET, TOK_HASH_BRACKET, TOK_LBRACE):
                depth += 1
            elif kind in (TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE):
                if depth == 0:
                    return  # the enclosing block ends
                depth -= 1
            self.advance()
            if depth == 0 and (kind == TOK_SEMI or (kind == TOK_RBRACE and item != "semi")):
                return
        self.errors.append(Diagnostic(
            message="unterminated #[cfg(test)] item", severity=Severity.ERROR, loc=loc))

    def parse_impl_block(self) -> list[MethodNode]:
        """Parse a bare ``impl ContractName { ... }`` block, returning its methods.

        The caller checks the type name (X-0052).
        ``pub fn`` marks a public spending entry point; bare ``fn`` is a private
        helper.
        """
        methods: list[MethodNode] = []
        self.expect(TOK_IMPL)
        # Skip the type name.
        if self.peek().kind == TOK_IDENT:
            self.advance()
        self.expect(TOK_LBRACE)

        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            # #[public] is no longer supported — `pub fn` marks public methods.
            # N-093: #[sighash(FLAGS)] is the native spelling of `@sighash`;
            # #[embed_always] on a method annotates nothing and is refused.
            sighash_specs: list[str | None] = []
            unknown: list[Diagnostic] = []
            test_only = False
            while self.check(TOK_HASH_BRACKET):
                kind, flags, method_attr, attr_loc = self._parse_directive_attribute()
                if kind == "sighash":
                    sighash_specs.append(flags)
                elif kind == "embed_always":
                    self.errors.append(Diagnostic(
                        message=lost_directive_message("@embedAlways"),
                        severity=Severity.ERROR, loc=attr_loc))
                elif self.attr_text == "public":
                    self.add_error(
                        "#[public] is no longer supported — use 'pub fn' "
                        "for public methods"
                    )
                elif method_attr == "cfg(test)":
                    test_only = True
                elif method_attr.startswith(("cfg(", "cfg_attr(")):
                    self.errors.append(Diagnostic(
                        message=_UNSUPPORTED_CFG_MESSAGE, severity=Severity.ERROR, loc=self.loc()))
                else:
                    unknown.append(Diagnostic(
                        message=_UNSUPPORTED_METHOD_ATTR.format(self.attr_text),
                        severity=Severity.ERROR, loc=self.loc()))
            if test_only:
                self.skip_test_only_item()
                continue
            self.errors.extend(unknown)

            visibility = "private"
            if self.check(TOK_PUB):
                self.advance()
                visibility = "public"
            if not self.check(TOK_FN):
                for _ in sighash_specs:
                    self.errors.append(Diagnostic(
                        message=lost_directive_message("@sighash"),
                        severity=Severity.ERROR, loc=self.loc()))
                sighash_specs = []
            method = self.parse_function(visibility)
            sighash = resolve_native_sighash(method.name, visibility == "public", sighash_specs)
            if sighash is not None and sighash.error is not None:
                self.errors.append(Diagnostic(
                    message=sighash.error, severity=Severity.ERROR, loc=method.source_location))
            elif sighash is not None:
                method.sighash_type = sighash.value
            methods.append(method)

        self.expect(TOK_RBRACE)
        return methods

    # -- Function parsing ----------------------------------------------------

    def parse_function(self, visibility: str) -> MethodNode:
        func_loc = self.loc()
        self.expect(TOK_FN)

        raw_name = "unknown"
        if self.peek().kind == TOK_IDENT:
            raw_name = self.peek().value
            self.advance()
        else:
            # Any other token, `self` included, used to be skipped and the
            # method named `unknown`.
            self.expect(TOK_IDENT)

        name = self.declare(raw_name)

        self.expect(TOK_LPAREN)
        params: list[ParamNode] = []
        has_self = False

        while not self.check(TOK_RPAREN) and not self.check(TOK_EOF):
            # Skip &self, &mut self
            if self.check(TOK_AMP):
                self.advance()
                if self.check(TOK_MUT):
                    self.advance()
                if self.check(TOK_SELF):
                    has_self = True
                    self.advance()
                    self.match_tok(TOK_COMMA)
                    continue
            if self.check(TOK_SELF):
                has_self = True
                self.advance()
                self.match_tok(TOK_COMMA)
                continue

            param_tok = self.peek()
            if param_tok.kind == TOK_IDENT:
                param_name = param_tok.value
                self.advance()
                self.expect(TOK_COLON)
                # Skip & and &mut before type
                if self.check(TOK_AMP):
                    self.advance()
                    if self.check(TOK_MUT):
                        self.advance()
                param_type = self.parse_rust_type()
                params.append(ParamNode(
                    name=self.declare(param_name),
                    type=param_type,
                ))
            else:
                self.advance()
            if not self.check(TOK_RPAREN):
                self.expect(TOK_COMMA)

        self.expect(TOK_RPAREN)

        # N-050: a `pub fn` without a self receiver is an associated (static)
        # function, not a contract method. A private one stays a helper (R9).
        if visibility == "public" and not has_self:
            self.errors.append(Diagnostic(
                message=static_method_message(raw_name),
                severity=Severity.ERROR, loc=func_loc))

        # Optional return type
        has_return_type = False
        declared_ret = None
        if self.check(TOK_ARROW):
            has_return_type = True
            self.advance()
            # N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
            ret_type = self.parse_rust_type()
            reject_unknown_return_type(self.errors, ret_type, raw_name, func_loc, visibility == "public")
            declared_ret = declared_return_type(ret_type)

        self.expect(TOK_LBRACE)
        body: list[Statement] = []
        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            stmt = self.parse_statement()
            if stmt is not None:
                body.append(stmt)
        self.expect(TOK_RBRACE)

        # Rust implicit return: convert last ExpressionStmt to ReturnStmt
        # (N-511: also through the arms of a trailing if/else.)
        if has_return_type:
            promote_tail_returns(body)

        return MethodNode(
            name=name,
            params=params,
            body=body,
            visibility=visibility,
            return_type=declared_ret,
            source_location=func_loc,
        )

    # -- Statement parsing ---------------------------------------------------

    def parse_statement(self) -> Statement | None:
        with self._nest.nested(self.loc):
            return self._parse_statement_inner()

    def _parse_statement_inner(self) -> Statement | None:
        stmt_loc = self.loc()

        # assert!(expr)
        if self.check(TOK_ASSERT_MACRO):
            self.advance()
            self.expect(TOK_LPAREN)
            expr = self.parse_expression()
            self.expect(TOK_RPAREN)
            self.match_tok(TOK_SEMI)
            return ExpressionStmt(
                expr=CallExpr(
                    callee=Identifier(name="assert"),
                    args=[expr],
                ),
                source_location=stmt_loc,
            )

        # assert_eq!(a, b) -> assert(a === b)
        if self.check(TOK_ASSERT_EQ_MACRO):
            self.advance()
            self.expect(TOK_LPAREN)
            left = self.parse_expression()
            self.expect(TOK_COMMA)
            right = self.parse_expression()
            self.expect(TOK_RPAREN)
            self.match_tok(TOK_SEMI)
            return ExpressionStmt(
                expr=CallExpr(
                    callee=Identifier(name="assert"),
                    args=[BinaryExpr(op="===", left=left, right=right)],
                ),
                source_location=stmt_loc,
            )

        # let [mut] name [: type] = expr;
        if self.check(TOK_LET):
            self.advance()
            mutable = self.match_tok(TOK_MUT)

            var_name = "unknown"
            if self.peek().kind == TOK_IDENT:
                var_name = self.declare(self.peek().value)
                self.advance()
            else:
                # F-0466: any other token, `self` included, used to be skipped
                # and the local named `unknown`.
                self.expect(TOK_IDENT)

            var_type: TypeNode | None = None
            if self.check(TOK_COLON):
                self.advance()
                if self.check(TOK_AMP):
                    self.advance()
                if self.check(TOK_MUT):
                    self.advance()
                var_type = self.parse_rust_type()

            self.expect(TOK_EQ)
            init = self.parse_expression()
            self.match_tok(TOK_SEMI)
            return VariableDeclStmt(
                name=var_name,
                type=var_type,
                mutable=mutable,
                init=init,
                source_location=stmt_loc,
            )

        # if
        if self.check(TOK_IF):
            self.advance()
            condition = self.parse_expression()
            self.expect(TOK_LBRACE)
            then_block: list[Statement] = []
            while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
                s = self.parse_statement()
                if s is not None:
                    then_block.append(s)
            self.expect(TOK_RBRACE)

            else_block: list[Statement] = []
            if self.check(TOK_ELSE):
                self.advance()
                if self.check(TOK_IF):
                    # else if -> nested IfStmt in else branch
                    nested = self.parse_statement()
                    if nested is not None:
                        else_block = [nested]
                else:
                    self.expect(TOK_LBRACE)
                    while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
                        s = self.parse_statement()
                        if s is not None:
                            else_block.append(s)
                    self.expect(TOK_RBRACE)

            return IfStmt(
                condition=condition,
                then=then_block,
                else_=else_block,
                source_location=stmt_loc,
            )

        # for var in start..end { ... }
        if self.check(TOK_FOR):
            self.advance()
            var_name = "i"
            if self.peek().kind == TOK_IDENT:
                var_name = self.declare(self.peek().value)
                self.advance()

            self.expect(TOK_IN)
            # Two loop headers, both of them real Rust that iterates exactly
            # these values:
            #
            #   for i in a..b         -> a, a+1, ... b-1  (ascending)
            #   for i in (a..b).rev() -> b-1, b-2, ... a  (DESCENDING)
            #
            # ``.rev()`` is what lets the Rust surface spell a countdown. A
            # Rust range only ever ascends -- ``(5..2)`` is empty -- so
            # ``step = -1`` was unreachable from this surface and no fixture
            # could exercise it across all nine. ``Iterator::rev`` reverses the
            # half-open range: the descending loop starts at ``b - 1`` and ends
            # at ``a`` INCLUSIVE, which is why the guard below is ``>=``.
            has_paren = self.check(TOK_LPAREN)
            if has_paren:
                self.advance()

            range_start = self.parse_expression()

            # Expect .. range operator (single DotDot token)
            self.expect(TOK_DOTDOT)

            range_end = self.parse_expression()

            descending = False
            if has_paren:
                self.expect(TOK_RPAREN)
                self.expect(TOK_DOT)
                method_tok = self.advance()
                if method_tok.value != "rev":
                    self.add_error(
                        f"unsupported range method '.{method_tok.value}()' in for loop "
                        "-- only '.rev()' is supported"
                    )
                self.expect(TOK_LPAREN)
                self.expect(TOK_RPAREN)
                descending = True

            # ``(a..b).rev()`` starts at ``b - 1``. The unrolled loop model
            # needs that start as a compile-time literal -- it synthesizes
            # iteration k as ``start + k*step`` -- so fold the subtraction here
            # when ``b`` is one, and otherwise hand the un-foldable expression
            # straight through so ANF lowering raises its own "Cannot determine
            # loop start" diagnostic rather than this parser inventing a second
            # wording for the same rule.
            if descending:
                upper = _literal_int_value(range_end)
                start_expr = (
                    range_end if upper is None else BigIntLiteral(value=upper - 1)
                )
                end_expr = range_start
            else:
                start_expr = range_start
                end_expr = range_end

            self.expect(TOK_LBRACE)
            loop_body: list[Statement] = []
            while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
                s = self.parse_statement()
                if s is not None:
                    loop_body.append(s)
            self.expect(TOK_RBRACE)

            init_stmt = VariableDeclStmt(
                name=var_name,
                type=PrimitiveType(name="bigint"),
                mutable=True,
                init=start_expr,
                source_location=stmt_loc,
            )
            loop_condition = BinaryExpr(
                op=">=" if descending else "<",
                left=Identifier(name=var_name),
                right=end_expr,
            )
            loop_update: Expression
            if descending:
                loop_update = DecrementExpr(operand=Identifier(name=var_name), prefix=False)
            else:
                loop_update = IncrementExpr(operand=Identifier(name=var_name), prefix=False)
            update = ExpressionStmt(expr=loop_update, source_location=stmt_loc)

            return ForStmt(
                init=init_stmt,
                condition=loop_condition,
                update=update,
                body=loop_body,
                source_location=stmt_loc,
            )

        # return
        if self.check(TOK_RETURN):
            self.advance()
            value: Expression | None = None
            if not self.check(TOK_SEMI) and not self.check(TOK_RBRACE):
                value = self.parse_expression()
            self.match_tok(TOK_SEMI)
            return ReturnStmt(value=value, source_location=stmt_loc)

        # Expression statement (possibly assignment)
        expr = self.parse_expression()

        # Assignment: target = value
        if self.check(TOK_EQ):
            self.advance()
            value_expr = self.parse_expression()
            self.match_tok(TOK_SEMI)
            target = self._convert_self_access(expr)
            return AssignmentStmt(
                target=target,
                value=value_expr,
                source_location=stmt_loc,
            )

        # Compound assignment: +=
        if self.check(TOK_PLUSEQ):
            self.advance()
            rhs = self.parse_expression()
            self.match_tok(TOK_SEMI)
            target = self._convert_self_access(expr)
            return AssignmentStmt(
                target=target,
                value=BinaryExpr(op="+", left=target, right=rhs),
                source_location=stmt_loc,
            )

        # Compound assignment: -=
        if self.check(TOK_MINUSEQ):
            self.advance()
            rhs = self.parse_expression()
            self.match_tok(TOK_SEMI)
            target = self._convert_self_access(expr)
            return AssignmentStmt(
                target=target,
                value=BinaryExpr(op="-", left=target, right=rhs),
                source_location=stmt_loc,
            )

        self.match_tok(TOK_SEMI)
        return ExpressionStmt(expr=expr, source_location=stmt_loc)

    def _convert_self_access(self, expr: Expression) -> Expression:
        """Convert self.field -> PropertyAccessExpr."""
        if isinstance(expr, MemberExpr):
            if isinstance(expr.object, Identifier) and expr.object.name == "self":
                return PropertyAccessExpr(property=_snake_to_camel(expr.property))
        return expr

    # -- Expression parsing (precedence climbing) ----------------------------

    def parse_expression(self) -> Expression:
        with self._nest.nested(self.loc):
            return self._parse_or()

    def _parse_or(self) -> Expression:
        start = self.loc()
        left = self._parse_and()
        while self.match_tok(TOK_PIPEPIPE):
            right = self._parse_and()
            left = BinaryExpr(op="||", left=left, right=right, source_location=start)
        return left

    def _parse_and(self) -> Expression:
        start = self.loc()
        left = self._parse_bit_or()
        while self.match_tok(TOK_AMPAMP):
            right = self._parse_bit_or()
            left = BinaryExpr(op="&&", left=left, right=right, source_location=start)
        return left

    def _parse_bit_or(self) -> Expression:
        start = self.loc()
        left = self._parse_bit_xor()
        while self.match_tok(TOK_PIPE):
            right = self._parse_bit_xor()
            left = BinaryExpr(op="|", left=left, right=right, source_location=start)
        return left

    def _parse_bit_xor(self) -> Expression:
        start = self.loc()
        left = self._parse_bit_and()
        while self.match_tok(TOK_CARET):
            right = self._parse_bit_and()
            left = BinaryExpr(op="^", left=left, right=right, source_location=start)
        return left

    def _parse_bit_and(self) -> Expression:
        start = self.loc()
        left = self._parse_equality()
        while self.match_tok(TOK_AMP):
            right = self._parse_equality()
            left = BinaryExpr(op="&", left=left, right=right, source_location=start)
        return left

    def _parse_equality(self) -> Expression:
        start = self.loc()
        left = self._parse_comparison()
        while True:
            if self.match_tok(TOK_EQEQ):
                right = self._parse_comparison()
                left = BinaryExpr(op="===", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_BANGEQ):
                right = self._parse_comparison()
                left = BinaryExpr(op="!==", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_comparison(self) -> Expression:
        start = self.loc()
        left = self._parse_shift()
        while True:
            if self.match_tok(TOK_LT):
                right = self._parse_shift()
                left = BinaryExpr(op="<", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_LTEQ):
                right = self._parse_shift()
                left = BinaryExpr(op="<=", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_GT):
                right = self._parse_shift()
                left = BinaryExpr(op=">", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_GTEQ):
                right = self._parse_shift()
                left = BinaryExpr(op=">=", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_shift(self) -> Expression:
        start = self.loc()
        left = self._parse_add_sub()
        while True:
            if self.match_tok(TOK_LSHIFT):
                right = self._parse_add_sub()
                left = BinaryExpr(op="<<", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_RSHIFT):
                right = self._parse_add_sub()
                left = BinaryExpr(op=">>", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_add_sub(self) -> Expression:
        start = self.loc()
        left = self._parse_mul_div()
        while True:
            if self.match_tok(TOK_PLUS):
                right = self._parse_mul_div()
                left = BinaryExpr(op="+", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_MINUS):
                right = self._parse_mul_div()
                left = BinaryExpr(op="-", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_mul_div(self) -> Expression:
        start = self.loc()
        left = self._parse_unary()
        while True:
            if self.match_tok(TOK_STAR):
                right = self._parse_unary()
                left = BinaryExpr(op="*", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_SLASH):
                right = self._parse_unary()
                left = BinaryExpr(op="/", left=left, right=right, source_location=start)
            elif self.match_tok(TOK_PERCENT):
                right = self._parse_unary()
                left = BinaryExpr(op="%", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_unary(self) -> Expression:
        op_loc = self.loc()
        if self.match_tok(TOK_BANG):
            with self._nest.nested(self.loc):
                return UnaryExpr(op="!", operand=self._parse_unary(), source_location=op_loc)
        if self.match_tok(TOK_MINUS):
            # F-026: a signed-suffix minimum (`128i8`) is legal under this
            # minus, through parentheses, as rustc's overflowing_literals lint.
            k = self.pos
            while k < len(self.tokens) and self.tokens[k].kind == TOK_LPAREN:
                k += 1
            opens = k - self.pos
            if k < len(self.tokens) and self.tokens[k].kind == TOK_NUMBER and self.tokens[k].neg_only:
                if all(k + j < len(self.tokens) and self.tokens[k + j].kind == TOK_RPAREN for j in range(1, opens + 1)):
                    self.tokens[k].neg_only = False
            with self._nest.nested(self.loc):
                return UnaryExpr(op="-", operand=self._parse_unary(), source_location=op_loc)
        if self.match_tok(TOK_TILDE):
            with self._nest.nested(self.loc):
                return UnaryExpr(op="~", operand=self._parse_unary(), source_location=op_loc)
        # & and &mut are borrow operators -- ignore them for AST purposes
        if self.check(TOK_AMP):
            self.advance()
            if self.check(TOK_MUT):
                self.advance()
            return self._parse_postfix()
        return self._parse_postfix()

    def _parse_postfix(self) -> Expression:
        expr = self._parse_primary()

        while True:
            # Function call: expr(args)
            if self.check(TOK_LPAREN):
                self.advance()
                args: list[Expression] = []
                while not self.check(TOK_RPAREN) and not self.check(TOK_EOF):
                    args.append(self.parse_expression())
                    if not self.check(TOK_RPAREN):
                        self.expect(TOK_COMMA)
                self.expect(TOK_RPAREN)
                # `.clone()` is a Rust borrow-checker artifact — in Runar,
                # values are copied by default, so strip it and keep the
                # receiver expression unchanged.
                if (
                    not args
                    and isinstance(expr, MemberExpr)
                    and expr.property == "clone"
                ):
                    expr = expr.object
                    continue
                expr = CallExpr(callee=expr, args=args)

            # Member access: expr.field
            elif self.check(TOK_DOT):
                self.advance()
                prop = "unknown"
                if self.peek().kind == TOK_IDENT:
                    prop = _snake_to_camel(self.peek().value)
                    self.advance()
                else:
                    self.advance()

                # self.field -> PropertyAccessExpr
                if isinstance(expr, Identifier) and expr.name == "self":
                    expr = PropertyAccessExpr(property=prop)
                    continue

                expr = MemberExpr(object=expr, property=prop)

            # Path separator: expr::name
            elif self.check(TOK_COLONCOLON):
                self.advance()
                if self.peek().kind == TOK_IDENT:
                    name = _snake_to_camel(self.peek().value)
                    self.advance()
                    expr = Identifier(name=name)

            # Index access: expr[index]
            elif self.check(TOK_LBRACKET):
                self.advance()
                index = self.parse_expression()
                self.expect(TOK_RBRACKET)
                expr = IndexAccessExpr(object=expr, index=index)

            else:
                break

        return expr

    def _parse_primary(self) -> Expression:
        tok = self.peek()

        if tok.kind == TOK_NUMBER:
            if tok.neg_only:
                self.errors.append(lex_error(invalid_integer_literal("rs", tok.raw), self.file_name, tok.line, tok.col))
            self.advance()
            try:
                val = int(tok.value)
            except ValueError:
                val = 0
            return BigIntLiteral(value=val)

        if tok.kind == TOK_HEX_STRING:
            self.advance()
            return ByteStringLiteral(value=tok.value, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col))

        if tok.kind == TOK_TRUE:
            self.advance()
            return BoolLiteral(value=True)

        if tok.kind == TOK_FALSE:
            self.advance()
            return BoolLiteral(value=False)

        if tok.kind == TOK_SELF:
            self.advance()
            return Identifier(name="self")

        if tok.kind == TOK_LPAREN:
            self.advance()
            expr = self.parse_expression()
            self.expect(TOK_RPAREN)
            return expr

        if tok.kind == TOK_LBRACKET:
            return self._parse_array_literal()

        if tok.kind == TOK_IDENT:
            self.advance()
            mapped = _map_rust_builtin(tok.value)
            return Identifier(name=mapped, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col))

        self.add_error(
            f"unsupported token {tok.value!r} (kind {tok.kind}) "
            f"at {tok.line}:{tok.col}"
        )
        self.advance()
        return Identifier(name="unknown")

    def _parse_array_literal(self) -> Expression:
        """Parse [elem1, elem2, ...]."""
        self.expect(TOK_LBRACKET)
        elements: list[Expression] = []
        while not self.check(TOK_RBRACKET) and not self.check(TOK_EOF):
            elements.append(self.parse_expression())
            if not self.match_tok(TOK_COMMA):
                break
        self.expect(TOK_RBRACKET)
        return ArrayLiteralExpr(elements=elements)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_rust(source: str, file_name: str) -> ParseResult:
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
        with_nesting_limit(file_name, lambda: _parse_rust_tokens(source, file_name, lex)), lex
    )


def _parse_rust_tokens(source: str, file_name: str, lex: list) -> ParseResult:
    """Parse a Rust-syntax Runar contract (.runar.rs)."""
    p = _RustParser(file_name)
    p.tokens = _tokenize(source, lex, file_name)
    p.pos = 0

    try:
        contract = p.parse_contract()
    except (SourceNestingError, RecursionError):
        raise  # F-213: with_nesting_limit turns these into the shared diagnostic
    except Exception as e:
        return ParseResult(errors=[Diagnostic(message=str(e), severity=Severity.ERROR)])

    p.errors.extend(collision_diagnostics(p.declared))
    if p.errors:
        return ParseResult(contract=contract, errors=p.errors)
    return ParseResult(contract=contract)
