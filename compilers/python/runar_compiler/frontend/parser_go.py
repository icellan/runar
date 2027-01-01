"""Go contract format parser (.runar.go) for the Runar compiler.

Ported from compilers/go/frontend/parser_gocontract.go.
Hand-written tokenizer + recursive descent parser for Go contract syntax.
"""

from __future__ import annotations

from runar_compiler.frontend.diagnostic import declared_return_type  # D12 FE-F4
from runar_compiler.frontend.diagnostic import missing_initializer_message  # F-0260

import re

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
from runar_compiler.frontend.constructor_writes import INIT_EXPORTED_MESSAGE, INIT_STATEMENT_MESSAGE
from runar_compiler.frontend.input_limits import NestingCounter, with_nesting_limit  # F-213
from runar_compiler.frontend.int_literal import invalid_integer_literal, lex_number  # F-026
from runar_compiler.frontend.diagnostic import (  # F-011
    JAVA_CHAR_LITERAL,
    GO_GLUED_STATEMENTS,
    GO_LINE_BREAK,
    GO_LOCAL_CONST,
    GO_RETURN_LINE_BREAK,
    GO_VAR_GROUP,
    UNTERMINATED_BLOCK_COMMENT,
    UNTERMINATED_STRING_LITERAL,
    go_bare_string_literal_message,
    invalid_escape_sequence_message,
    expected_token,
    lex_error,
    with_lex_errors,
)
from runar_compiler.frontend.diagnostic import Diagnostic, Severity, reject_unknown_return_type
from runar_compiler.frontend.sighash_directive import (
    lost_directive_message,
    resolve_native_sighash,
    unknown_go_directive_message,
)
from runar_compiler.frontend.identifier_collision import collision_diagnostics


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
TOK_ASSIGN = 14
TOK_EQEQ = 15
TOK_NOTEQ = 16
TOK_LT = 17
TOK_LTEQ = 18
TOK_GT = 19
TOK_GTEQ = 20
TOK_PLUS = 21
TOK_MINUS = 22
TOK_STAR = 23
TOK_SLASH = 24
TOK_PERCENT = 25
TOK_BANG = 26
TOK_TILDE = 27   # Go uses ^ for bitwise NOT on unary, but we tokenize ~ too
TOK_AMP = 28
TOK_PIPE = 29
TOK_CARET = 30
TOK_AMPAMP = 31
TOK_PIPEPIPE = 32
TOK_PLUSEQ = 33
TOK_MINUSEQ = 34
TOK_STAREQ = 35
TOK_SLASHEQ = 36
TOK_PERCENTEQ = 37
TOK_PLUSPLUS = 38
TOK_MINUSMINUS = 39
TOK_COLONEQ = 40
TOK_LSHIFT = 41
TOK_RSHIFT = 42
TOK_NEWLINE = 43
TOK_BACKTICK_STRING = 44


class Token:
    __slots__ = ("kind", "value", "line", "col", "raw", "inserted")

    def __init__(self, kind: int, value: str, line: int, col: int):
        self.kind = kind
        self.value = value
        self.line = line
        self.col = col
        # N-435: TOK_STRING only -- the Go string's bytes, one per latin-1 char.
        self.raw = None
        # F-0743: a `;` the lexer inserted at a line break, not a source `;`.
        self.inserted = False


# ---------------------------------------------------------------------------
# Go type mapping
# ---------------------------------------------------------------------------

_GO_TYPE_MAP: dict[str, str] = {
    "Int": "bigint",
    "Bigint": "bigint",
    "BigintBig": "bigint",
    "Bool": "boolean",
    "ByteString": "ByteString",
    "PubKey": "PubKey",
    "Sig": "Sig",
    "Sha256": "Sha256",
    "Sha256Digest": "Sha256",
    "Ripemd160": "Ripemd160",
    "Ripemd160Hash": "Ripemd160",
    "Addr": "Addr",
    "SigHashPreimage": "SigHashPreimage",
    "RabinSig": "RabinSig",
    "RabinPubKey": "RabinPubKey",
    "Point": "Point",
    "P256Point": "P256Point",
    "P384Point": "P384Point",
}

# The Rúnar binary operator each `BigintBig` helper stands for.
#
# Mirrors bigintBigOpFor in compilers/go/frontend/parser_gocontract.go,
# GO_BIGINTBIG_OPS in packages/runar-compiler/src/passes/01-parse-go.ts,
# go_bigintbig_op in compilers/rust/src/frontend/parser_gocontract.rs, and the
# eleven helpers in packages/runar-go/runar.go. A tier that knows a spelling the
# others do not is a frontend-parity break -- which is the state this table ends.
_GO_BIGINTBIG_OPS = {
    "BigintBigLess": "<",
    "BigintBigLessEq": "<=",
    "BigintBigGreater": ">",
    "BigintBigGreaterEq": ">=",
    "BigintBigEqual": "===",
    "BigintBigNotEqual": "!==",
    "BigintBigAdd": "+",
    "BigintBigSub": "-",
    "BigintBigMul": "*",
    "BigintBigMod": "%",
    "BigintBigDiv": "/",
}

# Native Go types that map to Runar types
_GO_NATIVE_TYPE_MAP: dict[str, str] = {
    "int64": "bigint",
    "bool": "boolean",
}


def _map_go_type(name: str) -> TypeNode:
    """Map a Go type name to a Runar TypeNode."""
    if name in _GO_TYPE_MAP:
        return PrimitiveType(name=_GO_TYPE_MAP[name])
    if name in _GO_NATIVE_TYPE_MAP:
        return PrimitiveType(name=_GO_NATIVE_TYPE_MAP[name])
    if is_primitive_type(name):
        return PrimitiveType(name=name)
    return CustomType(name=name)


# ---------------------------------------------------------------------------
# Go builtin mapping (runar.FuncName -> Runar name)
# ---------------------------------------------------------------------------

_GO_BUILTIN_MAP: dict[str, str] = {
    # the *Big peers of num2bin / bin2num. They lower to the SAME builtins as Num2Bin / Bin2Num, exactly as compilers/go has always done: the suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does not truncate), not a different Script operation. Six tiers fell through to the default rule and produced `num2BinBig` / `bin2NumBig`, names no builtin registry has (R-Bigint)
    "Num2BinBig": "num2bin",
    "Bin2NumBig": "bin2num",

    # the *Big peers of abs / gcd. Same rule as Num2BinBig / Bin2NumBig above: the
    # suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does not
    # narrow at MinInt64), not a different Script operation -- OP_ABS and the gcd
    # builtin are arbitrary-width after Genesis. These were mapped in ZERO tiers while
    # `Abs(math.MinInt64)` and `Gcd(math.MinInt64, 0)` in packages/runar-go panic
    # telling the author to use them, naming the .runar.go parser as the thing that
    # lowers them.
    "AbsBig": "abs",
    "GcdBig": "gcd",
    "Assert": "assert",
    "Hash160": "hash160",
    "Hash256": "hash256",
    "Sha256": "sha256",
    "Sha256Hash": "sha256",
    "Ripemd160": "ripemd160",
    "CheckSig": "checkSig",
    "CheckMultiSig": "checkMultiSig",
    "CheckPreimage": "checkPreimage",
    "VerifyRabinSig": "verifyRabinSig",
    "VerifyWOTS": "verifyWOTS",
    "VerifyWOTSPlus": "verifyWOTSPlus",
    "VerifySLHDSA_SHA2_128s": "verifySLHDSA_SHA2_128s",
    "VerifySLHDSA_SHA2_128f": "verifySLHDSA_SHA2_128f",
    "VerifySLHDSA_SHA2_192s": "verifySLHDSA_SHA2_192s",
    "VerifySLHDSA_SHA2_192f": "verifySLHDSA_SHA2_192f",
    "VerifySLHDSA_SHA2_256s": "verifySLHDSA_SHA2_256s",
    "VerifySLHDSA_SHA2_256f": "verifySLHDSA_SHA2_256f",
    "Num2Bin": "num2bin",
    "Bin2Num": "bin2num",
    # `Int2Str` is the spelling docs/formats/go.md documents. Without it the
    # default rule camel-cases the leading character to `int2Str`, which is
    # registered nowhere -- the call is rejected as an unknown function.
    "Int2Str": "int2str",
    "ExtractLocktime": "extractLocktime",
    "ExtractOutputHash": "extractOutputHash",
    "ExtractSequence": "extractSequence",
    "ExtractVersion": "extractVersion",
    "ExtractAmount": "extractAmount",
    "ExtractHashPrevouts": "extractHashPrevouts",
    "ExtractHashSequence": "extractHashSequence",
    "ExtractOutpoint": "extractOutpoint",
    "ExtractScriptCode": "extractScriptCode",
    "ExtractInputIndex": "extractInputIndex",
    "ExtractSigHashType": "extractSigHashType",
    "ExtractOutputs": "extractOutputs",
    # Intent sub-covenant intrinsics (BSVM Phase 13).
    "ExtractPrevOutputScript": "extractPrevOutputScript",
    "RequireOutputP2PKH":      "requireOutputP2PKH",
    "CurrentBlockHeight":      "currentBlockHeight",
    "ContinuationAmount":      "continuationAmount",
    "AddOutput": "addOutput",
    "AddRawOutput": "addRawOutput",
    "AddDataOutput": "addDataOutput",
    "GetStateScript": "getStateScript",
    "Safediv": "safediv",
    "Safemod": "safemod",
    "Clamp": "clamp",
    "Sign": "sign",
    "Pow": "pow",
    "MulDiv": "mulDiv",
    "PercentOf": "percentOf",
    "Sqrt": "sqrt",
    "Gcd": "gcd",
    "Divmod": "divmod",
    "Log2": "log2",
    "ToBool": "bool",
    "ReverseBytes": "reverseBytes",
    "EcAdd": "ecAdd",
    "EcMul": "ecMul",
    "EcMulGen": "ecMulGen",
    "EcNegate": "ecNegate",
    "EcOnCurve": "ecOnCurve",
    "EcModReduce": "ecModReduce",
    "EcEncodeCompressed": "ecEncodeCompressed",
    "EcMakePoint": "ecMakePoint",
    "EcPointX": "ecPointX",
    "EcPointY": "ecPointY",
    "EC_P": "EC_P",
    "EC_N": "EC_N",
    "EC_G": "EC_G",
    # P-256 (NIST secp256r1)
    "VerifyECDSAP256":         "verifyECDSA_P256",
    "P256Add":                 "p256Add",
    "P256Mul":                 "p256Mul",
    "P256MulGen":              "p256MulGen",
    "P256Negate":              "p256Negate",
    "P256OnCurve":             "p256OnCurve",
    "P256EncodeCompressed":    "p256EncodeCompressed",
    # P-384 (NIST secp384r1)
    "VerifyECDSAP384":         "verifyECDSA_P384",
    "P384Add":                 "p384Add",
    "P384Mul":                 "p384Mul",
    "P384MulGen":              "p384MulGen",
    "P384Negate":              "p384Negate",
    "P384OnCurve":             "p384OnCurve",
    "P384EncodeCompressed":    "p384EncodeCompressed",
}


def _map_go_builtin(name: str) -> str:
    """Map a Go exported builtin name to the Runar camelCase name."""
    if name in _GO_BUILTIN_MAP:
        return _GO_BUILTIN_MAP[name]
    return _go_field_to_camel(name)


def _go_field_to_camel(name: str) -> str:
    """Convert a Go exported name to camelCase (lowercase first letter).

    e.g. 'PubKeyHash' -> 'pubKeyHash', 'AddOutput' -> 'addOutput'
    If the name already starts with lowercase, return as-is.
    """
    if not name:
        return name
    if name[0].islower():
        return name
    return name[0].lower() + name[1:]


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

def _is_ident_start(ch: str) -> bool:
    # N-407: ASCII only, as the TS reference; a non-ASCII letter is refused
    # as an unexpected character.
    return ch.isascii() and (ch.isalpha() or ch == "_")


def _is_ident_part(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _is_hex_digit(ch: str) -> bool:
    return ch in "0123456789abcdefABCDEF"


class _GoDirective:
    """N-093: a Go DSL directive comment ``//runar:<name> <args>`` (Go's own
    ``//go:`` convention: no space after ``//``). ``token_index`` is the index
    of the first source token after the comment (an auto-inserted semicolon is
    not a source token), so a directive attaches to the declaration that
    follows it, with only comments and blank lines in between."""
    __slots__ = ("name", "args", "token_index", "line", "column")

    def __init__(self, name: str, args: str, token_index: int, line: int, column: int):
        self.name = name
        self.args = args
        self.token_index = token_index
        self.line = line
        self.column = column


_GO_SIGHASH_ARGS_RE = re.compile(r"[ \t][A-Za-z0-9_| \t]*")


# F-0749: Go keywords after which a line break inserts no `;` (the spec's
# rule names only break, continue, fallthrough and return among keywords).
_GO_KEYWORDS_WITHOUT_SEMICOLON = frozenset({
    "case", "chan", "const", "default", "defer", "else", "for", "func", "go",
    "goto", "if", "import", "interface", "map", "package", "range", "select",
    "struct", "switch", "type", "var",
})


def _tokenize_go(
    source: str,
    lex: list | None = None,
    file_name: str = "",
    directives: list[_GoDirective] | None = None,
) -> list[Token]:
    """Tokenize Go source code.

    Go uses automatic semicolon insertion: a newline acts as a semicolon
    after certain tokens (identifiers, numbers, closing brackets, ++, --).
    We insert TOK_SEMICOLON in those cases and skip other newlines.
    """
    directives = directives if directives is not None else []
    tokens: list[Token] = []
    lex = lex if lex is not None else []
    line = 1
    col = 0
    i = 0
    n = len(source)

    def _last_significant_kind() -> int:
        """Return the kind of the last non-newline token, or TOK_EOF."""
        for j in range(len(tokens) - 1, -1, -1):
            if tokens[j].kind != TOK_NEWLINE:
                return tokens[j].kind
        return TOK_EOF

    while i < n:
        ch = source[i]

        # Newlines -- Go auto-semicolon insertion
        if ch == "\n" or ch == "\r":
            cur_line = line
            cur_col = col
            if ch == "\r":
                i += 1
                if i < n and source[i] == "\n":
                    i += 1
            else:
                i += 1
            line += 1
            col = 0

            # Insert semicolon after certain token types
            last = _last_significant_kind()
            if last in (
                TOK_IDENT, TOK_NUMBER, TOK_STRING, TOK_BACKTICK_STRING,
                TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE,
                TOK_PLUSPLUS, TOK_MINUSMINUS,
            ):
                # N-093: an inserted semicolon is not a source token, so a
                # directive pointing here points past it.
                for d in directives:
                    if d.token_index == len(tokens):
                        d.token_index += 1
                semi = Token(TOK_SEMICOLON, ";", cur_line, cur_col)
                semi.inserted = True
                tokens.append(semi)
            continue

        # Whitespace
        if ch == " " or ch == "\t":
            i += 1
            col += 1
            continue

        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            start = i
            while i < n and source[i] != "\n" and source[i] != "\r":
                i += 1
            # N-093: `//runar:<name> <args>` is a directive, not prose.
            text = source[start:i]
            if text.startswith("//runar:"):
                body = text[len("//runar:"):]
                m = re.match(r"[^ \t]*", body)
                name = m.group(0) if m else ""
                directives.append(_GoDirective(name, body[len(name):], len(tokens), line, col))
            continue

        # Block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            open_line, open_col = line, col
            i += 2
            col += 2
            closed = False
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    col += 2
                    closed = True
                    break
                if source[i] == "\n":
                    line += 1
                    col = 0
                else:
                    col += 1
                i += 1
            # F-0741: an unclosed comment is reported at its opening `/*`, as
            # Go does. Go block comments do not nest.
            if not closed and lex is not None:
                lex.append(lex_error(UNTERMINATED_BLOCK_COMMENT, file_name, open_line, open_col))
            # F-0749: a general comment that contains a line break acts like a
            # newline in Go, so the usual `;` insertion applies after it. It
            # used to be skipped, and `c.add(x, x /* a\nb */)` compiled. Go
            # inserts no `;` after a keyword other than break / continue /
            # fallthrough / return, which this lexer keeps as identifiers, so
            # `if /* a\nb */ x > 5 {` stays one statement.
            last_tok = next((t for t in reversed(tokens) if t.kind != TOK_NEWLINE), None)
            after_keyword = (
                last_tok is not None and last_tok.kind == TOK_IDENT
                and last_tok.value in _GO_KEYWORDS_WITHOUT_SEMICOLON
            )
            if closed and line != open_line and not after_keyword:
                last = _last_significant_kind()
                if last in (
                    TOK_IDENT, TOK_NUMBER, TOK_STRING, TOK_BACKTICK_STRING,
                    TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE,
                    TOK_PLUSPLUS, TOK_MINUSMINUS,
                ):
                    for d in directives:
                        if d.token_index == len(tokens):
                            d.token_index += 1
                    semi = Token(TOK_SEMICOLON, ";", open_line, open_col)
                    semi.inserted = True
                    tokens.append(semi)
            continue

        start_col = col

        # Backtick strings (raw string literals, used for struct tags)
        if ch == "`":
            start_line = line
            i += 1
            col += 1
            start = i
            while i < n and source[i] != "`":
                if source[i] == "\n":
                    line += 1
                    col = 0
                else:
                    col += 1
                i += 1
            val = source[start:i]
            # F-011: a raw string may span lines, so only end of file leaves
            # it unterminated.
            if i < n:
                i += 1
                col += 1
            else:
                lex.append(lex_error(UNTERMINATED_STRING_LITERAL, file_name, start_line, start_col))
            tokens.append(Token(TOK_BACKTICK_STRING, val, line, start_col))
            continue

        # String literals
        if ch == '"':
            i += 1
            col += 1
            start = i
            # F-011: a single-line literal that reaches a line break (escaped or
            # not) or end of file is unterminated; it must never run on into the
            # following lines.
            while i < n and source[i] != '"' and source[i] not in "\r\n":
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
            if i < n and source[i] == '"':
                i += 1
                col += 1
            else:
                lex.append(lex_error(UNTERMINATED_STRING_LITERAL, file_name, line, start_col))
            # N-437: decode with Go's string-literal rules; an escape Go
            # refuses is refused here too.
            processed, raw_bytes, esc_err = _decode_go_string(val)
            if esc_err is not None:
                lex.append(lex_error(esc_err, file_name, line, start_col))
            string_tok = Token(TOK_STRING, processed, line, start_col)
            string_tok.raw = raw_bytes
            tokens.append(string_tok)
            continue

        # Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
        if "0" <= ch <= "9":
            end, num_str, _, _ = lex_number("go", source, i, lex, file_name, line, start_col)
            col += end - i
            i = end
            tokens.append(Token(TOK_NUMBER, num_str, line, start_col))
            continue

        # Identifiers and keywords
        if _is_ident_start(ch):
            start = i
            while i < n and _is_ident_part(source[i]):
                i += 1
                col += 1
            word = source[start:i]
            tokens.append(Token(TOK_IDENT, word, line, start_col))
            continue

        # Two-character operators
        if i + 1 < n:
            two = source[i:i + 2]
            two_map: dict[str, int] = {
                "==": TOK_EQEQ,
                "!=": TOK_NOTEQ,
                "<=": TOK_LTEQ,
                ">=": TOK_GTEQ,
                "+=": TOK_PLUSEQ,
                "-=": TOK_MINUSEQ,
                "*=": TOK_STAREQ,
                "/=": TOK_SLASHEQ,
                "%=": TOK_PERCENTEQ,
                "&&": TOK_AMPAMP,
                "||": TOK_PIPEPIPE,
                "++": TOK_PLUSPLUS,
                "--": TOK_MINUSMINUS,
                ":=": TOK_COLONEQ,
                "<<": TOK_LSHIFT,
                ">>": TOK_RSHIFT,
            }
            two_kind = two_map.get(two)
            if two_kind is not None:
                tokens.append(Token(two_kind, two, line, start_col))
                i += 2
                col += 2
                continue

        # Single-character operators
        one_map: dict[str, int] = {
            "(": TOK_LPAREN,
            ")": TOK_RPAREN,
            "[": TOK_LBRACKET,
            "]": TOK_RBRACKET,
            "{": TOK_LBRACE,
            "}": TOK_RBRACE,
            ",": TOK_COMMA,
            ".": TOK_DOT,
            ":": TOK_COLON,
            ";": TOK_SEMICOLON,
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
        }
        one_kind = one_map.get(ch)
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


_GO_SIMPLE_ESCAPES = {
    "a": "\x07", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
    "v": "\v", "\\": "\\", '"': '"',
}
_HEX_DIGITS = "0123456789abcdefABCDEF"


def _decode_go_string(s: str) -> tuple[str, str, str | None]:
    """Decode the body of a Go interpreted string literal (N-437).

    Returns ``(val, raw, error)`` following https://go.dev/ref/spec#String_literals.
    ``raw`` is the Go string's BYTES, one latin-1 char per byte: literal text
    and ``\\u``/``\\U`` escapes are UTF-8 encoded, ``\\xNN`` and ``\\NNN``
    (octal, at most 255) are the single byte. ``val`` keeps one char per
    escape for the bare-literal (hex) path. ``error`` is the shared
    invalid-escape diagnostic for an escape Go refuses.
    """
    val: list[str] = []
    raw: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c != "\\":
            val.append(c)
            raw.append(c.encode("utf-8").decode("latin-1"))
            i += 1
            continue
        e = s[i + 1] if i + 1 < n else ""
        if e in _GO_SIMPLE_ESCAPES and e != "":
            val.append(_GO_SIMPLE_ESCAPES[e])
            raw.append(_GO_SIMPLE_ESCAPES[e])
            i += 2
        elif e == "x":
            h = s[i + 2:i + 4]
            if len(h) != 2 or any(d not in _HEX_DIGITS for d in h):
                return "".join(val), "".join(raw), invalid_escape_sequence_message("\\x")
            val.append(chr(int(h, 16)))
            raw.append(chr(int(h, 16)))
            i += 4
        elif e in ("u", "U"):
            width = 4 if e == "u" else 8
            h = s[i + 2:i + 2 + width]
            ok = len(h) == width and all(d in _HEX_DIGITS for d in h)
            cp = int(h, 16) if ok else -1
            if cp < 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                return "".join(val), "".join(raw), invalid_escape_sequence_message("\\" + e)
            ch = chr(cp)
            val.append(ch)
            raw.append(ch.encode("utf-8").decode("latin-1"))
            i += 2 + width
        elif e != "" and "0" <= e <= "7":
            j = i + 1
            while j < n and j < i + 4 and "0" <= s[j] <= "7":
                j += 1
            run = s[i + 1:j]
            if len(run) < 3 or int(run, 8) > 0xFF:
                return "".join(val), "".join(raw), invalid_escape_sequence_message("\\" + run)
            val.append(chr(int(run, 8)))
            raw.append(chr(int(run, 8)))
            i += 4
        else:
            return "".join(val), "".join(raw), invalid_escape_sequence_message("\\" + e)
    return "".join(val), "".join(raw), None


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def runar_qualified_capture_message(func: str, member: str) -> str:
    """F-0187: the refusal for a contract function spelled like a
    ``runar.``-qualified call. The same sentence in all seven tiers."""
    return (
        f"Contract function '{func}' is spelled like 'runar.{member}' (ignoring case and underscores); "
        "a runar.-qualified call always names the runar package, never a contract function, "
        "so the call is ambiguous; rename the function."
    )


class _GoParser:
    def _check_runar_qualified_capture(self, func_names: list[str]) -> None:
        """F-0187: a ``runar.``-qualified call never binds a contract function.
        In Go, ``runar.X`` can only be the runar package's ``X``, but the
        parsers drop the qualifier, so a contract function spelled ``X``
        captured the call in some tiers (``runar.PubKey(a)`` next to
        ``func PubKey``, ``runar.Bn254FieldNegP`` next to
        ``func Bn254FieldNegP``) and not in others. Refuse every such pair,
        comparing names ignoring case and underscores. A name spelled like a
        built-in is left to F-0033's validator rule, which already refuses it.
        """
        from runar_compiler.frontend.validator import builtin_lookalike_keys

        def key(name: str) -> str:
            return name.replace("_", "").lower()

        builtin_keys = builtin_lookalike_keys()
        funcs: dict[str, str] = {}
        for name in func_names:
            funcs.setdefault(key(name), name)
        reported: set[str] = set()
        for member, loc in self.runar_refs:
            k = key(member)
            if k not in funcs or k in reported or k in builtin_keys:
                continue
            reported.add(k)
            self.errors.append(Diagnostic(
                message=runar_qualified_capture_message(funcs[k], member),
                severity=Severity.ERROR, loc=loc))

    def __init__(self, file_name: str):
        self.file_name = file_name
        self.tokens: list[Token] = []
        self.pos = 0
        self.errors: list[Diagnostic] = []
        # N-448: token indexes of string literals whose bare use is legal (the
        # opcode body of runar.Asm).
        self.bare_literal_ok: set[int] = set()
        # F-0187: every `runar.<member>` expression reference, in source order.
        self.runar_refs: list[tuple[str, SourceLocation]] = []
        self.receiver_name: str = ""
        # F-017: (source spelling, Rúnar name) of every declared identifier.
        self.declared: list[tuple[str, str]] = []
        # N-056: id() -> node of every expression operand (atoms); holding the
        # node keeps its id() from being reused.
        self._go_atoms: dict[int, Expression] = {}
        # N-233: id() -> (node, location of its first token) of every operand
        # _parse_unary returns, so the N-056 refusal can be anchored where the
        # TS reference anchors it (the ambiguous expression's leftmost operand).
        self._go_starts: dict[int, tuple[Expression, SourceLocation]] = {}
        # F-213 measure (A): parse nesting (see input_limits.NestingCounter).
        self._nest = NestingCounter()
        # N-093: every `//runar:` directive in the file, in source order, and
        # the id() of those attached to a func.
        self.directives: list[_GoDirective] = []
        self._consumed_directives: set[int] = set()

    def _take_sighash_directives(self, token_index: int) -> list[str | None]:
        """N-093: the flag specs of the `//runar:sighash` directives attached
        to the declaration starting at token ``token_index`` (``None`` for a
        malformed one)."""
        specs: list[str | None] = []
        for d in self.directives:
            if d.token_index != token_index or d.name != "sighash":
                continue
            self._consumed_directives.add(id(d))
            ok = len(d.args) == 0 or _GO_SIGHASH_ARGS_RE.fullmatch(d.args) is not None
            specs.append(d.args if ok else None)
        return specs

    def _report_stray_directives(self) -> None:
        """N-093: refuse every directive that is unknown or attached to no func."""
        for d in self.directives:
            if id(d) in self._consumed_directives:
                continue
            msg = (
                lost_directive_message("@sighash") if d.name == "sighash"
                else unknown_go_directive_message(d.name + d.args)
            )
            self.errors.append(Diagnostic(
                message=msg, severity=Severity.ERROR,
                loc=SourceLocation(file=self.file_name, line=d.line, column=d.column)))

    def declare(self, raw: str) -> str:
        """Convert a DECLARED identifier and record it for the F-017
        collision rule (see identifier_collision.py)."""
        name = _go_field_to_camel(raw)
        self.declared.append((raw, name))
        return name

    def add_error(self, msg: str) -> None:
        self.errors.append(Diagnostic(message=msg, severity=Severity.ERROR))

    def _check_receiver_shadow(self, tok: Token) -> None:
        """F-0272: refuse, at the binding, a parameter or local whose camelCase
        name equals the receiver's. Selector resolution compares against one
        method-wide receiver name, so a selector on such a binding would
        otherwise be read as a contract property.

        F-0274: also refuses, in every func, a binding spelled ``true`` or
        ``false`` (predeclared constants in Go, not keywords): every later
        ``true`` / ``false`` would still be read as the literal."""
        if tok.value in ("true", "false"):
            self.errors.append(Diagnostic(
                message=go_predeclared_shadow_message(tok.value), severity=Severity.ERROR,
                loc=SourceLocation(file=self.file_name, line=tok.line, column=tok.col)))
        recv = self.receiver_name
        if not recv or recv == "_" or tok.value == "_":
            return
        if _go_field_to_camel(tok.value) == _go_field_to_camel(recv):
            self.errors.append(Diagnostic(
                message=go_receiver_shadow_message(tok.value, recv), severity=Severity.ERROR,
                loc=SourceLocation(file=self.file_name, line=tok.line, column=tok.col)))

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
            self.errors.append(expected_token(globals(), kind, tok, self.file_name))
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

    def skip_semicolons(self) -> None:
        while self.check(TOK_SEMICOLON):
            self.advance()

    # -- Type parsing --------------------------------------------------------

    def parse_type(self) -> TypeNode:
        """Parse a Go type expression.

        Handles: runar.TypeName, TypeName, [N]Type, []Type
        """
        # Array type: [N]Type or []Type
        if self.check(TOK_LBRACKET):
            open_tok = self.advance()
            if self.check(TOK_NUMBER):
                size_tok = self.advance()
                try:
                    size = int(size_tok.value)
                except ValueError:
                    size = 0
                    self.add_error(f"line {size_tok.line}: array size must be integer")
                self.expect(TOK_RBRACKET)
                with self._nest.nested(self.loc):
                    elem_type = self.parse_type()
                return FixedArrayType(element=elem_type, length=size)
            else:
                # []Type -- slice. F-0277: refused; it used to be typed as
                # its element, so `[]runar.Bigint` compiled as a bigint.
                self.expect(TOK_RBRACKET)
                elem_start = self.pos
                with self._nest.nested(self.loc):
                    self.parse_type()
                spelled = "[]" + "".join(t.value for t in self.tokens[elem_start:self.pos])
                self.errors.append(Diagnostic(
                    message=go_slice_type_message(spelled), severity=Severity.ERROR,
                    loc=SourceLocation(file=self.file_name, line=open_tok.line, column=open_tok.col)))
                return CustomType(name="unknown")

        # Pointer type: *Type (skip the star)
        if self.check(TOK_STAR):
            self.advance()
            with self._nest.nested(self.loc):
                return self.parse_type()

        tok = self.peek()
        if tok.kind != TOK_IDENT:
            self.add_error(f"line {tok.line}: expected type name, got {tok.value!r}")
            self.advance()
            return CustomType(name="unknown")

        name = tok.value
        self.advance()

        # runar.TypeName
        if self.check(TOK_DOT):
            self.advance()
            sel_tok = self.expect(TOK_IDENT)
            if name == "runar":
                return _map_go_type(sel_tok.value)
            return CustomType(name=f"{name}.{sel_tok.value}")

        return _map_go_type(name)

    # -- Top-level parsing ---------------------------------------------------

    def _check_package_scope_predeclared(self) -> None:
        """F-0274 round 2: a package-scope ``const`` / ``var`` / ``type`` /
        ``func`` whose name is ``true`` or ``false`` shadows the predeclared
        constant for the whole file, and every later ``true`` / ``false`` would
        still be read as the literal. The parser skips package-scope ``const``
        / ``var``, so they are found here by a token scan at brace depth 0.
        Inside a ``( ... )`` group a spec starts at the group's first token,
        after ``;``, and at the first token of a line when Go would have
        inserted a semicolon there."""
        toks = [t for t in self.tokens if t.kind != TOK_NEWLINE]

        def is_name(j: int) -> bool:
            return j < len(toks) and toks[j].kind == TOK_IDENT

        def ends_statement(t: Token) -> bool:
            return t.kind in (TOK_IDENT, TOK_NUMBER, TOK_STRING, TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE)

        def check_names(j: int) -> None:
            if not is_name(j):
                return
            while True:
                if toks[j].value in ("true", "false"):
                    self.errors.append(Diagnostic(
                        message=go_predeclared_shadow_message(toks[j].value), severity=Severity.ERROR,
                        loc=SourceLocation(file=self.file_name, line=toks[j].line, column=toks[j].col)))
                if j + 2 < len(toks) and toks[j + 1].kind == TOK_COMMA and is_name(j + 2):
                    j += 2
                else:
                    break

        depth = 0
        i = 0
        while i < len(toks):
            t = toks[i]
            if t.kind == TOK_LBRACE:
                depth += 1
            elif t.kind == TOK_RBRACE:
                depth -= 1
            if depth == 0 and t.kind == TOK_IDENT:
                if t.value == "func" and is_name(i + 1):
                    check_names(i + 1)
                elif t.value in ("const", "var", "type"):
                    if not (i + 1 < len(toks) and toks[i + 1].kind == TOK_LPAREN):
                        check_names(i + 1)
                    else:
                        pd = 1
                        spec_start = True
                        j = i + 2
                        while j < len(toks) and pd > 0:
                            u, prev = toks[j], toks[j - 1]
                            if pd == 1 and (spec_start or (u.line > prev.line and ends_statement(prev))):
                                check_names(j)
                            spec_start = False
                            if u.kind == TOK_LPAREN:
                                pd += 1
                            elif u.kind == TOK_RPAREN:
                                pd -= 1
                            elif u.kind == TOK_SEMICOLON and pd == 1:
                                spec_start = True
                            i = j
                            j += 1
            i += 1

    def _check_line_breaks(self) -> None:
        """F-0717: refuse a line that starts by continuing the line above, and a
        statement on the line of the ``}`` before it. F-0793, F-0038: refuse
        ``const`` and ``var (`` inside a method."""
        depth = 0
        for i in range(1, len(self.tokens)):
            before, tok = self.tokens[i - 1], self.tokens[i]
            word = tok.kind == TOK_IDENT
            message = None
            if (
                before.inserted and i > 1 and self.tokens[i - 2].kind == TOK_IDENT
                and self.tokens[i - 2].value == "return" and tok.kind not in (TOK_RBRACE, TOK_EOF)
            ):
                message = GO_RETURN_LINE_BREAK
            elif before.inserted and tok.kind in (
                TOK_PLUS, TOK_MINUS, TOK_STAR, TOK_AMP, TOK_CARET, TOK_LPAREN, TOK_LBRACKET,
            ):
                message = GO_LINE_BREAK
            elif depth > 0 and word and tok.value == "const":
                message = GO_LOCAL_CONST
            elif depth > 0 and before.kind == TOK_IDENT and before.value == "var" and tok.kind == TOK_LPAREN:
                message = GO_VAR_GROUP
            elif before.kind == TOK_RBRACE and word and tok.value != "else":
                message = GO_GLUED_STATEMENTS
            if message is not None:
                self.errors.append(lex_error(message, self.file_name, tok.line, tok.col))
            depth += (tok.kind == TOK_LBRACE) - (tok.kind == TOK_RBRACE)

    def parse_file(self) -> ContractNode | None:
        """Parse a complete Go source file and extract the contract."""
        self._check_package_scope_predeclared()
        self._check_line_breaks()
        self.skip_semicolons()

        # Skip 'package' declaration
        if self.match_ident("package"):
            self.expect(TOK_IDENT)  # package name
            self.skip_semicolons()

        # Skip import declarations
        while self.check_ident("import"):
            self._skip_import()
            self.skip_semicolons()

        # Collect top-level declarations
        contract_name = ""
        parent_class = ""
        properties: list[PropertyNode] = []
        # (method, Go spelling of its name, receiver type or None)
        funcs: list[tuple[MethodNode, str, str | None]] = []
        struct_found = False

        while not self.check(TOK_EOF):
            self.skip_semicolons()
            if self.check(TOK_EOF):
                break

            if self.check_ident("type"):
                result = self._parse_type_decl()
                if result is not None:
                    cname, pclass, props, struct_loc = result
                    if struct_found:
                        # F-010: exactly one contract struct; never merged.
                        self.add_error(go_multiple_contracts_message(contract_name, cname))
                        continue
                    contract_name = cname
                    parent_class = pclass
                    properties = props
                    # N-490: the synthesized constructor is anchored at the
                    # contract's `struct` keyword, not a fake 1:1.
                    ctor_loc = struct_loc
                    struct_found = True
            elif self.check_ident("func"):
                func = self._parse_func_decl()
                if func is not None:
                    funcs.append(func)
            elif self.check_ident("const") or self.check_ident("var"):
                self._skip_ignored_decl(self.advance())
            else:
                self._refuse_non_declaration()
        self._report_stray_directives()
        self._check_runar_qualified_capture([go_name for _, go_name, _ in funcs])

        if not struct_found:
            return None

        # F-010: a method whose receiver (value or pointer) is not the
        # contract type is refused -- checked once the whole file is read, so
        # a method declared before the contract struct is judged the same way.
        methods: list[MethodNode] = []
        for method, go_name, recv_type in funcs:
            if recv_type is not None and recv_type != contract_name:
                self.add_error(go_foreign_receiver_message(go_name, recv_type, contract_name))
                continue
            if method.name == "init" and go_name != "init" and not method.params:
                self.errors.append(Diagnostic(
                    message=INIT_EXPORTED_MESSAGE,
                    severity=Severity.ERROR, loc=method.source_location))
                continue
            methods.append(method)

        # Extract init() method as property initializers, if present.
        # init() is a special private method that sets default values.
        final_methods: list[MethodNode] = []
        for m in methods:
            if m.name == "init" and len(m.params) == 0:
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
        constructor_params = [
            ParamNode(name=p.name, type=p.type) for p in uninit_props
        ]
        super_args: list[Expression] = [
            Identifier(name=p.name) for p in uninit_props
        ]
        constructor_body: list[Statement] = [
            ExpressionStmt(
                expr=CallExpr(
                    callee=Identifier(name="super"),
                    args=super_args,
                ),
                source_location=ctor_loc,
            ),
        ]
        for prop in uninit_props:
            constructor_body.append(
                AssignmentStmt(
                    target=PropertyAccessExpr(property=prop.name),
                    value=Identifier(name=prop.name),
                    source_location=ctor_loc,
                )
            )

        return ContractNode(
            name=contract_name,
            parent_class=parent_class,
            properties=properties,
            constructor=MethodNode(
                name="constructor",
                params=constructor_params,
                body=constructor_body,
                visibility="public",
                source_location=ctor_loc,
            ),
            methods=methods,
            source_file=self.file_name,
        )

    def _skip_import(self) -> None:
        """Skip an import declaration (single or grouped)."""
        self.expect_ident("import")

        if self.check(TOK_LPAREN):
            # Grouped import: import ( ... )
            self.advance()
            depth = 1
            while depth > 0 and not self.check(TOK_EOF):
                if self.check(TOK_LPAREN):
                    depth += 1
                elif self.check(TOK_RPAREN):
                    depth -= 1
                    if depth == 0:
                        self.advance()
                        break
                self.advance()
        else:
            # Single import: import "path" or import name "path"
            if self.check(TOK_IDENT) or self.check(TOK_DOT):
                self.advance()  # alias
            if self.check(TOK_STRING):
                self.advance()  # path

    def _parse_type_decl(self) -> tuple[str, str, list[PropertyNode], SourceLocation] | None:
        """Parse a type declaration.

        Returns (contractName, parentClass, properties, location of the
        `struct` keyword) if a contract struct is found, or None otherwise.
        """
        type_tok = self.advance()
        if self.check(TOK_LPAREN):
            self._skip_ignored_decl(type_tok)
            return None
        name_tok = self.expect(TOK_IDENT)
        type_name = name_tok.value

        struct_loc = self.loc()
        if not self.match_ident("struct"):
            # Not a struct -- skip to end of declaration
            self._skip_ignored_decl(type_tok)
            return None

        self.expect(TOK_LBRACE)

        self._refuse_other_embeds()
        parent_class = ""
        first_base: str | None = None  # F-0742
        properties: list[PropertyNode] = []

        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            self.skip_semicolons()
            if self.check(TOK_RBRACE):
                break

            field_loc = self.loc()

            # Check for embedded type: runar.SmartContract,
            # runar.StatefulSmartContract, or runar.UnsafeSmartContract
            if self.check(TOK_IDENT) and self._is_embed_field():
                embed_name = self._parse_embedded_type()
                # F-0742: a second recognized base embedding is refused.
                if embed_name in ("SmartContract", "StatefulSmartContract", "UnsafeSmartContract"):
                    if first_base is not None:
                        self.errors.append(Diagnostic(
                            message=go_second_base_message(first_base, embed_name),
                            severity=Severity.ERROR, loc=field_loc))
                    else:
                        first_base = embed_name
                if embed_name == "SmartContract":
                    parent_class = "SmartContract"
                elif embed_name == "StatefulSmartContract":
                    parent_class = "StatefulSmartContract"
                elif embed_name == "UnsafeSmartContract":
                    parent_class = "UnsafeSmartContract"
                self.skip_semicolons()
                continue

            # F-0273: a pointer embedding of a base is refused, not read as the
            # base with its `*` skipped. It counts as the base from here on, so
            # the refusal is the only diagnostic for it.
            ahead = self.tokens[self.pos:self.pos + 4]
            if ([t.kind for t in ahead] == [TOK_STAR, TOK_IDENT, TOK_DOT, TOK_IDENT] and ahead[1].value == "runar"
                    and ahead[3].value in ("SmartContract", "StatefulSmartContract", "UnsafeSmartContract")):
                self.errors.append(Diagnostic(
                    message=go_pointer_base_message(ahead[3].value), severity=Severity.ERROR, loc=field_loc))
                parent_class = ahead[3].value
                self.pos += 4
                continue

            # Regular field: Name Type `tag`
            if self.check(TOK_IDENT):
                # Parse field names (Go allows: Name1, Name2 Type)
                field_names: list[str] = []
                first_name_tok = self.advance()
                field_names.append(first_name_tok.value)

                while self.match(TOK_COMMA):
                    nt = self.expect(TOK_IDENT)
                    field_names.append(nt.value)

                # Parse the type
                field_type = self.parse_type()

                # Check for struct tag. The `runar` key holds comma-separated
                # options (N-093): `readonly`, and `embedAlways` -- the native
                # spelling of the `@embedAlways` directive -- in any order.
                readonly = False
                embed_always = False
                # F-0425: any other tag is refused. A misspelled key or option
                # used to be dropped, which made the field mutable state.
                if self.check(TOK_STRING):
                    # F-0425: a double-quoted tag is refused: the compilers read it differently.
                    self.errors.append(Diagnostic(
                        message="unsupported struct tag: a contract field's tag must be written in backquotes",
                        severity=Severity.ERROR, loc=self.loc()))
                    self.advance()
                elif self.check(TOK_BACKTICK_STRING):
                    tag_loc = self.loc()
                    tag = self.advance().value
                    runar_tag = re.fullmatch(r'\s*runar:"([^"]*)"\s*', tag)
                    options = {o.strip() for o in runar_tag.group(1).split(",")} if runar_tag else {""}
                    # `runar:""` spells a mutable field.
                    if options <= {"readonly", "embedAlways"} or (runar_tag and options == {""} and "," not in tag):
                        readonly = "readonly" in options
                        embed_always = "embedAlways" in options
                    else:
                        self.errors.append(Diagnostic(
                            message=f"unsupported struct tag `{tag}` "
                                    '(expected runar:"readonly", runar:"embedAlways" or both in one tag)',
                            severity=Severity.ERROR, loc=tag_loc))

                for fname in field_names:
                    prop_name = self.declare(fname)
                    properties.append(PropertyNode(
                        name=prop_name,
                        type=field_type,
                        readonly=readonly,
                        embed_always=embed_always,
                        source_location=field_loc,
                    ))

                self.skip_semicolons()
                continue

            # Unknown -- skip
            self.advance()
            self.skip_semicolons()

        self.expect(TOK_RBRACE)

        if not parent_class:
            return None

        return (type_name, parent_class, properties, struct_loc)

    def _refuse_other_embeds(self) -> None:
        """F-0273: refuse every embedded field of a contract struct that is not
        exactly ``runar.<Base>`` by value. A stateful base under a second import
        name compiled as a stateless contract. The parser is at the first token
        of the body and does not move. A struct without a base is left alone: it
        is not the contract (F-010)."""
        toks = self.tokens
        eof = Token(TOK_EOF, "", 0, 0)

        def tok(i: int) -> Token:
            return toks[i] if i < len(toks) else eof

        def breaks(i: int) -> bool:
            # A field ends where Go puts a `;`: at the line break after such a token.
            return tok(i).line > tok(i - 1).line and tok(i - 1).kind in (
                TOK_IDENT, TOK_NUMBER, TOK_STRING, TOK_BACKTICK_STRING, TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE)

        def ends(i: int) -> bool:
            return tok(i).kind in (TOK_EOF, TOK_SEMICOLON, TOK_RBRACE, TOK_STRING, TOK_BACKTICK_STRING) or breaks(i)

        def is_base(i: int) -> bool:
            return tok(i).value == "runar" and tok(i + 1).kind == TOK_DOT and tok(i + 2).value in (
                "SmartContract", "StatefulSmartContract", "UnsafeSmartContract")

        refused: list[Token] = []
        has_base = False
        i = self.pos
        while tok(i).kind not in (TOK_RBRACE, TOK_EOF):
            if tok(i).kind == TOK_SEMICOLON:
                i += 1
                continue
            embedded = True  # or no field at all
            if tok(i).kind in (TOK_STRING, TOK_BACKTICK_STRING):
                embedded = False  # the tag of an embedded base
            elif tok(i).kind == TOK_STAR and is_base(i + 1):
                has_base, embedded = True, False  # go_pointer_base_message
            elif tok(i).kind == TOK_IDENT and tok(i + 1).kind == TOK_DOT:
                has_base = has_base or is_base(i)
                embedded = not is_base(i) or not ends(i + 3)
            elif tok(i).kind == TOK_IDENT:
                # `Name[int]` is embedded, `Name [2]int` is not.
                end = i + 1
                if tok(end).kind == TOK_LBRACKET and not breaks(end):
                    while tok(end).kind not in (TOK_RBRACKET, TOK_RBRACE, TOK_EOF):
                        end += 1
                    if tok(end).kind == TOK_RBRACKET:
                        end += 1
                embedded = ends(end)
            if embedded:
                refused.append(tok(i))
            depth = 0
            while tok(i).kind != TOK_EOF:
                if embedded and is_base(i):
                    has_base = True  # `(runar.<Base>)`
                if tok(i).kind in (TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE):
                    depth += 1
                elif tok(i).kind in (TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE):
                    depth -= 1
                i += 1
                if depth <= 0 and (tok(i).kind in (TOK_SEMICOLON, TOK_RBRACE, TOK_EOF) or breaks(i)):
                    break
        if has_base:
            for t in refused:
                self.errors.append(Diagnostic(message=_GO_EMBEDDED_FIELD, severity=Severity.ERROR,
                                              loc=SourceLocation(file=self.file_name, line=t.line, column=t.col)))

    def _is_embed_field(self) -> bool:
        """Look ahead to check if the current position is an embedded type field.

        Embedded fields have no field name -- they are just a type reference.
        For example: runar.SmartContract (selector with no name before it).
        We detect this by checking if the pattern is: IDENT DOT IDENT SEMICOLON/RBRACE
        with no further tokens that would indicate a field name followed by a type.
        """
        saved = self.pos
        tok1 = self.tokens[saved] if saved < len(self.tokens) else Token(TOK_EOF, "", 0, 0)
        tok2 = self.tokens[saved + 1] if saved + 1 < len(self.tokens) else Token(TOK_EOF, "", 0, 0)
        tok3 = self.tokens[saved + 2] if saved + 2 < len(self.tokens) else Token(TOK_EOF, "", 0, 0)
        tok4 = self.tokens[saved + 3] if saved + 3 < len(self.tokens) else Token(TOK_EOF, "", 0, 0)

        # Pattern: IDENT DOT IDENT (SEMICOLON | RBRACE | EOF)
        if (tok1.kind == TOK_IDENT and tok2.kind == TOK_DOT and
                tok3.kind == TOK_IDENT and
                tok4.kind in (TOK_SEMICOLON, TOK_RBRACE, TOK_EOF, TOK_BACKTICK_STRING)):
            # This could be an embed OR a field "Name pkg.Type"
            # If the first ident starts lowercase (like "runar"), it's likely a package name (embed)
            # Go embeds: the type name is the package-qualified type
            # Field names in Go structs are capitalized; package names are lowercase
            if tok1.value[0].islower():
                return True
        return False

    def _parse_embedded_type(self) -> str:
        """Parse an embedded type like runar.SmartContract and return the selector name."""
        pkg_tok = self.advance()  # package name (e.g. "runar")
        self.expect(TOK_DOT)
        sel_tok = self.expect(TOK_IDENT)

        # Skip optional struct tag on embed
        if self.check(TOK_BACKTICK_STRING):
            self.advance()

        if pkg_tok.value == "runar":
            return sel_tok.value
        return f"{pkg_tok.value}.{sel_tok.value}"

    def _parse_func_decl(self) -> tuple[MethodNode, str, str | None] | None:
        """Parse a func declaration (method or standalone function).

        Returns (method, Go spelling of its name, receiver type or None for a
        free function); parse_file checks the receiver type (F-010).
        """
        location = self.loc()
        # N-093: the `//runar:sighash` directives directly above this func.
        func_token_index = self.pos
        self.expect_ident("func")

        # Check for receiver: func (recv *Type) Name(params) retType { ... }
        has_receiver = False
        receiver_name = ""
        receiver_type: str | None = None

        if self.check(TOK_LPAREN):
            # Could be receiver or function params -- look ahead
            saved = self.pos
            if self._looks_like_receiver():
                has_receiver = True
                self.pos = saved
                # Parse receiver
                self.expect(TOK_LPAREN)
                recv_tok = self.expect(TOK_IDENT)
                if self.check(TOK_RPAREN):
                    # N-018: unnamed receiver `(Type)` -- the only
                    # identifier is the type. Real Go forbids referencing
                    # it in the method body at all, so no name is bound.
                    receiver_name = ""
                    receiver_type = recv_tok.value
                else:
                    receiver_name = recv_tok.value
                    # Skip the *TypeName
                    self.match(TOK_STAR)
                    type_tok = self.expect(TOK_IDENT)
                    receiver_type = type_tok.value
                self.expect(TOK_RPAREN)
            else:
                self.pos = saved

        # Function/method name
        name_tok = self.expect(TOK_IDENT)
        func_name = name_tok.value

        # Set receiver name for property access resolution
        if has_receiver:
            self.receiver_name = receiver_name
        else:
            self.receiver_name = ""

        # Determine visibility
        if has_receiver:
            visibility = "public" if func_name[0].isupper() else "private"
        else:
            # Standalone functions: skip init and main. F-010: an exported
            # standalone function is a private helper, as in the TS reference.
            if func_name in ("init", "main"):
                # N-300: a //runar:sighash above it is refused as on a private
                # func, with the same diagnostic as the TS reference (which
                # parses these as private helpers).
                skipped = resolve_native_sighash(
                    func_name, False, self._take_sighash_directives(func_token_index),
                )
                if skipped is not None and skipped.error is not None:
                    self.errors.append(Diagnostic(message=skipped.error, severity=Severity.ERROR, loc=location))
                self._skip_func_body()
                return None
            visibility = "private"

        method_name = self.declare(func_name)

        # Parse parameters
        params = self._parse_func_params()

        # Parse optional return type (D12 FE-F4: kept on the method)
        declared_ret = None
        if not self.check(TOK_LBRACE):
            declared_ret = self._check_return_type(method_name, location, visibility == "public")

        # Parse body
        body = self._parse_block()

        sighash = resolve_native_sighash(
            method_name, visibility == "public", self._take_sighash_directives(func_token_index),
        )
        if sighash is not None and sighash.error is not None:
            self.errors.append(Diagnostic(message=sighash.error, severity=Severity.ERROR, loc=location))

        return (
            MethodNode(
                name=method_name,
                params=params,
                body=body,
                visibility=visibility,
                sighash_type=sighash.value if sighash is not None else None,
                return_type=declared_ret,
                source_location=location,
            ),
            func_name,
            receiver_type,
        )

    def _looks_like_receiver(self) -> bool:
        """Look ahead from LPAREN to decide if this is a method receiver.

        A receiver looks like: (name *Type), (name Type), or -- N-018 -- the
        unnamed form (Type), which has only the type and no receiver name.
        A regular param list would have different structure.
        """
        saved = self.pos
        self.advance()  # skip LPAREN

        if not self.check(TOK_IDENT):
            self.pos = saved
            return False

        self.advance()  # skip receiver name (or the type, if unnamed)

        # After the receiver name, expect * or IDENT (the type), then
        # RPAREN. An unnamed receiver `(Type)` has only the type: RPAREN
        # comes right away.
        if self.check(TOK_STAR):
            self.advance()
            if self.check(TOK_IDENT):
                self.advance()
                if self.check(TOK_RPAREN):
                    self.advance()
                    # After RPAREN, there should be a method name (IDENT)
                    result = self.check(TOK_IDENT)
                    self.pos = saved
                    return result
        elif self.check(TOK_IDENT):
            self.advance()
            if self.check(TOK_RPAREN):
                self.advance()
                result = self.check(TOK_IDENT)
                self.pos = saved
                return result
        elif self.check(TOK_RPAREN):
            self.advance()
            result = self.check(TOK_IDENT)
            self.pos = saved
            return result

        self.pos = saved
        return False

    def _parse_func_params(self) -> list[ParamNode]:
        """Parse a function parameter list: (name Type, name Type, ...)"""
        self.expect(TOK_LPAREN)
        params: list[ParamNode] = []

        while not self.check(TOK_RPAREN) and not self.check(TOK_EOF):
            # Collect parameter names (Go allows: a, b Type)
            param_names: list[str] = []
            name_tok = self.expect(TOK_IDENT)
            self._check_receiver_shadow(name_tok)
            param_names.append(name_tok.value)

            while self.match(TOK_COMMA):
                # Check if next is IDENT followed by a type or another comma
                # This handles both "a, b Type" and "a Type, b Type"
                if self._is_param_name_before_type():
                    nt = self.expect(TOK_IDENT)
                    self._check_receiver_shadow(nt)
                    param_names.append(nt.value)
                else:
                    # This comma separates complete param declarations
                    # The next ident is a new param group
                    break

            # Parse the type
            param_type = self.parse_type()

            for pname in param_names:
                params.append(ParamNode(
                    name=self.declare(pname),
                    type=param_type,
                ))

            if not self.match(TOK_COMMA):
                break

        self.expect(TOK_RPAREN)
        return params

    def _is_param_name_before_type(self) -> bool:
        """Look ahead to see if the next ident is a param name (followed by more names or a type).

        In Go, "a, b int64" means a and b are both int64.
        But "a int64, b int64" means each has its own type.
        We need to distinguish between the next token being a name (followed by
        comma or type) vs being the start of a type (like runar.Int).
        """
        saved = self.pos
        if not self.check(TOK_IDENT):
            return False

        tok = self.tokens[saved]
        tok2 = self.tokens[saved + 1] if saved + 1 < len(self.tokens) else Token(TOK_EOF, "", 0, 0)

        # If next is IDENT followed by COMMA, RPAREN, or DOT (package.Type),
        # it could be either a name or a type. Use a heuristic:
        # - If followed by DOT, it's likely a package-qualified type (not a name)
        # - If followed by COMMA, check further
        # - If it looks like a known type or package, it's a type

        # Simple heuristic: if the ident starts with a lowercase letter and
        # is not "runar" or a known type, it's likely a param name
        if tok.value == "runar" or tok.value in _GO_TYPE_MAP or tok.value in _GO_NATIVE_TYPE_MAP:
            return False
        if tok2.kind == TOK_DOT:
            return False
        if tok.value[0].isupper() and tok2.kind != TOK_COMMA:
            # Uppercase followed by non-comma -- likely a type name
            return False
        if tok2.kind == TOK_COMMA or tok2.kind == TOK_RPAREN:
            # name followed by comma or rparen -- could still be a name
            # but only if it's lowercase
            return tok.value[0].islower()

        return tok.value[0].islower()

    def _check_return_type(self, method_name: str, location: SourceLocation, is_public: bool = False):
        """Consume a return type specification before the function body.

        N-331 refuses an unknown type name here, where it is spelled (single
        type or a parenthesised result list, named or not). D12 FE-F4: a single
        (unparenthesised) Rúnar type is returned so the method keeps it; a
        result list keeps none.
        """
        declared = None
        if self.check(TOK_LPAREN):
            self.advance()
            while not self.check(TOK_RPAREN) and not self.check(TOK_LBRACE) and not self.check(TOK_EOF):
                nxt = self.tokens[self.pos + 1].kind if self.pos + 1 < len(self.tokens) else TOK_EOF
                if self.check(TOK_IDENT) and nxt not in (TOK_DOT, TOK_COMMA, TOK_RPAREN):
                    # result name. F-0272 / F-0274 round 2: a named result is
                    # a binding like a parameter, so the same checks apply.
                    self._check_receiver_shadow(self.advance())
                reject_unknown_return_type(self.errors, self.parse_type(), method_name, location, is_public)
                if not self.match(TOK_COMMA):
                    break
            self.expect(TOK_RPAREN)
        else:
            ret_type = self.parse_type()
            reject_unknown_return_type(self.errors, ret_type, method_name, location, is_public)
            declared = declared_return_type(ret_type)
        # Anything left before the body is not a type to check.
        while not self.check(TOK_LBRACE) and not self.check(TOK_EOF):
            self.advance()
        return declared

    def _skip_return_type(self) -> None:
        """Skip a return type specification before the function body."""
        # Return type can be: Type, (Type), (Type, Type), or nothing
        if self.check(TOK_LPAREN):
            self.advance()
            depth = 1
            while depth > 0 and not self.check(TOK_EOF):
                if self.check(TOK_LPAREN):
                    depth += 1
                elif self.check(TOK_RPAREN):
                    depth -= 1
                self.advance()
        else:
            # Simple return type: skip until we see {
            while not self.check(TOK_LBRACE) and not self.check(TOK_EOF):
                self.advance()

    def _skip_func_body(self) -> None:
        """Skip parameter list, return type, and body of a function we don't care about."""
        # Skip params
        if self.check(TOK_LPAREN):
            self.advance()
            depth = 1
            while depth > 0 and not self.check(TOK_EOF):
                if self.check(TOK_LPAREN):
                    depth += 1
                elif self.check(TOK_RPAREN):
                    depth -= 1
                self.advance()

        # Skip return type
        if not self.check(TOK_LBRACE):
            self._skip_return_type()

        # Skip body
        if self.check(TOK_LBRACE):
            self.advance()
            depth = 1
            while depth > 0 and not self.check(TOK_EOF):
                if self.check(TOK_LBRACE):
                    depth += 1
                elif self.check(TOK_RBRACE):
                    depth -= 1
                self.advance()
        self.skip_semicolons()

    def _skip_ignored_decl(self, first: Token) -> None:
        """F-0256: consume the rest of one package-scope ``const`` / ``var`` /
        non-contract ``type`` declaration (``first`` is its keyword), up to a
        ``;`` or a line break where Go inserts one. A declaration that starts
        inside it means that it is unfinished: that is refused, or the
        declaration would vanish with it."""
        prev = first
        depth = 0
        while True:
            tok = self.peek()
            complete = prev is not first and prev.kind in (
                TOK_IDENT, TOK_NUMBER, TOK_STRING, TOK_BACKTICK_STRING, TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE)
            if depth == 0 and complete and tok.line > prev.line:
                return
            closes = tok.kind in (TOK_RPAREN, TOK_RBRACKET, TOK_RBRACE)
            if tok.kind == TOK_EOF or (depth == 0 and (closes or tok.kind == TOK_SEMICOLON)):
                if depth > 0 or not complete:
                    self._refuse_unfinished_decl(first)
                return
            if self._starts_func_decl() or (
                depth == 0 and tok.kind == TOK_IDENT and tok.value in ("type", "const", "var", "import", "package")
            ):
                self._refuse_unfinished_decl(first)
                return
            if tok.kind in (TOK_LPAREN, TOK_LBRACKET, TOK_LBRACE):
                depth += 1
            elif closes:
                depth -= 1
            prev = self.advance()

    def _starts_func_decl(self) -> bool:
        """F-0256: at ``func Name`` or ``func (...) Name(``, which only a
        declaration has."""
        if not self.check_ident("func"):
            return False
        toks = self.tokens
        i = self.pos + 1
        if i < len(toks) and toks[i].kind == TOK_LPAREN:
            depth = 0
            while True:
                if i >= len(toks) or toks[i].kind == TOK_EOF:
                    return False
                if toks[i].kind == TOK_LPAREN:
                    depth += 1
                elif toks[i].kind == TOK_RPAREN:
                    depth -= 1
                i += 1
                if depth == 0:
                    break
            return i + 1 < len(toks) and toks[i].kind == TOK_IDENT and toks[i + 1].kind == TOK_LPAREN
        return i < len(toks) and toks[i].kind == TOK_IDENT

    def _refuse_unfinished_decl(self, first: Token) -> None:
        self.errors.append(Diagnostic(
            message=f"unexpected {self.peek().value or 'end of file'} in the {first.value} declaration at line {first.line}",
            severity=Severity.ERROR, loc=self.loc()))

    def _refuse_non_declaration(self) -> None:
        """F-0256: the current token begins no top-level declaration. Report
        it, as go/parser does, and resume at the next one. It used to be
        skipped, so a stray ``}`` ended a method early and the statements
        after it, a signature check included, vanished."""
        self.errors.append(Diagnostic(
            message=f"expected declaration, found {self.peek().value}",
            severity=Severity.ERROR, loc=self.loc()))
        self.advance()
        while not self.check(TOK_EOF) and not (
            self.check(TOK_IDENT) and self.peek().value in ("func", "type", "const", "var")
        ):
            self.advance()

    # -- Block and statement parsing -----------------------------------------

    def _parse_block(self) -> list[Statement]:
        """Parse a { ... } block returning a list of statements."""
        self.expect(TOK_LBRACE)
        stmts: list[Statement] = []

        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            self._skip_statement_separators()
            if self.check(TOK_RBRACE) or self.check(TOK_EOF):
                break
            # N-153: a `{` cannot start a statement (no block statement, and
            # not a brace composite literal). Refuse it, as the TS reference
            # does, and skip the balanced braces.
            if self.check(TOK_LBRACE):
                self.add_error("Unexpected token in expression: '{'")
                depth = 0
                while True:
                    kind = self.advance().kind
                    if kind == TOK_LBRACE:
                        depth += 1
                    elif kind == TOK_RBRACE:
                        depth -= 1
                    if depth <= 0 or self.check(TOK_EOF):
                        break
                continue
            stmt = self._parse_statement()
            if stmt is not None:
                stmts.append(stmt)

        self.expect(TOK_RBRACE)
        self._skip_statement_separators()
        return stmts

    def _skip_statement_separators(self) -> None:
        """N-153: a ``;`` that ends a statement on the same line separates it
        from the next one (what go/parser accepts; an inserted newline ``;``
        always does). Any other ``;`` -- at the start of a block, after another
        ``;``, or on a later line than the token before it -- is an EMPTY
        statement, which the TS reference and the Go tier refuse."""
        before = self.tokens[self.pos - 1] if self.pos > 0 else None
        if (
            before is not None
            and before.line == self.peek().line
            and before.kind not in (TOK_LBRACE, TOK_RBRACE, TOK_SEMICOLON)
            and self.peek().kind not in (TOK_RBRACE, TOK_SEMICOLON, TOK_EOF)
        ):
            self.errors.append(lex_error(GO_GLUED_STATEMENTS, self.file_name, self.peek().line, self.peek().col))
        while self.check(TOK_SEMICOLON):
            prev = self.tokens[self.pos - 1] if self.pos > 0 else None
            separates = (
                prev is not None
                and prev.kind not in (TOK_LBRACE, TOK_SEMICOLON)
                and prev.line == self.peek().line
            )
            if not separates:
                self.add_error("Unexpected token in expression: ';'")
            self.advance()

    def _parse_statement(self) -> Statement | None:
        with self._nest.nested(self.loc):
            return self._parse_statement_inner()

    def _parse_statement_inner(self) -> Statement | None:
        location = self.loc()

        # if statement
        if self.check_ident("if"):
            return self._parse_if(location)

        # for statement
        if self.check_ident("for"):
            return self._parse_for(location)

        # return statement
        if self.check_ident("return"):
            return self._parse_return(location)

        # var declaration: var name Type = expr. A ``const`` was refused by
        # _check_line_breaks and is read as a ``var``.
        if self.check_ident("var") or self.check_ident("const"):
            return self._parse_var_decl(location)

        # Expression statement, assignment, short variable declaration, or inc/dec
        return self._parse_expr_statement(location)

    def _parse_if(self, loc: SourceLocation) -> Statement:
        self.expect_ident("if")
        condition = self._parse_expression()
        then_block = self._parse_block()

        else_block: list[Statement] = []
        # F-0743: Go ends the if statement at a line break after `}` (the
        # inserted `;` the block parser skipped) or at a source `;`, so an
        # `else` after either is not this statement's branch.
        if self.check_ident("else"):
            j = self.pos - 1
            explicit_semi = False
            while j > 0 and self.tokens[j].kind == TOK_SEMICOLON:
                explicit_semi = explicit_semi or not self.tokens[j].inserted
                j -= 1
            else_tok = self.peek()
            if explicit_semi or else_tok.line != self.tokens[j].line:
                self.errors.append(Diagnostic(
                    message=go_else_newline_message(), severity=Severity.ERROR,
                    loc=SourceLocation(file=self.file_name, line=else_tok.line, column=else_tok.col)))
        if self.match_ident("else"):
            if self.check_ident("if"):
                # else if -> nested IfStmt in else
                elif_loc = self.loc()
                with self._nest.nested(self.loc):
                    elif_stmt = self._parse_if(elif_loc)
                else_block = [elif_stmt]
            else:
                else_block = self._parse_block()

        return IfStmt(
            condition=condition,
            then=then_block,
            else_=else_block,
            source_location=loc,
        )

    def _parse_for(self, loc: SourceLocation) -> Statement:
        self.expect_ident("for")

        # Go for has several forms:
        #   for init; cond; post { body }
        #   for cond { body }
        #   for { body }  (infinite -- not supported in Runar)
        #
        # We detect the three-clause form by looking for a semicolon.

        if self.check(TOK_LBRACE):
            # for { body } -- infinite loop (not really supported but parse it)
            body = self._parse_block()
            return ForStmt(body=body, source_location=loc)

        # Try to detect if this is a three-clause for or condition-only for
        # by looking ahead for a semicolon before a brace
        if self._has_semicolon_before_brace():
            # Three-clause for: init; cond; post
            # F-0276: a present initializer must be a declaration; any other
            # statement used to be dropped (None is also how an omitted one
            # is spelled).
            init_tok = self.peek()
            before = len(self.errors)
            init_stmt = self._parse_simple_statement(loc)
            init_decl: VariableDeclStmt | None = None
            if isinstance(init_stmt, VariableDeclStmt):
                init_decl = init_stmt
            elif init_stmt is not None or len(self.errors) == before:
                self.errors.append(Diagnostic(
                    message=GO_FOR_INIT_MESSAGE, severity=Severity.ERROR,
                    loc=SourceLocation(file=self.file_name, line=init_tok.line, column=init_tok.col)))
            self.expect(TOK_SEMICOLON)

            cond = self._parse_expression()
            self.expect(TOK_SEMICOLON)

            update = self._parse_simple_statement(loc)

            body = self._parse_block()
            return ForStmt(
                init=init_decl,
                condition=cond,
                update=update,
                body=body,
                source_location=loc,
            )
        else:
            # Condition-only for
            cond = self._parse_expression()
            body = self._parse_block()
            return ForStmt(
                condition=cond,
                body=body,
                source_location=loc,
            )

    def _has_semicolon_before_brace(self) -> bool:
        """Look ahead to check if there's a semicolon before the next opening brace."""
        saved = self.pos
        depth = 0
        while saved < len(self.tokens):
            tok = self.tokens[saved]
            if tok.kind == TOK_LPAREN:
                depth += 1
            elif tok.kind == TOK_RPAREN:
                depth -= 1
            elif tok.kind == TOK_SEMICOLON and depth == 0:
                self.pos = self.pos  # don't change
                return True
            elif tok.kind == TOK_LBRACE and depth == 0:
                return False
            elif tok.kind == TOK_EOF:
                return False
            saved += 1
        return False

    def _parse_simple_statement(self, loc: SourceLocation) -> Statement | None:
        """Parse a simple statement (no blocks) -- used in for init/post.

        Unlike _parse_expr_statement, this does NOT consume trailing semicolons,
        because the for-loop parser uses semicolons as clause delimiters.
        """
        return self._parse_expr_statement(loc, consume_semicolons=False)

    def _parse_return(self, loc: SourceLocation) -> Statement:
        self.expect_ident("return")
        value: Expression | None = None
        if not self.check(TOK_SEMICOLON) and not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            value = self._parse_expression()
        self.match(TOK_SEMICOLON)
        return ReturnStmt(value=value, source_location=loc)

    def _parse_var_decl(self, loc: SourceLocation) -> Statement:
        self.advance()  # var
        name_tok = self.expect(TOK_IDENT)
        self._check_receiver_shadow(name_tok)
        var_name = self.declare(name_tok.value)

        type_node: TypeNode | None = None
        if not self.check(TOK_ASSIGN):
            type_node = self.parse_type()

        init: Expression | None = None
        if self.match(TOK_ASSIGN):
            init = self._parse_expression()

        if init is None:
            # F-0260: `var x T` is refused (spec/grammar.md requires an
            # initializer; the Go reference refuses `var` without one); the
            # zero placeholder only keeps the AST well-formed after the error.
            self.errors.append(Diagnostic(
                message=missing_initializer_message(name_tok.value), severity=Severity.ERROR, loc=loc,
            ))
            init = BigIntLiteral(value=0)

        self.match(TOK_SEMICOLON)
        return VariableDeclStmt(
            name=var_name,
            type=type_node,
            mutable=True,
            init=init,
            source_location=loc,
        )

    def _parse_expr_statement(
        self, loc: SourceLocation, consume_semicolons: bool = True,
    ) -> Statement | None:
        """Parse an expression statement, assignment, short var decl, or inc/dec."""
        target_tok = self.peek()
        target_pos = self.pos
        expr = self._parse_expression()
        if expr is None:
            self.advance()
            if consume_semicolons:
                self.match(TOK_SEMICOLON)
            return None

        # Short variable declaration: name := expr
        if self.match(TOK_COLONEQ):
            # F-0718: only a name may stand on the left. `c.Count := x` became
            # a declaration with an empty name, dropping the state write.
            if self.pos - 1 != target_pos + 1 or target_tok.kind != TOK_IDENT:
                self.errors.append(
                    lex_error(
                        "the left side of := must be an identifier",
                        self.file_name, target_tok.line, target_tok.col,
                    )
                )
            init = self._parse_expression()
            name = ""
            if isinstance(expr, Identifier):
                name = expr.name
                if target_tok.kind == TOK_IDENT:
                    self._check_receiver_shadow(target_tok)
                    self.declared.append((target_tok.value, name))
            elif target_tok.kind == TOK_IDENT and target_tok.value in ("true", "false"):
                # F-0274: `true := x` declares a name in Go; refused.
                self._check_receiver_shadow(target_tok)
                name = target_tok.value
            if consume_semicolons:
                self.match(TOK_SEMICOLON)
            return VariableDeclStmt(
                name=name,
                mutable=True,
                init=init,
                source_location=loc,
            )

        # Assignment: target = value
        if self.match(TOK_ASSIGN):
            value = self._parse_expression()
            if consume_semicolons:
                self.match(TOK_SEMICOLON)
            return AssignmentStmt(target=expr, value=value, source_location=loc)

        # Compound assignments: +=, -=, *=, /=, %=
        compound_ops: dict[int, str] = {
            TOK_PLUSEQ: "+",
            TOK_MINUSEQ: "-",
            TOK_STAREQ: "*",
            TOK_SLASHEQ: "/",
            TOK_PERCENTEQ: "%",
        }
        for kind, bin_op in compound_ops.items():
            if self.match(kind):
                right = self._parse_expression()
                if consume_semicolons:
                    self.match(TOK_SEMICOLON)
                value = BinaryExpr(op=bin_op, left=expr, right=right)
                return AssignmentStmt(target=expr, value=value, source_location=loc)

        # Increment/decrement: expr++ or expr--
        if self.match(TOK_PLUSPLUS):
            if consume_semicolons:
                self.match(TOK_SEMICOLON)
            return ExpressionStmt(
                expr=IncrementExpr(operand=expr, prefix=False),
                source_location=loc,
            )
        if self.match(TOK_MINUSMINUS):
            if consume_semicolons:
                self.match(TOK_SEMICOLON)
            return ExpressionStmt(
                expr=DecrementExpr(operand=expr, prefix=False),
                source_location=loc,
            )

        if consume_semicolons:
            self.match(TOK_SEMICOLON)
        return ExpressionStmt(expr=expr, source_location=loc)

    # -- Expression parsing --------------------------------------------------

    def _parse_expression(self) -> Expression:
        with self._nest.nested(self.loc):
            expr = self._parse_or()
        # N-056: refuse an unparenthesised operand edge that groups differently
        # under Go precedence; nested ( ... ) groups were checked by their own
        # _parse_expression call and are atoms here.
        atoms = self._go_atoms
        work = [expr]
        while work:
            e = work.pop()
            if not isinstance(e, BinaryExpr) or id(e) in atoms:
                continue
            edges = []
            if isinstance(e.left, BinaryExpr) and id(e.left) not in atoms:
                edges.append((e.left, e.left.op, e.op))
            if isinstance(e.right, BinaryExpr) and id(e.right) not in atoms:
                edges.append((e.right, e.op, e.right.op))
            for child, first, second in edges:
                if is_go_ambiguous_precedence(first, second):
                    leftmost = e
                    while isinstance(leftmost, BinaryExpr) and id(leftmost) not in atoms:
                        leftmost = leftmost.left
                    start = self._go_starts.get(id(leftmost))
                    self.errors.append(Diagnostic(
                        message=go_ambiguous_precedence_message(first, second),
                        severity=Severity.ERROR,
                        loc=start[1] if start else None,
                    ))
                    return expr
                work.append(child)
        return expr

    def _parse_or(self) -> Expression:
        start = self.loc()
        left = self._parse_and()
        while self.match(TOK_PIPEPIPE):
            right = self._parse_and()
            left = BinaryExpr(op="||", left=left, right=right, source_location=start)
        return left

    def _parse_and(self) -> Expression:
        start = self.loc()
        left = self._parse_bitwise_or()
        while self.match(TOK_AMPAMP):
            right = self._parse_bitwise_or()
            left = BinaryExpr(op="&&", left=left, right=right, source_location=start)
        return left

    def _parse_bitwise_or(self) -> Expression:
        start = self.loc()
        left = self._parse_bitwise_xor()
        while self.match(TOK_PIPE):
            right = self._parse_bitwise_xor()
            left = BinaryExpr(op="|", left=left, right=right, source_location=start)
        return left

    def _parse_bitwise_xor(self) -> Expression:
        start = self.loc()
        left = self._parse_bitwise_and()
        while self.match(TOK_CARET):
            right = self._parse_bitwise_and()
            left = BinaryExpr(op="^", left=left, right=right, source_location=start)
        return left

    def _parse_bitwise_and(self) -> Expression:
        start = self.loc()
        left = self._parse_equality()
        while self.match(TOK_AMP):
            right = self._parse_equality()
            left = BinaryExpr(op="&", left=left, right=right, source_location=start)
        return left

    def _parse_equality(self) -> Expression:
        start = self.loc()
        left = self._parse_comparison()
        while True:
            if self.match(TOK_EQEQ):
                right = self._parse_comparison()
                left = BinaryExpr(op="===", left=left, right=right, source_location=start)
            elif self.match(TOK_NOTEQ):
                right = self._parse_comparison()
                left = BinaryExpr(op="!==", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_comparison(self) -> Expression:
        start = self.loc()
        left = self._parse_shift()
        while True:
            if self.match(TOK_LT):
                right = self._parse_shift()
                left = BinaryExpr(op="<", left=left, right=right, source_location=start)
            elif self.match(TOK_LTEQ):
                right = self._parse_shift()
                left = BinaryExpr(op="<=", left=left, right=right, source_location=start)
            elif self.match(TOK_GT):
                right = self._parse_shift()
                left = BinaryExpr(op=">", left=left, right=right, source_location=start)
            elif self.match(TOK_GTEQ):
                right = self._parse_shift()
                left = BinaryExpr(op=">=", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_shift(self) -> Expression:
        start = self.loc()
        left = self._parse_additive()
        while True:
            if self.match(TOK_LSHIFT):
                right = self._parse_additive()
                left = BinaryExpr(op="<<", left=left, right=right, source_location=start)
            elif self.match(TOK_RSHIFT):
                right = self._parse_additive()
                left = BinaryExpr(op=">>", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_additive(self) -> Expression:
        start = self.loc()
        left = self._parse_multiplicative()
        while True:
            if self.match(TOK_PLUS):
                right = self._parse_multiplicative()
                left = BinaryExpr(op="+", left=left, right=right, source_location=start)
            elif self.match(TOK_MINUS):
                right = self._parse_multiplicative()
                left = BinaryExpr(op="-", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_multiplicative(self) -> Expression:
        start = self.loc()
        left = self._parse_unary()
        while True:
            if self.match(TOK_STAR):
                right = self._parse_unary()
                left = BinaryExpr(op="*", left=left, right=right, source_location=start)
            elif self.match(TOK_SLASH):
                right = self._parse_unary()
                left = BinaryExpr(op="/", left=left, right=right, source_location=start)
            elif self.match(TOK_PERCENT):
                right = self._parse_unary()
                left = BinaryExpr(op="%", left=left, right=right, source_location=start)
            else:
                break
        return left

    def _parse_unary(self) -> Expression:
        start = self.loc()
        expr = self._parse_unary_operand()
        self._go_starts[id(expr)] = (expr, start)
        return expr

    def _parse_unary_operand(self) -> Expression:
        op_loc = self.loc()
        if self.match(TOK_MINUS):
            with self._nest.nested(self.loc):
                operand = self._parse_unary()
            return UnaryExpr(op="-", operand=operand, source_location=op_loc)
        if self.match(TOK_BANG):
            with self._nest.nested(self.loc):
                operand = self._parse_unary()
            return UnaryExpr(op="!", operand=operand, source_location=op_loc)
        if self.match(TOK_CARET):
            # Go uses ^ as bitwise NOT (unary)
            with self._nest.nested(self.loc):
                operand = self._parse_unary()
            return UnaryExpr(op="~", operand=operand, source_location=op_loc)
        expr = self._parse_postfix()
        self._go_atoms[id(expr)] = expr  # N-056: an operand is an atom
        return expr

    def _parse_postfix(self) -> Expression:
        expr = self._parse_primary()
        while True:
            if self.match(TOK_DOT):
                prop_tok = self.expect(TOK_IDENT)
                prop_name = _go_field_to_camel(prop_tok.value)

                if self.check(TOK_LPAREN):
                    # Method call: expr.Method(args)
                    args = self._parse_call_args()
                    if isinstance(expr, Identifier) and self._is_receiver(expr.name):
                        # receiver.Method(args) -> this.method(args)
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
                    if isinstance(expr, Identifier) and self._is_receiver(expr.name):
                        expr = PropertyAccessExpr(property=prop_name)
                    else:
                        expr = MemberExpr(object=expr, property=prop_name)

            elif self.check(TOK_LBRACKET):
                self.advance()
                index = self._parse_expression()
                self.expect(TOK_RBRACKET)
                expr = IndexAccessExpr(object=expr, index=index)

            elif self.check(TOK_LPAREN):
                # Direct function call: expr(args)
                args = self._parse_call_args()
                expr = CallExpr(callee=expr, args=args)
            else:
                break
        return expr

    def _is_receiver(self, name: str) -> bool:
        """Check if the given name is the method receiver.

        N-018: this must be an exact match on the actual declared receiver
        name, never a hardcoded "c"/"self" -- that wrongly turned ANY
        same-spelled parameter or local into a self-reference even when the
        receiver was named something else, or unnamed (self.receiver_name
        == "", which real Go forbids referencing at all).
        """
        return bool(self.receiver_name) and name == self.receiver_name

    def _parse_primary(self) -> Expression:
        tok = self.peek()

        # Number literal
        if tok.kind == TOK_NUMBER:
            self.advance()
            return _parse_number(tok.value)

        # String literal. N-448: a bare non-empty literal is refused (natively
        # ASCII text, to the compiler hex). Exempt: "" and a runar.Asm body.
        # N-439: a raw (backtick) literal is its text verbatim with carriage
        # returns discarded (Go spec), then goes through the hex check.
        if tok.kind == TOK_STRING or tok.kind == TOK_BACKTICK_STRING:
            idx = self.pos
            self.advance()
            value = tok.value if tok.kind == TOK_STRING else tok.value.replace("\r", "")
            if value != "" and idx not in self.bare_literal_ok:
                self.errors.append(Diagnostic(
                    message=go_bare_string_literal_message(value), severity=Severity.ERROR,
                    loc=SourceLocation(file=self.file_name, line=tok.line, column=tok.col)))
            return ByteStringLiteral(value=value, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col))

        # Identifier
        if tok.kind == TOK_IDENT:
            self.advance()
            name = tok.value

            if name == "true":
                return BoolLiteral(value=True)
            if name == "false":
                return BoolLiteral(value=False)

            # Package-qualified access: runar.Something
            if name == "runar" and self.check(TOK_DOT):
                self.advance()  # skip dot
                sel_tok = self.expect(TOK_IDENT)
                sel_name = sel_tok.value
                self.runar_refs.append((sel_name, SourceLocation(file=self.file_name, line=tok.line, column=tok.col)))

                # Type conversion: runar.Int(0), runar.Bigint(x), runar.BigintBig(x), runar.Bool(x)
                if sel_name in ("Int", "Bigint", "BigintBig", "Bool") and self.check(TOK_LPAREN):
                    args = self._parse_call_args()
                    if len(args) == 1:
                        return args[0]
                    # F-0749: a wrong-arity conversion used to become the
                    # literal 0 with no diagnostic, so `runar.Int(x, x) == c.K`
                    # compiled to a script that never reads K.
                    self.errors.append(Diagnostic(
                        message=f"runar.{sel_name}() expects exactly 1 argument, got {len(args)}",
                        severity=Severity.ERROR,
                        loc=SourceLocation(file=self.file_name, line=tok.line, column=tok.col)))
                    return BigIntLiteral(value=0)

                # BigintBig operator helper: runar.BigintBigEqual(a, b) is
                # `a === b`. runar.BigintBig is *big.Int in packages/runar-go
                # and Go has no operator overloading, so a .runar.go contract
                # carrying arbitrary-precision values spells its arithmetic as
                # a call -- and it has to emit the script the operator emits.
                # This rewrite lived only in compilers/go until R-Bigint even
                # though all seven tiers parse .runar.go.
                if sel_name in _GO_BIGINTBIG_OPS and self.check(TOK_LPAREN):
                    args = self._parse_call_args()
                    if len(args) == 2:
                        return BinaryExpr(
                            op=_GO_BIGINTBIG_OPS[sel_name],
                            left=args[0],
                            right=args[1],
                        )

                # N-448: runar.HexToBytes("deadbeef") is the explicit hex spelling.
                if sel_name == "HexToBytes" and self.check(TOK_LPAREN):
                    nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
                    nxt2 = self.tokens[self.pos + 2] if self.pos + 2 < len(self.tokens) else None
                    if (nxt is not None and nxt.kind in (TOK_STRING, TOK_BACKTICK_STRING)
                            and nxt2 is not None and nxt2.kind == TOK_RPAREN):
                        self.advance()  # '('
                        self.advance()  # literal
                        self.advance()  # ')'
                        return ByteStringLiteral(
                            value=nxt.value if nxt.kind == TOK_STRING else nxt.value.replace("\r", ""),
                            source_location=SourceLocation(file=self.file_name, line=nxt.line, column=nxt.col))
                    self.errors.append(Diagnostic(
                        message="runar.HexToBytes expects a single string literal argument",
                        severity=Severity.ERROR,
                        loc=SourceLocation(file=self.file_name, line=tok.line, column=tok.col)))

                # N-448: the first argument of runar.Asm(...) is an opcode body.
                if sel_name == "Asm" and self.check(TOK_LPAREN):
                    nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
                    if nxt is not None and nxt.kind in (TOK_STRING, TOK_BACKTICK_STRING):
                        self.bare_literal_ok.add(self.pos + 1)

                # runar.ByteString("literal") -> ByteStringLiteral (hex-encoded bytes);
                # runar.ByteString(variable) -> unwrap (type conversion no-op).
                if sel_name == "ByteString" and self.check(TOK_LPAREN):
                    saved_pos = self.pos
                    self.advance()  # consume '('
                    if self.check(TOK_STRING) or self.check(TOK_BACKTICK_STRING):
                        str_tok = self.advance()
                        if self.check(TOK_RPAREN):
                            self.advance()  # consume ')'
                            if str_tok.kind == TOK_BACKTICK_STRING:
                                # N-437: a raw string is its text verbatim as
                                # UTF-8, carriage returns discarded (Go spec).
                                hex_str = str_tok.value.replace("\r", "").encode("utf-8").hex()
                            else:
                                # Hex-encode the Go string's bytes (N-435).
                                hex_str = (str_tok.raw if str_tok.raw is not None else str_tok.value).encode("latin-1", errors="replace").hex()
                            return ByteStringLiteral(value=hex_str)
                    # Fall back: restore and parse as args for type-conversion unwrap.
                    self.pos = saved_pos
                    args = self._parse_call_args()
                    if len(args) == 1:
                        return args[0]
                    return CallExpr(
                        callee=Identifier(name="byteString"),
                        args=args,
                    )

                builtin_name = _map_go_builtin(sel_name)

                # runar.EC_P, runar.EC_N, runar.EC_G -- constants, not calls
                if sel_name in ("EC_P", "EC_N", "EC_G") and not self.check(TOK_LPAREN):
                    return Identifier(name=builtin_name)

                # runar.TxPreimage -> this.txPreimage (property)
                if sel_name == "TxPreimage":
                    return PropertyAccessExpr(property="txPreimage")

                if self.check(TOK_LPAREN):
                    args = self._parse_call_args()
                    return CallExpr(
                        callee=Identifier(name=builtin_name),
                        args=args,
                    )
                return Identifier(name=builtin_name)

            # Receiver access: c.Field or self.Field
            if self._is_receiver(name):
                if self.check(TOK_DOT):
                    # Will be handled in _parse_postfix
                    return Identifier(name=name)
                return Identifier(name=name)

            converted = _go_field_to_camel(name)

            if self.check(TOK_LPAREN):
                args = self._parse_call_args()
                return CallExpr(callee=Identifier(name=converted, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col)), args=args)

            return Identifier(name=converted, source_location=SourceLocation(file=self.file_name, line=tok.line, column=tok.col))

        # Parenthesized expression
        if tok.kind == TOK_LPAREN:
            self.advance()
            expr = self._parse_expression()
            self.expect(TOK_RPAREN)
            return expr

        # Array literal: bare `[a, b, c]` OR Go composite literal
        # `[N]T{a, b}` (also `[]T{a, b}` and multi-dim `[N][M]T{...}`).
        if tok.kind == TOK_LBRACKET:
            return self._parse_go_array_or_composite_literal()

        # Nested composite-literal body for multi-dim arrays:
        # `[2][2]Bigint{{1, 2}, {3, 4}}`.
        if tok.kind == TOK_LBRACE:
            return self._parse_go_brace_literal()

        self.add_error(f"line {tok.line}: unexpected token {tok.value!r}")
        self.advance()
        return BigIntLiteral(value=0)

    def _parse_go_array_or_composite_literal(self) -> Expression:
        """Parse either a bare `[a, b, …]` array literal or a Go composite
        literal `[N]T{a, b, …}` (also `[]T{...}` and nested-dim variants).

        Both surfaces emit an ArrayLiteralExpr so all 7 tiers lower to the
        same `array_literal` ANF node.
        """
        saved_pos = self.pos
        open_tok = self.expect(TOK_LBRACKET)
        # Try to recognise the composite-literal head: `[ <number>? ] <type>+ {`.
        composite = False
        if self.check(TOK_NUMBER) or self.check(TOK_RBRACKET):
            # The declared lengths, outermost first (None: `[]`).
            dims: list[int | None] = [self._take_array_dim()]
            if self.check(TOK_RBRACKET):
                self.advance()  # consume ']'
                # Consume any additional `[N]` dims for multi-dim arrays.
                while self.check(TOK_LBRACKET):
                    dim_saved = self.pos
                    self.advance()
                    dim = self._take_array_dim()
                    if not self.check(TOK_RBRACKET):
                        self.pos = dim_saved
                        break
                    self.advance()
                    dims.append(dim)
                # Consume the element type: `*T`, `T`, or `runar.T`.
                elem_start = self.pos
                if self.check(TOK_STAR):
                    self.advance()
                if self.check(TOK_IDENT):
                    self.advance()
                    while self.check(TOK_DOT):
                        self.advance()
                        if self.check(TOK_IDENT):
                            self.advance()
                        else:
                            break
                if self.check(TOK_LBRACE):
                    composite = True
                    spelled = "".join(t.value for t in self.tokens[elem_start:self.pos])
                    lit = self._parse_go_brace_literal()
                    problem = _go_array_literal_problem(lit, dims, spelled)
                    if problem is not None:
                        self.errors.append(Diagnostic(
                            message=problem, severity=Severity.ERROR,
                            loc=SourceLocation(file=self.file_name, line=open_tok.line, column=open_tok.col)))
                    return lit
        if not composite:
            self.pos = saved_pos
            self.expect(TOK_LBRACKET)
        elements: list[Expression] = []
        while not self.check(TOK_RBRACKET) and not self.check(TOK_EOF):
            elements.append(self._parse_expression())
            if not self.match(TOK_COMMA):
                break
        self.expect(TOK_RBRACKET)
        return ArrayLiteralExpr(elements=elements)

    def _take_array_dim(self) -> int | None:
        """The length in a composite literal's ``[N]``, consumed; None for ``[]``."""
        return int(self.advance().value) if self.check(TOK_NUMBER) else None

    def _parse_go_brace_literal(self) -> ArrayLiteralExpr:
        """Parse `{e, e, …}` — the body of a Go composite literal. Nested
        `{ … }` bodies are recursively parsed for multi-dim arrays.
        """
        self.expect(TOK_LBRACE)
        elements: list[Expression] = []
        while not self.check(TOK_RBRACE) and not self.check(TOK_EOF):
            if self.check(TOK_LBRACE):
                with self._nest.nested(self.loc):
                    elements.append(self._parse_go_brace_literal())
            else:
                elements.append(self._parse_expression())
            if not self.match(TOK_COMMA):
                break
        self.expect(TOK_RBRACE)
        return ArrayLiteralExpr(elements=elements)

    def _parse_call_args(self) -> list[Expression]:
        """Parse a function call argument list: (expr, expr, ...)"""
        self.expect(TOK_LPAREN)
        args: list[Expression] = []
        while not self.check(TOK_RPAREN) and not self.check(TOK_EOF):
            arg = self._parse_expression()
            args.append(arg)
            if not self.match(TOK_COMMA):
                break
        self.expect(TOK_RPAREN)
        return args


def _parse_number(s: str) -> Expression:
    """Parse a number string into a BigIntLiteral."""
    try:
        val = int(s, 0)
    except ValueError:
        val = 0
    return BigIntLiteral(value=val)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# F-010 diagnostics -- emitted verbatim by every tier's .runar.go parser (TS
# reference: goNoContractMessage / goMultipleContractsMessage /
# goForeignReceiverMessage in packages/runar-compiler/src/passes/01-parse-go.ts).
GO_NO_CONTRACT_MESSAGE = "no Rúnar contract struct found in Go source"


def go_multiple_contracts_message(first: str, second: str) -> str:
    return (
        f"multiple Rúnar contract structs found in Go source: '{first}' and '{second}'; "
        "exactly one struct may embed runar.SmartContract, runar.StatefulSmartContract "
        "or runar.UnsafeSmartContract"
    )


def go_slice_type_message(spelled: str) -> str:
    """F-0277 -- emitted for a slice type in .runar.go source."""
    return f"slice type '{spelled}' is not supported in .runar.go source; use a fixed-length array [N]T"

GO_FOR_INIT_MESSAGE = (
    "for-loop initializer must declare the loop variable with := "
    "(an assignment or other statement there is not supported)"
)
"""F-0276 -- emitted where a .runar.go for-loop initializer is not a declaration."""


def go_predeclared_shadow_message(name: str) -> str:
    """F-0274 -- every tier's .runar.go parser emits this verbatim."""
    return (
        f"'{name}' shadows the predeclared constant '{name}'; "
        "shadowing true or false is not supported in .runar.go source, rename it"
    )


def go_array_literal_count_message(declared: int, listed: int) -> str:
    """F-0271 / F-0278 / F-0280 -- the type of an array composite literal is
    checked against its elements, then dropped (``ArrayLiteralExpr`` holds the
    elements only). Every tier's .runar.go parser emits these verbatim."""
    return (
        f"array literal type declares length {declared} but the literal lists {listed}; "
        "list every element in .runar.go source (Go fills omitted elements with zero values, Rúnar does not)"
    )


GO_ARRAY_LITERAL_NESTING_MESSAGE = (
    "array literal nesting does not match its type; each [N] of the type needs one level of { } in the literal"
)


def go_array_literal_element_type_message(spelled: str) -> str:
    return f"unsupported array literal element type '{spelled}' in .runar.go source"


def _go_array_literal_problem(lit: ArrayLiteralExpr, dims: list[int | None], spelled: str) -> str | None:
    """The diagnostic for a composite literal that does not match its type, or None."""
    # Go spellings only: a Rúnar name (`bigint`) or `runar.int64` is not Go.
    if spelled not in _GO_NATIVE_TYPE_MAP and spelled.removeprefix("runar.") not in _GO_TYPE_MAP:
        return go_array_literal_element_type_message(spelled)
    return _go_array_literal_mismatch(lit, dims)


def _go_array_literal_mismatch(lit: ArrayLiteralExpr, dims: list[int | None]) -> str | None:
    """Compares a literal with the declared lengths, outermost first."""
    if dims[0] is not None and dims[0] != len(lit.elements):
        return go_array_literal_count_message(dims[0], len(lit.elements))
    for el in lit.elements:
        nested = isinstance(el, ArrayLiteralExpr)
        if nested != (len(dims) > 1):
            return GO_ARRAY_LITERAL_NESTING_MESSAGE
        problem = _go_array_literal_mismatch(el, dims[1:]) if nested else None
        if problem is not None:
            return problem
    return None


def go_receiver_shadow_message(name: str, receiver: str) -> str:
    """F-0272 -- every tier's .runar.go parser emits this verbatim."""
    return (
        f"'{name}' shadows the method receiver '{receiver}' (names are compared after "
        "camelCase conversion); shadowing the receiver is not supported in .runar.go source, rename it"
    )


def go_else_newline_message() -> str:
    """F-0743 -- every tier's .runar.go parser emits this verbatim."""
    return (
        "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source "
        "(Go ends the if statement at a line break or ';')"
    )


def go_second_base_message(first: str, second: str) -> str:
    """F-0742 -- every tier's .runar.go parser emits this verbatim."""
    return (
        f"a second Rúnar base embedding 'runar.{second}' (after 'runar.{first}'); "
        "a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract "
        "or runar.UnsafeSmartContract"
    )


# F-0273 -- every tier's .runar.go parser emits this verbatim.
_GO_EMBEDDED_FIELD = (
    "embedded field in a contract struct is not supported in .runar.go source; "
    "embed exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract, by value and under the import name runar"
)


def go_pointer_base_message(base: str) -> str:
    """F-0273 -- every tier's .runar.go parser emits this verbatim."""
    return (
        f"pointer embedding '*runar.{base}' is not supported in .runar.go source; "
        f"embed the base by value: runar.{base}"
    )


def go_foreign_receiver_message(method: str, receiver_type: str, contract: str) -> str:
    return (
        f"method '{method}' has receiver type '{receiver_type}', not the contract type "
        f"'{contract}'; methods on other types are not allowed"
    )


# ---------------------------------------------------------------------------
# N-056 -- ambiguous operator precedence (mirrors 01-parse-go.ts)
# ---------------------------------------------------------------------------
#
# Go: `* / % << >> & &^` > `+ - | ^` > comparisons > `&&` > `||`. C ladder
# (this parser): MulDiv > AddSub > Shift > Comparison > Equality > BitAnd >
# BitXor > BitOr > And > Or. For `x OP1 y OP2 z` a scheme groups left iff
# prec(OP1) >= prec(OP2). The ordered (OP1 class, OP2 class) pairs on which the
# schemes disagree: 23 class pairs, 72 operator pairs. `&^` lexes as `&` over a
# prefix `^`, i.e. `&`.

_GO_PRECEDENCE_CLASS = {
    "*": "mul", "/": "mul", "%": "mul",
    "<<": "shift", ">>": "shift",
    "&": "and",
    "+": "add", "-": "add",
    "|": "or", "^": "xor",
    "<": "rel", "<=": "rel", ">": "rel", ">=": "rel",
    "===": "eq", "!==": "eq",
    "&&": "land", "||": "lor",
}

GO_AMBIGUOUS_PRECEDENCE_PAIRS = frozenset({
    ("shift", "mul"), ("shift", "add"),
    ("and", "mul"), ("and", "shift"), ("and", "add"), ("and", "rel"), ("and", "eq"),
    ("add", "shift"), ("add", "and"),
    ("or", "add"), ("or", "xor"), ("or", "rel"), ("or", "eq"),
    ("xor", "add"), ("xor", "rel"), ("xor", "eq"),
    ("rel", "and"), ("rel", "or"), ("rel", "xor"),
    ("eq", "and"), ("eq", "or"), ("eq", "xor"), ("eq", "rel"),
})


def is_go_ambiguous_precedence(first: str, second: str) -> bool:
    pair = (_GO_PRECEDENCE_CLASS.get(first), _GO_PRECEDENCE_CLASS.get(second))
    return pair in GO_AMBIGUOUS_PRECEDENCE_PAIRS


def go_ambiguous_precedence_message(first: str, second: str) -> str:
    go = {"===": "==", "!==": "!="}
    return (
        f"ambiguous operator precedence in .runar.go: `a {go.get(first, first)} b "
        f"{go.get(second, second)} c` groups differently under Go precedence than in "
        f"Rúnar's other surfaces; add parentheses"
    )


def parse_go(source: str, file_name: str) -> ParseResult:
    """F-011: run the parser below and keep its tokenizer's diagnostics."""
    # DoS-bound size guard, enforced at every exported parser entry, not
    # just parse_source. N-136.
    from runar_compiler.frontend.input_limits import assert_source_bytes_under_limit
    assert_source_bytes_under_limit(source)
    # X-0007 / X-0008: the dispatcher's lone-CR and separator refusal, here too.
    from runar_compiler.frontend.parser_dispatch import lone_cr_guard_result
    lone_cr = lone_cr_guard_result(source)
    if lone_cr is not None:
        return lone_cr
    lex: list = []
    return with_lex_errors(
        with_nesting_limit(file_name, lambda: _parse_go_tokens(source, file_name, lex)), lex
    )


def _parse_go_tokens(source: str, file_name: str, lex: list) -> ParseResult:
    """Parse a Go-syntax Runar contract (.runar.go)."""
    p = _GoParser(file_name)
    p.tokens = _tokenize_go(source, lex, file_name, p.directives)
    p.pos = 0

    try:
        contract = p.parse_file()
    except (ValueError, IndexError) as e:
        return ParseResult(errors=[Diagnostic(message=f"Go parse error: {e}", severity=Severity.ERROR)])

    if contract is None and not p.errors:
        p.add_error(GO_NO_CONTRACT_MESSAGE)

    p.errors.extend(collision_diagnostics(p.declared))
    if p.errors:
        return ParseResult(contract=contract, errors=p.errors)
    return ParseResult(contract=contract)
