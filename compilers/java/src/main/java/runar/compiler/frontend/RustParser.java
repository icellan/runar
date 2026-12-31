package runar.compiler.frontend;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.BoolLiteral;
import runar.compiler.ir.ast.ByteStringLiteral;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.CustomType;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.FixedArrayType;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IncrementExpr;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MemberExpr;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.ParamNode;
import runar.compiler.ir.ast.ParentClass;
import runar.compiler.ir.ast.PrimitiveType;
import runar.compiler.ir.ast.PrimitiveTypeName;
import runar.compiler.ir.ast.PropertyAccessExpr;
import runar.compiler.ir.ast.PropertyNode;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.SourceLocation;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TypeNode;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;
import runar.compiler.passes.SighashDirective;

/**
 * Parses {@code .runar.rs} (Rust proc-macro DSL) source into a Rúnar
 * {@link ContractNode}.
 *
 * <p>Hand-written tokenizer + recursive descent parser, ported from
 * {@code compilers/python/runar_compiler/frontend/parser_rust.py}
 * (which is itself a port of
 * {@code compilers/rust/src/frontend/parser_rustmacro.rs}).
 *
 * <p>Recognised surface:
 * <ul>
 *   <li>{@code #[runar::contract]} or {@code #[runar::stateful_contract]} on a struct</li>
 *   <li>{@code #[readonly]} on struct fields</li>
 *   <li>plain {@code impl Name { ... }} block (no attribute required)</li>
 *   <li>{@code pub fn} = public spending entry point, {@code fn} = private helper</li>
 *   <li>Rust types lowered to Rúnar primitives ({@code i64}/{@code u64}/{@code i128} →
 *       {@code bigint}, {@code bool} → {@code boolean}, {@code FixedArray<T, N>}, etc.)</li>
 *   <li>{@code assert!(expr)} / {@code assert_eq!(a, b)} macros</li>
 *   <li>{@code let [mut] name [: type] = expr;}, {@code if}/{@code else},
 *       {@code for i in start..end}, {@code return}, member calls</li>
 *   <li>snake_case identifiers automatically rewritten to camelCase</li>
 *   <li>{@code init()} method extracted as inline property initializers</li>
 * </ul>
 */
public final class RustParser {

    private RustParser() {}

    /** Checked exception for parse failures. */
    public static final class ParseException extends Exception {
        public ParseException(String message) {
            super(message);
        }
    }

    // -----------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------

    /** Parse Rust DSL source into a Rúnar contract AST. */
    /**
     * D10 — the diagnostic every tier shares. A {@code tx_preimage} field is
     * the implicit preimage of a stateful contract; in a contract that
     * resolves to stateless nothing checks it against the spending
     * transaction.
     */
    public static final String STATELESS_TX_PREIMAGE_MESSAGE =
        "a stateless contract cannot declare tx_preimage: nothing checks it against the spending transaction, "
            + "so every field read from it is unverified; use #[runar::stateful_contract], or take the preimage "
            + "as a method parameter and assert!(check_preimage(&preimage))";

    public static ContractNode parse(String source, String filename) throws ParseException {
        // DoS-bound size guard, enforced at every exported parser entry, not
        // just ParserDispatch.parse. N-136.
        try {
            InputLimits.assertSourceBytesUnderLimit(source);
        } catch (ParserDispatch.ParseException e) {
            throw new ParseException(e.getMessage());
        }
        // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
        String loneCr = ParserDispatch.loneCarriageReturnMessage(source);
        if (loneCr != null) {
            throw new ParseException(loneCr);
        }
        State state = new State(filename);
        List<String> lex = new ArrayList<>();
        state.tokens = tokenize(source, filename, lex);
        // F-011: refuse an unterminated literal before parsing what follows it.
        if (!lex.isEmpty()) throw new ParseException(String.join("; ", lex));
        // F-213: measures (A) and (B).
        ContractNode contract = SourceNesting.guard(() -> parseContract(state), ParseException::new);
        String collision = state.idents.message();
        if (collision != null) state.errors.add(collision);
        // N-344: a `let` without `mut` cannot be reassigned.
        state.errors.addAll(ConstReassign.check(contract, state.constDecls, filename));
        if (!state.errors.isEmpty()) {
            // Report first error to mirror Python behaviour where the caller
            // surfaces diagnostics; for the Java parser surface we promote
            // any error to a ParseException.
            throw new ParseException(String.join("\n", state.errors));
        }
        return contract;
    }

    // -----------------------------------------------------------------
    // Token kinds
    // -----------------------------------------------------------------

    private static final int TOK_EOF = 0;
    private static final int TOK_IDENT = 1;
    private static final int TOK_NUMBER = 2;
    private static final int TOK_HEX_STRING = 3;
    private static final int TOK_LPAREN = 4;
    private static final int TOK_RPAREN = 5;
    private static final int TOK_LBRACE = 6;
    private static final int TOK_RBRACE = 7;
    private static final int TOK_LBRACKET = 8;
    private static final int TOK_RBRACKET = 9;
    private static final int TOK_SEMI = 10;
    private static final int TOK_COMMA = 11;
    private static final int TOK_DOT = 12;
    private static final int TOK_COLON = 13;
    private static final int TOK_COLONCOLON = 14;
    private static final int TOK_ARROW = 15;
    private static final int TOK_PLUS = 16;
    private static final int TOK_MINUS = 17;
    private static final int TOK_STAR = 18;
    private static final int TOK_SLASH = 19;
    private static final int TOK_PERCENT = 20;
    private static final int TOK_EQEQ = 21;
    private static final int TOK_BANGEQ = 22;
    private static final int TOK_LT = 23;
    private static final int TOK_LTEQ = 24;
    private static final int TOK_GT = 25;
    private static final int TOK_GTEQ = 26;
    private static final int TOK_AMPAMP = 27;
    private static final int TOK_PIPEPIPE = 28;
    private static final int TOK_AMP = 29;
    private static final int TOK_PIPE = 30;
    private static final int TOK_CARET = 31;
    private static final int TOK_TILDE = 32;
    private static final int TOK_BANG = 33;
    private static final int TOK_EQ = 34;
    private static final int TOK_PLUSEQ = 35;
    private static final int TOK_MINUSEQ = 36;
    private static final int TOK_HASH_BRACKET = 37;
    // Keywords
    private static final int TOK_USE = 50;
    private static final int TOK_STRUCT = 51;
    private static final int TOK_IMPL = 52;
    private static final int TOK_FN = 53;
    private static final int TOK_PUB = 54;
    private static final int TOK_LET = 55;
    private static final int TOK_MUT = 56;
    private static final int TOK_IF = 57;
    private static final int TOK_ELSE = 58;
    private static final int TOK_FOR = 59;
    private static final int TOK_RETURN = 60;
    private static final int TOK_IN = 61;
    private static final int TOK_TRUE = 62;
    private static final int TOK_FALSE = 63;
    private static final int TOK_SELF = 64;
    private static final int TOK_ASSERT_MACRO = 65;
    private static final int TOK_ASSERT_EQ_MACRO = 66;
    private static final int TOK_LSHIFT = 67;
    private static final int TOK_RSHIFT = 68;
    private static final int TOK_DOTDOT = 69;

    /**
     * The integer value of a literal expression, or {@code null} when it is
     * not one.
     *
     * <p>A negative literal arrives as a unary minus over a positive one, so
     * both shapes have to be walked — the same walk ANF lowering does, for the
     * same reason (N-138).
     */
    private static BigInteger literalIntValue(Expression expr) {
        if (expr instanceof BigIntLiteral lit) return lit.value();
        if (expr instanceof UnaryExpr un && un.op() == Expression.UnaryOp.NEG) {
            BigInteger inner = literalIntValue(un.operand());
            return inner == null ? null : inner.negate();
        }
        return null;
    }

    private static final Map<String, Integer> KEYWORDS = new HashMap<>();
    static {
        KEYWORDS.put("use", TOK_USE);
        KEYWORDS.put("struct", TOK_STRUCT);
        KEYWORDS.put("impl", TOK_IMPL);
        KEYWORDS.put("fn", TOK_FN);
        KEYWORDS.put("pub", TOK_PUB);
        KEYWORDS.put("let", TOK_LET);
        KEYWORDS.put("mut", TOK_MUT);
        KEYWORDS.put("if", TOK_IF);
        KEYWORDS.put("else", TOK_ELSE);
        KEYWORDS.put("for", TOK_FOR);
        KEYWORDS.put("return", TOK_RETURN);
        KEYWORDS.put("in", TOK_IN);
        KEYWORDS.put("true", TOK_TRUE);
        KEYWORDS.put("false", TOK_FALSE);
        KEYWORDS.put("self", TOK_SELF);
    }

    private static final class Token {
        final int kind;
        final String value;
        final int line;
        final int col;
        /** F-026: a number token's text as written. */
        String raw;
        /** F-026: a signed-suffix minimum (`128i8`), legal only under a unary minus. */
        boolean negOnly;

        Token(int kind, String value, int line, int col) {
            this.kind = kind;
            this.value = value;
            this.line = line;
            this.col = col;
        }
    }

    // -----------------------------------------------------------------
    // Name conversion: snake_case -> camelCase + builtin remapping
    // -----------------------------------------------------------------

    private static final Map<String, String> SPECIAL_BUILTINS = new HashMap<>();
    static {
        SPECIAL_BUILTINS.put("bool_cast", "bool");
        SPECIAL_BUILTINS.put("verify_wots", "verifyWOTS");
        SPECIAL_BUILTINS.put("verify_wots_plus", "verifyWOTSPlus");
        SPECIAL_BUILTINS.put("verify_slh_dsa_sha2_128s", "verifySLHDSA_SHA2_128s");
        SPECIAL_BUILTINS.put("verify_slh_dsa_sha2_128f", "verifySLHDSA_SHA2_128f");
        SPECIAL_BUILTINS.put("verify_slh_dsa_sha2_192s", "verifySLHDSA_SHA2_192s");
        SPECIAL_BUILTINS.put("verify_slh_dsa_sha2_192f", "verifySLHDSA_SHA2_192f");
        SPECIAL_BUILTINS.put("verify_slh_dsa_sha2_256s", "verifySLHDSA_SHA2_256s");
        SPECIAL_BUILTINS.put("verify_slh_dsa_sha2_256f", "verifySLHDSA_SHA2_256f");
        SPECIAL_BUILTINS.put("bin_2_num", "bin2num");
        // The arbitrary-precision encoder spellings from packages/runar-rs.
        // Mapped here, BEFORE camelisation, so the answer does not depend on
        // this tier's snakeToCamel. Without them the typechecker answers
        // "unknown function" -- a TYPECHECK diagnostic, which --parse-only
        // cannot see. R-RustBigint.
        SPECIAL_BUILTINS.put("bin2num_big", "bin2num");
        SPECIAL_BUILTINS.put("num2bin_big", "num2bin");
        SPECIAL_BUILTINS.put("int_2_str", "int2str");
        SPECIAL_BUILTINS.put("to_byte_string", "toByteString");
        // P-256
        SPECIAL_BUILTINS.put("p256_add", "p256Add");
        SPECIAL_BUILTINS.put("p256_mul", "p256Mul");
        SPECIAL_BUILTINS.put("p256_mul_gen", "p256MulGen");
        SPECIAL_BUILTINS.put("p256_negate", "p256Negate");
        SPECIAL_BUILTINS.put("p256_on_curve", "p256OnCurve");
        SPECIAL_BUILTINS.put("p256_encode_compressed", "p256EncodeCompressed");
        SPECIAL_BUILTINS.put("verify_ecdsa_p256", "verifyECDSA_P256");
        // P-384
        SPECIAL_BUILTINS.put("p384_add", "p384Add");
        SPECIAL_BUILTINS.put("p384_mul", "p384Mul");
        SPECIAL_BUILTINS.put("p384_mul_gen", "p384MulGen");
        SPECIAL_BUILTINS.put("p384_negate", "p384Negate");
        SPECIAL_BUILTINS.put("p384_on_curve", "p384OnCurve");
        SPECIAL_BUILTINS.put("p384_encode_compressed", "p384EncodeCompressed");
        SPECIAL_BUILTINS.put("verify_ecdsa_p384", "verifyECDSA_P384");
    }

    private static String snakeToCamel(String name) {
        String[] parts = name.split("_", -1);
        if (parts.length <= 1) return name;
        StringBuilder sb = new StringBuilder(parts[0]);
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty()) continue;
            sb.append(Character.toUpperCase(part.charAt(0)));
            if (part.length() > 1) sb.append(part.substring(1));
        }
        return sb.toString();
    }

    private static String mapBuiltinName(String name) {
        String special = SPECIAL_BUILTINS.get(name);
        if (special != null) return special;
        return snakeToCamel(name);
    }

    // -----------------------------------------------------------------
    // Type mapping
    // -----------------------------------------------------------------

    private static final Map<String, String> TYPE_MAP = new HashMap<>();
    static {
        TYPE_MAP.put("Bigint", "bigint");
        // `BigintBig` is packages/runar-rs's num_bigint::BigInt, the wide half
        // of a pair whose narrow half (`Bigint` = i64) REFUSES what it cannot
        // represent. A different Rust runtime type, the same Script primitive:
        // reaching for it must not change one emitted byte. R-RustBigint.
        TYPE_MAP.put("BigintBig", "bigint");
        TYPE_MAP.put("Int", "bigint");
        TYPE_MAP.put("i64", "bigint");
        TYPE_MAP.put("i128", "bigint");
        TYPE_MAP.put("bigint", "bigint");
        TYPE_MAP.put("Bool", "boolean");
        TYPE_MAP.put("bool", "boolean");
        TYPE_MAP.put("boolean", "boolean");
        TYPE_MAP.put("ByteString", "ByteString");
        TYPE_MAP.put("PubKey", "PubKey");
        TYPE_MAP.put("Sig", "Sig");
        TYPE_MAP.put("Sha256", "Sha256");
        TYPE_MAP.put("Sha256Digest", "Sha256");
        TYPE_MAP.put("Ripemd160", "Ripemd160");
        TYPE_MAP.put("Addr", "Addr");
        TYPE_MAP.put("SigHashPreimage", "SigHashPreimage");
        TYPE_MAP.put("RabinSig", "RabinSig");
        TYPE_MAP.put("RabinPubKey", "RabinPubKey");
        TYPE_MAP.put("Point", "Point");
        TYPE_MAP.put("P256Point", "P256Point");
        TYPE_MAP.put("P384Point", "P384Point");
    }

    private static final Set<String> PRIMITIVE_NAMES = new HashSet<>();
    static {
        for (PrimitiveTypeName p : PrimitiveTypeName.values()) {
            PRIMITIVE_NAMES.add(p.canonical());
        }
    }

    private static String mapRustType(String name) {
        String mapped = TYPE_MAP.get(name);
        return mapped != null ? mapped : name;
    }

    private static TypeNode parseTypeName(String name) {
        String mapped = mapRustType(name);
        if (PRIMITIVE_NAMES.contains(mapped)) {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(mapped));
        }
        return new CustomType(mapped);
    }

    // -----------------------------------------------------------------
    // Tokenizer
    // -----------------------------------------------------------------

    private static boolean isHexDigit(char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
    }

    private static List<Token> tokenize(String source, String filename, List<String> lex) {
        List<Token> tokens = new ArrayList<>();
        int n = source.length();
        int pos = 0;
        int line = 1;
        int col = 0;

        while (pos < n) {
            char ch = source.charAt(pos);

            // Whitespace
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                if (ch == '\n') {
                    line++;
                    col = 0;
                } else {
                    col++;
                }
                pos++;
                continue;
            }

            // Line comments
            if (ch == '/' && pos + 1 < n && source.charAt(pos + 1) == '/') {
                while (pos < n && source.charAt(pos) != '\n') {
                    pos++;
                }
                continue;
            }

            // Block comments. F-0183: they nest, as in rustc: each `/*` opens a
            // level and each `*/` closes one, so a method commented out around
            // an inner comment stays commented out. A comment still open at
            // end of file is refused, never ended silently.
            if (ch == '/' && pos + 1 < n && source.charAt(pos + 1) == '*') {
                int openLine = line;
                int openCol = col;
                pos += 2;
                col += 2;
                int depth = 1;
                while (depth > 0 && pos < n) {
                    // N-406: a newline resets the column; it is not counted again.
                    if (source.charAt(pos) == '\n') {
                        line++;
                        col = 0;
                        pos++;
                        continue;
                    }
                    if (pos + 1 < n && source.charAt(pos) == '/' && source.charAt(pos + 1) == '*') {
                        depth++;
                        pos += 2;
                        col += 2;
                        continue;
                    }
                    if (pos + 1 < n && source.charAt(pos) == '*' && source.charAt(pos + 1) == '/') {
                        depth--;
                        pos += 2;
                        col += 2;
                        continue;
                    }
                    pos++;
                    col++;
                }
                if (depth > 0) {
                    lex.add(LexDiag.at(filename, openLine, openCol, LexDiag.UNTERMINATED_BLOCK_COMMENT));
                }
                continue;
            }

            int startLine = line;
            int startCol = col;

            // #[ attribute opener
            if (ch == '#' && pos + 1 < n && source.charAt(pos + 1) == '[') {
                tokens.add(new Token(TOK_HASH_BRACKET, "#[", startLine, startCol));
                pos += 2;
                col += 2;
                continue;
            }

            // F-0215: `++` and `--` are refused wherever they stand, then read as two signs.
            if ((ch == '+' || ch == '-') && pos + 1 < n && source.charAt(pos + 1) == ch) {
                lex.add(LexDiag.at(filename, startLine, startCol, ch == '+' ? INCREMENT_MESSAGE : DECREMENT_MESSAGE));
                tokens.add(new Token(singleCharKind(ch), String.valueOf(ch), startLine, startCol));
                tokens.add(new Token(singleCharKind(ch), String.valueOf(ch), startLine, startCol + 1));
                pos += 2;
                col += 2;
                continue;
            }

            // Two-character operators
            if (pos + 1 < n) {
                String two = source.substring(pos, pos + 2);
                int twoKind = -1;
                switch (two) {
                    case "::": twoKind = TOK_COLONCOLON; break;
                    case "->": twoKind = TOK_ARROW; break;
                    case "==": twoKind = TOK_EQEQ; break;
                    case "!=": twoKind = TOK_BANGEQ; break;
                    case "<=": twoKind = TOK_LTEQ; break;
                    case ">=": twoKind = TOK_GTEQ; break;
                    case "&&": twoKind = TOK_AMPAMP; break;
                    case "||": twoKind = TOK_PIPEPIPE; break;
                    case "+=": twoKind = TOK_PLUSEQ; break;
                    case "-=": twoKind = TOK_MINUSEQ; break;
                    case "<<": twoKind = TOK_LSHIFT; break;
                    case ">>": twoKind = TOK_RSHIFT; break;
                    case "..": twoKind = TOK_DOTDOT; break;
                    default: break;
                }
                if (twoKind >= 0) {
                    tokens.add(new Token(twoKind, two, startLine, startCol));
                    pos += 2;
                    col += 2;
                    continue;
                }
            }

            // Single-character tokens
            int singleKind = singleCharKind(ch);
            if (singleKind >= 0) {
                tokens.add(new Token(singleKind, String.valueOf(ch), startLine, startCol));
                pos++;
                col++;
                continue;
            }

            // Hex literal (lowercase x only, as the TS reference: `0X` is an
            // invalid integer)
            if (ch == '0' && pos + 1 < n && source.charAt(pos + 1) == 'x') {
                pos += 2;
                col += 2;
                int start = pos;
                while (pos < n && isHexDigit(source.charAt(pos))) {
                    pos++;
                    col++;
                }
                String val = source.substring(start, pos);
                tokens.add(new Token(TOK_HEX_STRING, val, startLine, startCol));
                continue;
            }

            // Double-quoted string -> hex bytestring
            if (ch == '"') {
                pos++;
                col++;
                int start = pos;
                while (pos < n && source.charAt(pos) != '"') {
                    // A backslash escapes the next character (as in the TS
                    // reference), so `\"` does not close the literal.
                    if (source.charAt(pos) == '\\' && pos + 1 < n) {
                        pos++;
                        col++;
                    }
                    if (source.charAt(pos) == '\n') {
                        line++;
                        col = 0;
                    } else {
                        col++;
                    }
                    pos++;
                }
                String val = source.substring(start, Math.min(pos, n));
                // F-011: Rust strings may span lines, so only end of file
                // leaves one unterminated.
                if (pos < n) {
                    pos++;
                    col++;
                } else {
                    lex.add(LexDiag.at(filename, startLine, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                }
                tokens.add(new Token(TOK_HEX_STRING, val, startLine, startCol));
                continue;
            }

            // Number (F-026): the whole glued [0-9A-Za-z_] run is one Rust
            // integer literal (a lowercase `0x` was taken above as a ByteString).
            if (ch >= '0' && ch <= '9') {
                IntLiteral.Scan sc = IntLiteral.lex("rs", source, pos, lex, filename, startLine, startCol);
                col += sc.end() - pos;
                pos = sc.end();
                Token t = new Token(TOK_NUMBER, sc.value(), startLine, startCol);
                t.raw = sc.raw();
                t.negOnly = sc.lit() != null && sc.lit().negOnly();
                tokens.add(t);
                continue;
            }

            // Identifier / keyword
            // N-407: ASCII only, as the TS reference; a non-ASCII letter is
            // refused as an unexpected character.
            if (LexDiag.isAsciiLetter(ch) || ch == '_') {
                int start = pos;
                while (pos < n) {
                    char d = source.charAt(pos);
                    if (LexDiag.isAsciiLetter(d) || (d >= '0' && d <= '9') || d == '_') {
                        pos++;
                        col++;
                    } else {
                        break;
                    }
                }
                String word = source.substring(start, pos);

                // assert!/assert_eq!
                if ((word.equals("assert") || word.equals("assert_eq")) && pos < n && source.charAt(pos) == '!') {
                    pos++;
                    col++;
                    if (word.equals("assert")) {
                        tokens.add(new Token(TOK_ASSERT_MACRO, "assert!", startLine, startCol));
                    } else {
                        tokens.add(new Token(TOK_ASSERT_EQ_MACRO, "assert_eq!", startLine, startCol));
                    }
                    continue;
                }

                // X-0052: a raw string has no escapes, so read as an ordinary string
                // `r"\"` ran on and the text of the next string became code.
                if (word.equals("r") || word.equals("br") || word.equals("cr")) {
                    int q = pos;
                    while (q < n && source.charAt(q) == '#') q++;
                    if (q < n && source.charAt(q) == '"') {
                        lex.add(LexDiag.at(filename, startLine, startCol, RAW_STRING_MESSAGE));
                    }
                }

                Integer kw = KEYWORDS.get(word);
                if (kw != null) {
                    tokens.add(new Token(kw, word, startLine, startCol));
                } else {
                    tokens.add(new Token(TOK_IDENT, word, startLine, startCol));
                }
                continue;
            }

            // N-214: an unrecognised character is refused, as the TS reference
            // does, rather than skipped: skipping compiled `a + § b` as `a + b`.
            lex.add(LexDiag.at(filename, startLine, startCol, "Unexpected character '" + ch + "'"));
            pos++;
            col++;
        }

        tokens.add(new Token(TOK_EOF, "", line, col));
        return tokens;
    }

    private static int singleCharKind(char ch) {
        switch (ch) {
            case '(': return TOK_LPAREN;
            case ')': return TOK_RPAREN;
            case '{': return TOK_LBRACE;
            case '}': return TOK_RBRACE;
            case '[': return TOK_LBRACKET;
            case ']': return TOK_RBRACKET;
            case ';': return TOK_SEMI;
            case ',': return TOK_COMMA;
            case '.': return TOK_DOT;
            case ':': return TOK_COLON;
            case '+': return TOK_PLUS;
            case '-': return TOK_MINUS;
            case '*': return TOK_STAR;
            case '/': return TOK_SLASH;
            case '%': return TOK_PERCENT;
            case '<': return TOK_LT;
            case '>': return TOK_GT;
            case '&': return TOK_AMP;
            case '|': return TOK_PIPE;
            case '^': return TOK_CARET;
            case '~': return TOK_TILDE;
            case '!': return TOK_BANG;
            case '=': return TOK_EQ;
            default: return -1;
        }
    }

    // -----------------------------------------------------------------
    // Parser state
    // -----------------------------------------------------------------

    private static final class State {
        final String filename;
        List<Token> tokens = new ArrayList<>();
        int pos = 0;
        final List<String> errors = new ArrayList<>();
        /** N-344: the declarations read as {@code let} without {@code mut} (the AST keeps no mutability). */
        final java.util.Set<VariableDeclStatement> constDecls =
            java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        /** F-017: declared (spelling, Rúnar name) pairs. */
        final IdentifierCollision.Declared idents = new IdentifierCollision.Declared();
        /** F-213 measure (A): parse nesting. */
        final SourceNesting.Counter nest = new SourceNesting.Counter();
        /**
         * The text of the attribute parsed last, for the exact comparison
         * with a known attribute and for messages: names, {@code ::} and
         * parentheses, cut off with {@code ...} at anything else. The compact text
         * skips the rest, so {@code #[readonly = false]} read as {@code #[readonly]}
         * (F-0425).
         */
        String attrText = "";

        State(String filename) {
            this.filename = filename;
        }

        Token peek() {
            if (pos < tokens.size()) return tokens.get(pos);
            return tokens.isEmpty()
                ? new Token(TOK_EOF, "", 0, 0)
                : tokens.get(tokens.size() - 1);
        }

        Token advance() {
            Token tok = peek();
            if (pos < tokens.size() - 1) pos++;
            return tok;
        }

        boolean check(int kind) {
            return peek().kind == kind;
        }

        boolean matchTok(int kind) {
            if (check(kind)) {
                advance();
                return true;
            }
            return false;
        }

        /** The name of a kind passed to {@link #expect}, for LexDiag.expected (F-0944). */
        private static String tokenText(int kind) {
            return switch (kind) {
                case TOK_COLON -> "COLON";
                case TOK_COMMA -> "COMMA";
                case TOK_DOT -> "DOT";
                case TOK_DOTDOT -> "DOTDOT";
                case TOK_EQ -> "EQ";
                case TOK_FN -> "FN";
                case TOK_GT -> "GT";
                case TOK_IDENT -> "IDENT";
                case TOK_IMPL -> "IMPL";
                case TOK_IN -> "IN";
                case TOK_LBRACE -> "LBRACE";
                case TOK_LBRACKET -> "LBRACKET";
                case TOK_LPAREN -> "LPAREN";
                case TOK_NUMBER -> "NUMBER";
                case TOK_RBRACE -> "RBRACE";
                case TOK_RBRACKET -> "RBRACKET";
                case TOK_RPAREN -> "RPAREN";
                case TOK_SEMI -> "SEMI";
                case TOK_STRUCT -> "STRUCT";
                default -> "token";
            };
        }

        Token expect(int kind) {
            Token tok = peek();
            if (tok.kind != kind) {
                errors.add(LexDiag.expected(filename, tok.line, tok.col, tokenText(kind), tok.value));
            }
            return advance();
        }

        void addError(String msg) {
            errors.add(msg);
        }

        SourceLocation loc() {
            Token tok = peek();
            return new SourceLocation(filename, tok.line, tok.col);
        }
    }

    // -----------------------------------------------------------------
    // Attribute parsing
    // -----------------------------------------------------------------

    /**
     * N-093: one field/method attribute classified as one of the two
     * directives. {@code kind} is {@code "embed_always"}, {@code "sighash"}
     * ({@code flags} = the {@code |}-joined identifier list, {@code null} when
     * malformed) or {@code "other"} ({@code content} = the compact attribute
     * text, exactly as {@link #parseAttribute} returns it).
     */
    private record DirectiveAttr(String kind, String flags, String content) {}

    /**
     * N-093: parse one attribute and classify it. {@code #[embed_always]} and
     * {@code #[sighash(FLAGS)]} (optionally {@code runar::}-qualified) are the
     * native spellings of {@code @embedAlways} / {@code @sighash}. For
     * {@code sighash}, the flags are the {@code |}-joined identifier list, or
     * {@code null} when the parentheses are missing or hold any other token.
     * Mirrors parseDirectiveAttribute in the TS reference (01-parse-rust.ts).
     */
    private static DirectiveAttr parseDirectiveAttribute(State s) {
        int start = s.pos;
        String content = parseAttribute(s);
        int end = Math.max(s.pos - 1, start + 1); // the closing `]`
        List<Token> toks = s.tokens.subList(start + 1, end); // inside `#[` ... `]`
        int i = 0;
        if (toks.size() >= 2 && toks.get(0).kind == TOK_IDENT && toks.get(0).value.equals("runar")
            && toks.get(1).kind == TOK_COLONCOLON) {
            i = 2;
        }
        String name = i < toks.size() && toks.get(i).kind == TOK_IDENT ? toks.get(i).value : "";
        List<Token> rest = toks.subList(Math.min(i + 1, toks.size()), toks.size());
        if (name.equals("embed_always") && rest.isEmpty()) {
            return new DirectiveAttr("embed_always", null, content);
        }
        if (name.equals("sighash")) {
            boolean ok = rest.size() >= 2 && rest.get(0).kind == TOK_LPAREN
                && rest.get(rest.size() - 1).kind == TOK_RPAREN;
            StringBuilder text = new StringBuilder();
            if (ok) {
                for (Token t : rest.subList(1, rest.size() - 1)) {
                    if (t.kind == TOK_IDENT) text.append(t.value);
                    else if (t.kind == TOK_PIPE) text.append('|');
                    else ok = false;
                }
            }
            return new DirectiveAttr("sighash", ok ? text.toString() : null, content);
        }
        return new DirectiveAttr("other", null, content);
    }

    private static String attributeText(List<Token> toks) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < toks.size(); i++) {
            Token t = toks.get(i);
            if (t.kind == TOK_IDENT && (i == 0 || toks.get(i - 1).kind != TOK_IDENT)) text.append(t.value);
            else if (t.kind == TOK_COLONCOLON) text.append("::");
            else if (t.kind == TOK_LPAREN) text.append('(');
            else if (t.kind == TOK_RPAREN) text.append(')');
            else return text.append(text.isEmpty() ? "..." : " ...").toString();
        }
        return text.toString();
    }

    /** Parse {@code #[...]}. The {@code #[} token is the current peek. */
    private static String parseAttribute(State s) {
        s.advance(); // consume #[
        int start = s.pos;
        StringBuilder attr = new StringBuilder();
        int depth = 1;
        while (depth > 0 && !s.check(TOK_EOF)) {
            Token tok = s.peek();
            if (tok.kind == TOK_LBRACKET) {
                depth++;
                s.advance();
            } else if (tok.kind == TOK_RBRACKET) {
                depth--;
                if (depth == 0) {
                    s.advance();
                    break;
                }
                s.advance();
            } else if (tok.kind == TOK_IDENT) {
                attr.append(tok.value);
                s.advance();
            } else if (tok.kind == TOK_COLONCOLON) {
                attr.append("::");
                s.advance();
            } else if (tok.kind == TOK_LPAREN) {
                attr.append('(');
                s.advance();
            } else if (tok.kind == TOK_RPAREN) {
                attr.append(')');
                s.advance();
            } else {
                s.advance();
            }
        }
        s.attrText = attributeText(s.tokens.subList(start, Math.max(start, s.pos - 1)));
        return attr.toString();
    }

    // -----------------------------------------------------------------
    // Type parsing
    // -----------------------------------------------------------------

    private static TypeNode parseRustType(State s) {
        Token tok = s.peek();

        // Fixed-size array: `[T; N]`. Recurses on the element, so the nested
        // `[[Bigint; 2]; 2]` surface produces the same
        // FixedArrayType(FixedArrayType(...)) shape the TS / Rust / Ruby tiers
        // build.
        if (tok.kind == TOK_LBRACKET) {
            s.advance();
            TypeNode element = s.nest.nested(() -> parseRustType(s));
            s.expect(TOK_SEMI);
            Token lengthTok = s.expect(TOK_NUMBER);
            int length;
            try {
                length = Integer.parseInt(lengthTok.value);
            } catch (NumberFormatException nfe) {
                length = 0;
                s.addError("line " + lengthTok.line + ": array length must be integer");
            }
            s.expect(TOK_RBRACKET);
            return new FixedArrayType(element, length);
        }

        if (tok.kind == TOK_IDENT) {
            String name = tok.value;
            s.advance();
            String unsigned = LexDiag.unsignedType(name);
            if (unsigned != null) {
                s.addError(LexDiag.at(s.filename, tok.line, tok.col, unsigned));
                return new PrimitiveType(PrimitiveTypeName.BIGINT);
            }

            // FixedArray<T, N>
            if (name.equals("FixedArray") && s.check(TOK_LT)) {
                s.advance(); // <
                TypeNode element = s.nest.nested(() -> parseRustType(s));
                s.expect(TOK_COMMA);
                Token sizeTok = s.expect(TOK_NUMBER);
                int size;
                try {
                    size = Integer.parseInt(sizeTok.value);
                } catch (NumberFormatException nfe) {
                    size = 0;
                    s.addError("line " + sizeTok.line + ": FixedArray size must be integer");
                }
                s.expect(TOK_GT);
                return new FixedArrayType(element, size);
            }

            // F-0723: no other type takes arguments. Skip them after the error.
            if (s.check(TOK_LT)) {
                s.addError("type '" + name + "' takes no type arguments");
                s.advance();
                int depth = 1;
                while (depth > 0 && !s.check(TOK_EOF)) {
                    if (s.check(TOK_LT)) {
                        depth++;
                    } else if (s.check(TOK_GT)) {
                        depth--;
                        if (depth == 0) {
                            s.advance();
                            break;
                        }
                    }
                    s.advance();
                }
            }
            return parseTypeName(name);
        }

        s.advance();
        return new CustomType("unknown");
    }

    // -----------------------------------------------------------------
    // Top-level / contract parsing
    // -----------------------------------------------------------------

    private static ContractNode parseContract(State s) {
        // Skip use declarations
        while (s.check(TOK_USE)) {
            while (!s.check(TOK_SEMI) && !s.check(TOK_EOF)) {
                s.advance();
            }
            if (s.check(TOK_SEMI)) s.advance();
        }

        List<PropertyNode> properties = new ArrayList<>();
        String contractName = "";
        ParentClass parentClass = ParentClass.SMART_CONTRACT;
        List<MethodNode> methods = new ArrayList<>();
        // N-490: the synthesized constructor is anchored at the contract's
        // `struct` keyword, not a fake 1:0.
        SourceLocation ctorLoc = new SourceLocation(s.filename, 1, 0);
        // D10: where a `tx_preimage` field was declared, if one was.
        SourceLocation txPreimageLoc = null;
        // X-0052: the type each impl block names, checked once the contract is known.
        List<Token> implTypes = new ArrayList<>();
        int depth = 0; // open brackets of the items being skipped
        boolean outsideFunction = false;

        while (!s.check(TOK_EOF)) {
            if (s.check(TOK_HASH_BRACKET)) {
                String attr = parseAttribute(s);

                if (s.attrText.equals("runar::contract")
                    || s.attrText.equals("runar::stateful_contract")
                    || s.attrText.equals("runar::unsafe_contract")) {
                    // X-0052: exactly one contract struct, at the top level.
                    if (!contractName.isEmpty()) {
                        s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), SECOND_CONTRACT_MESSAGE));
                    }
                    if (depth != 0) {
                        s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), NESTED_CONTRACT_MESSAGE));
                    }
                    if (attr.equals("runar::stateful_contract")) {
                        parentClass = ParentClass.STATEFUL_SMART_CONTRACT;
                    } else if (attr.equals("runar::unsafe_contract")) {
                        parentClass = ParentClass.UNSAFE_SMART_CONTRACT;
                    }

                    // Parse struct
                    if (s.check(TOK_PUB)) s.advance();
                    ctorLoc = s.loc();
                    s.expect(TOK_STRUCT);

                    Token nameTok = s.peek();
                    if (nameTok.kind == TOK_IDENT) {
                        contractName = nameTok.value;
                        s.advance();
                    }

                    s.expect(TOK_LBRACE);

                    while (!s.check(TOK_RBRACE) && !s.check(TOK_EOF)) {
                        // Field attributes, any number and order: #[readonly],
                        // and N-093's #[embed_always] (the native spelling of
                        // `@embedAlways`). A #[sighash(...)] here annotates
                        // nothing and is refused.
                        boolean readonly = false;
                        boolean embedAlways = false;
                        while (s.check(TOK_HASH_BRACKET)) {
                            DirectiveAttr fieldAttr = parseDirectiveAttribute(s);
                            if (fieldAttr.kind().equals("embed_always")) {
                                embedAlways = true;
                            } else if (fieldAttr.kind().equals("sighash")) {
                                s.addError(SighashDirective.lostDirectiveMessage("@sighash"));
                            } else if (s.attrText.equals("readonly")) {
                                readonly = true;
                            } else if (isCfgAttr(fieldAttr.content())) {
                                s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), UNSUPPORTED_CFG_MESSAGE));
                            } else {
                                s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(),
                                    unsupportedFieldAttribute(s.attrText)));
                            }
                        }

                        if (s.check(TOK_PUB)) s.advance();

                        SourceLocation fieldLoc = s.loc();
                        Token fieldTok = s.peek();
                        if (fieldTok.kind == TOK_IDENT) {
                            String fieldName = fieldTok.value;
                            s.advance();
                            s.expect(TOK_COLON);
                            TypeNode fieldType = parseRustType(s);
                            s.matchTok(TOK_COMMA);

                            String camelName = s.idents.declare(fieldName, snakeToCamel(fieldName));
                            // Skip txPreimage — implicit stateful param. D10:
                            // remember where it was declared; a contract that
                            // resolves to stateless is refused below.
                            if (camelName.equals("txPreimage")) {
                                txPreimageLoc = fieldLoc;
                            }
                            if (!camelName.equals("txPreimage")) {
                                properties.add(new PropertyNode(
                                    camelName,
                                    fieldType,
                                    readonly,
                                    null,
                                    fieldLoc,
                                    null,
                                    embedAlways
                                ));
                            }
                        } else {
                            s.advance();
                        }
                    }

                    s.expect(TOK_RBRACE);
                } else if (attr.startsWith("runar::methods")) {
                    // #[runar::methods] is no longer supported — bare `impl`
                    // blocks are discovered directly. Emit a migration
                    // diagnostic; the `impl` branch below still parses the block.
                    s.addError("#[runar::methods] is no longer supported — write a bare 'impl ContractName { ... }' block instead");
                } else if (attr.equals("cfg(test)")) {
                    // X-0052: conditional compilation decides what is in the contract.
                    skipTestOnlyItem(s);
                } else if (isCfgAttr(attr) && depth == 0) {
                    s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), UNSUPPORTED_CFG_MESSAGE));
                } else {
                    // Unknown attribute — discard
                }
            } else if (s.check(TOK_IMPL)) {
                if (depth != 0) {
                    s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), NESTED_IMPL_MESSAGE));
                    s.advance();
                    continue;
                }
                if (s.pos + 1 < s.tokens.size() && s.tokens.get(s.pos + 1).kind == TOK_IDENT) {
                    implTypes.add(s.tokens.get(s.pos + 1));
                }
                methods.addAll(parseImplBlock(s));
            } else {
                if (s.check(TOK_LPAREN) || s.check(TOK_LBRACKET) || s.check(TOK_LBRACE)) depth++;
                else if (s.check(TOK_RPAREN) || s.check(TOK_RBRACKET) || s.check(TOK_RBRACE)) {
                    if (depth == 0) s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), LexDiag.OUTSIDE_CONTRACT));
                    else depth--;
                } else if (s.check(TOK_FN) || (s.check(TOK_SELF) && !outsideFunction)) {
                    // F-0424: a method here is lost. `self` catches one whose `fn` is misspelled.
                    outsideFunction = true;
                    s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), LexDiag.RUST_OUTSIDE_FUNCTION));
                }
                s.advance();
            }
        }

        // Promote to stateful if any property is mutable.
        boolean anyMutable = false;
        for (PropertyNode p : properties) {
            if (!p.readonly()) {
                anyMutable = true;
                break;
            }
        }
        if (anyMutable && parentClass != ParentClass.UNSAFE_SMART_CONTRACT) {
            parentClass = ParentClass.STATEFUL_SMART_CONTRACT;
        }

        // D10: tx_preimage is the implicit preimage of a STATEFUL contract,
        // checked at every public method's entry. A contract that resolves to
        // stateless never checks it.
        if (txPreimageLoc != null && parentClass != ParentClass.STATEFUL_SMART_CONTRACT) {
            s.addError(LexDiag.at(s.filename, txPreimageLoc.line(), txPreimageLoc.column(),
                STATELESS_TX_PREIMAGE_MESSAGE));
        }

        if (contractName.isEmpty()) {
            s.addError("no Rúnar contract struct found in Rust source");
            SourceLocation loc = new SourceLocation(s.filename, 1, 0);
            return new ContractNode(
                "",
                parentClass,
                properties,
                new MethodNode("constructor", List.of(), List.of(), Visibility.PUBLIC, loc),
                methods,
                s.filename
            );
        }

        for (Token t : implTypes) {
            if (!t.value.equals(contractName)) {
                s.addError(LexDiag.at(s.filename, t.line, t.col,
                    "impl block for '" + t.value + "' is not allowed in a contract file: only the contract struct '"
                        + contractName + "' may have impl blocks; move it to another file"));
            }
        }

        // Extract init() method as inline property initializers.
        List<MethodNode> finalMethods = new ArrayList<>(methods.size());
        Map<String, Expression> initOverrides = new HashMap<>();
        for (MethodNode m : methods) {
            if (m.name().equals("init") && m.params().isEmpty()) {
                // N-093: init() is not a spending entry point, so a #[sighash]
                // on it would be dropped with the method.
                if (m.sighashType() != null) {
                    s.addError(SighashDirective.lostDirectiveMessage("@sighash"));
                }
                for (Statement stmt : m.body()) {
                    if (stmt instanceof AssignmentStatement as
                        && as.target() instanceof PropertyAccessExpr pa
                        && properties.stream().anyMatch(p -> p.name().equals(pa.property()))) {
                        initOverrides.put(pa.property(), as.value());
                    } else {
                        s.addError(LexDiag.at(stmt.sourceLocation().file(), stmt.sourceLocation().line(), stmt.sourceLocation().column(),
                            ConstructorWrites.INIT_STATEMENT_MESSAGE));
                    }
                }
            } else {
                finalMethods.add(m);
            }
        }

        if (!initOverrides.isEmpty()) {
            List<PropertyNode> updated = new ArrayList<>(properties.size());
            for (PropertyNode p : properties) {
                Expression init = initOverrides.get(p.name());
                if (init != null) {
                    updated.add(new PropertyNode(
                        p.name(), p.type(), p.readonly(), init,
                        p.sourceLocation(), p.syntheticArrayChain(), p.embedAlways()
                    ));
                } else {
                    updated.add(p);
                }
            }
            properties = updated;
        }
        methods = finalMethods;

        // Build auto-generated constructor (only properties without initializers).
        List<PropertyNode> uninit = new ArrayList<>();
        for (PropertyNode p : properties) {
            if (p.initializer() == null) uninit.add(p);
        }

        List<Expression> superArgs = new ArrayList<>(uninit.size());
        for (PropertyNode p : uninit) {
            superArgs.add(new Identifier(p.name()));
        }
        List<Statement> ctorBody = new ArrayList<>();
        ctorBody.add(new ExpressionStatement(
            new CallExpr(new Identifier("super"), superArgs),
            ctorLoc
        ));
        for (PropertyNode p : uninit) {
            ctorBody.add(new AssignmentStatement(
                new PropertyAccessExpr(p.name()),
                new Identifier(p.name()),
                ctorLoc
            ));
        }
        List<ParamNode> ctorParams = new ArrayList<>(uninit.size());
        for (PropertyNode p : uninit) {
            ctorParams.add(new ParamNode(p.name(), p.type()));
        }
        MethodNode constructor = new MethodNode(
            "constructor", ctorParams, ctorBody, Visibility.PUBLIC, ctorLoc
        );

        return new ContractNode(
            contractName, parentClass, properties, constructor, methods, s.filename
        );
    }

    // -----------------------------------------------------------------
    // Impl block parsing
    // -----------------------------------------------------------------

    // X-0052: which impl blocks may hold contract methods. Same sentences in
    // all seven tiers.
    private static final String NESTED_IMPL_MESSAGE =
        "impl block inside another item (module, function or macro): a contract's impl blocks must be at the top level of the file";
    private static final String SECOND_CONTRACT_MESSAGE =
        "more than one contract struct in the file: a contract file holds exactly one contract struct";
    private static final String NESTED_CONTRACT_MESSAGE =
        "contract struct inside another item (module, function or macro): the contract struct must be at the top level of the file";
    // F-0425: an attribute the parser does not know is refused, not dropped. A
    // misspelled #[readonly] made the field mutable state, and with it the
    // contract a stateful one; a misspelled #[sighash(...)] lost the sighash type.
    private static String unsupportedFieldAttribute(String attr) {
        return "unsupported attribute #[" + attr + "] on a contract field (expected readonly or embed_always)";
    }

    private static String unsupportedMethodAttribute(String attr) {
        return "unsupported attribute #[" + attr + "] on a contract method (expected sighash)";
    }

    private static final String UNSUPPORTED_CFG_MESSAGE =
        "conditional compilation (cfg, cfg_attr) is not supported here: only #[cfg(test)] is, and the item under it is not part of the contract";
    /** F-0215: every tier's .runar.rs parser emits these verbatim. */
    private static final String INCREMENT_MESSAGE =
        "'++' is not supported in .runar.rs source; write x += 1 to increment";
    private static final String DECREMENT_MESSAGE =
        "'--' is not supported in .runar.rs source; write x -= 1 to decrement, or -(-x) to negate twice";
    private static final String RAW_STRING_MESSAGE =
        "raw string literals (r\"...\", br\"...\", cr\"...) are not supported: write an ordinary string";

    /** Whether the attribute compiles its item conditionally. */
    private static boolean isCfgAttr(String attr) {
        return attr.startsWith("cfg(") || attr.startsWith("cfg_attr(");
    }

    /**
     * X-0052: skip the item under {@code #[cfg(test)]}. rustc leaves it out of
     * the contract, so its impl blocks and functions are not contract methods.
     * {@code const}, {@code static}, {@code use} and {@code type} items end at
     * their {@code ;}: a closing brace at depth 0 can close a block operand. Any
     * other item also ends at the closing brace of its body.
     */
    private static void skipTestOnlyItem(State s) {
        SourceLocation loc = s.loc();
        int depth = 0;
        String item = "unknown"; // then "const", "semi" or "block"
        while (!s.check(TOK_EOF)) {
            int kind = s.peek().kind;
            String value = s.peek().value;
            if (depth == 0 && item.equals("const")) {
                item = List.of("fn", "unsafe", "async", "extern").contains(value) ? "block" : "semi";
            } else if (depth == 0 && item.equals("unknown")
                && kind != TOK_HASH_BRACKET && kind != TOK_LPAREN && kind != TOK_PUB) {
                item = value.equals("const") ? "const"
                    : List.of("static", "use", "type").contains(value) ? "semi" : "block";
            }
            if (kind == TOK_LPAREN || kind == TOK_LBRACKET || kind == TOK_HASH_BRACKET || kind == TOK_LBRACE) {
                depth++;
            } else if (kind == TOK_RPAREN || kind == TOK_RBRACKET || kind == TOK_RBRACE) {
                if (depth == 0) return; // the enclosing block ends
                depth--;
            }
            s.advance();
            if (depth == 0 && (kind == TOK_SEMI || (kind == TOK_RBRACE && !item.equals("semi")))) return;
        }
        s.addError(LexDiag.at(s.filename, loc.line(), loc.column(), "unterminated #[cfg(test)] item"));
    }

    /**
     * Parses a bare {@code impl ContractName { ... }} block and returns its
     * methods. The caller checks the type name (X-0052). {@code pub fn} marks a public spending entry point; bare
     * {@code fn} is a private helper.
     */
    private static List<MethodNode> parseImplBlock(State s) {
        List<MethodNode> methods = new ArrayList<>();
        s.expect(TOK_IMPL);
        // Skip the type name.
        if (s.peek().kind == TOK_IDENT) s.advance();
        s.expect(TOK_LBRACE);

        while (!s.check(TOK_RBRACE) && !s.check(TOK_EOF)) {
            // #[public] is no longer supported — `pub fn` marks public methods.
            // N-093: #[sighash(FLAGS)] is the native spelling of `@sighash`;
            // #[embed_always] on a method annotates nothing and is refused.
            List<String> sighashSpecs = new ArrayList<>();
            List<String> unknown = new ArrayList<>();
            boolean testOnly = false;
            while (s.check(TOK_HASH_BRACKET)) {
                DirectiveAttr methodAttr = parseDirectiveAttribute(s);
                if (methodAttr.kind().equals("sighash")) {
                    sighashSpecs.add(methodAttr.flags());
                } else if (methodAttr.kind().equals("embed_always")) {
                    s.addError(SighashDirective.lostDirectiveMessage("@embedAlways"));
                } else if (s.attrText.equals("public")) {
                    s.addError("#[public] is no longer supported — use 'pub fn' for public methods");
                } else if (methodAttr.content().equals("cfg(test)")) {
                    testOnly = true;
                } else if (isCfgAttr(methodAttr.content())) {
                    s.addError(LexDiag.at(s.filename, s.loc().line(), s.loc().column(), UNSUPPORTED_CFG_MESSAGE));
                } else {
                    unknown.add(LexDiag.at(s.filename, s.loc().line(), s.loc().column(),
                        unsupportedMethodAttribute(s.attrText)));
                }
            }
            if (testOnly) {
                skipTestOnlyItem(s);
                continue;
            }
            unknown.forEach(s::addError);

            Visibility visibility = Visibility.PRIVATE;
            if (s.check(TOK_PUB)) {
                s.advance();
                visibility = Visibility.PUBLIC;
            }
            if (!s.check(TOK_FN)) {
                for (int k = 0; k < sighashSpecs.size(); k++) {
                    s.addError(SighashDirective.lostDirectiveMessage("@sighash"));
                }
                sighashSpecs.clear();
            }
            MethodNode method = parseFunction(s, visibility);
            SighashDirective.Result sighash = SighashDirective.resolveNativeSighash(
                method.name(), visibility == Visibility.PUBLIC, sighashSpecs);
            if (sighash != null && sighash.isError()) {
                s.addError(sighash.error());
            } else if (sighash != null) {
                method = new MethodNode(method.name(), method.params(), method.body(), method.visibility(),
                    method.sourceLocation(), sighash.value(), method.bindingVariant(), method.returnType());
            }
            methods.add(method);
        }

        s.expect(TOK_RBRACE);
        return methods;
    }

    // -----------------------------------------------------------------
    // Function parsing
    // -----------------------------------------------------------------

    private static MethodNode parseFunction(State s, Visibility visibility) {
        SourceLocation funcLoc = s.loc();
        s.expect(TOK_FN);

        String rawName = "unknown";
        if (s.peek().kind == TOK_IDENT) {
            rawName = s.peek().value;
            s.advance();
        } else {
            // Any other token, `self` included, used to be skipped and the
            // method named `unknown`.
            s.expect(TOK_IDENT);
        }
        String name = s.idents.declare(rawName, snakeToCamel(rawName));

        s.expect(TOK_LPAREN);
        List<ParamNode> params = new ArrayList<>();
        boolean hasSelf = false;

        while (!s.check(TOK_RPAREN) && !s.check(TOK_EOF)) {
            // &self / &mut self
            if (s.check(TOK_AMP)) {
                s.advance();
                if (s.check(TOK_MUT)) s.advance();
                if (s.check(TOK_SELF)) {
                    hasSelf = true;
                    s.advance();
                    s.matchTok(TOK_COMMA);
                    continue;
                }
            }
            if (s.check(TOK_SELF)) {
                hasSelf = true;
                s.advance();
                s.matchTok(TOK_COMMA);
                continue;
            }

            Token paramTok = s.peek();
            if (paramTok.kind == TOK_IDENT) {
                String paramName = paramTok.value;
                s.advance();
                s.expect(TOK_COLON);
                if (s.check(TOK_AMP)) {
                    s.advance();
                    if (s.check(TOK_MUT)) s.advance();
                }
                TypeNode paramType = parseRustType(s);
                params.add(new ParamNode(s.idents.declare(paramName, snakeToCamel(paramName)), paramType));
            } else {
                s.advance();
            }
            if (!s.check(TOK_RPAREN)) s.expect(TOK_COMMA);
        }

        s.expect(TOK_RPAREN);

        // N-050: a `pub fn` without a self receiver is an associated (static)
        // function, not a contract method. A private one stays a helper (R9).
        if (visibility == Visibility.PUBLIC && !hasSelf) {
            s.addError(LexDiag.staticMethod(rawName));
        }

        boolean hasReturnType = false;
        TypeNode declaredReturn = null;
        if (s.check(TOK_ARROW)) {
            hasReturnType = true;
            s.advance();
            // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
            TypeNode returnType = parseRustType(s);
            String unknownReturn = LexDiag.unknownReturnType(returnType, rawName, visibility == Visibility.PUBLIC);
            if (unknownReturn != null) s.addError(unknownReturn);
            declaredReturn = MethodNode.declaredReturnType(returnType);
        }

        s.expect(TOK_LBRACE);
        List<Statement> body = new ArrayList<>();
        while (!s.check(TOK_RBRACE) && !s.check(TOK_EOF)) {
            Statement stmt = parseStatement(s);
            if (stmt != null) body.add(stmt);
        }
        s.expect(TOK_RBRACE);

        // Rust implicit return: convert last ExpressionStatement to ReturnStatement
        // (N-511: also through the arms of a trailing if/else).
        if (hasReturnType) body = TailReturn.promote(body, true);

        return new MethodNode(name, params, body, visibility, funcLoc, null, null, declaredReturn);
    }

    // -----------------------------------------------------------------
    // Statement parsing
    // -----------------------------------------------------------------

    private static Statement parseStatement(State s) {
        return s.nest.nested(() -> parseStatementInner(s));
    }

    private static Statement parseStatementInner(State s) {
        SourceLocation stmtLoc = s.loc();

        // assert!(expr)
        if (s.check(TOK_ASSERT_MACRO)) {
            s.advance();
            s.expect(TOK_LPAREN);
            Expression expr = parseExpression(s);
            s.expect(TOK_RPAREN);
            s.matchTok(TOK_SEMI);
            return new ExpressionStatement(
                new CallExpr(new Identifier("assert"), List.of(expr)),
                stmtLoc
            );
        }

        // assert_eq!(a, b) -> assert(a === b)
        if (s.check(TOK_ASSERT_EQ_MACRO)) {
            s.advance();
            s.expect(TOK_LPAREN);
            Expression left = parseExpression(s);
            s.expect(TOK_COMMA);
            Expression right = parseExpression(s);
            s.expect(TOK_RPAREN);
            s.matchTok(TOK_SEMI);
            return new ExpressionStatement(
                new CallExpr(new Identifier("assert"),
                    List.of(new BinaryExpr(Expression.BinaryOp.EQ, left, right))),
                stmtLoc
            );
        }

        // let [mut] name [: type] = expr;
        if (s.check(TOK_LET)) {
            s.advance();
            // The Rúnar AST has no mutability slot on VariableDeclStatement, so a
            // `let` without `mut` is remembered by identity in constDecls (N-344).
            boolean isMut = s.matchTok(TOK_MUT);

            String varName = "unknown";
            if (s.peek().kind == TOK_IDENT) {
                varName = s.idents.declare(s.peek().value, snakeToCamel(s.peek().value));
                s.advance();
            } else {
                // F-0466: any other token, `self` included, used to be skipped
                // and the local named `unknown`.
                s.expect(TOK_IDENT);
            }

            TypeNode varType = null;
            if (s.check(TOK_COLON)) {
                s.advance();
                if (s.check(TOK_AMP)) s.advance();
                if (s.check(TOK_MUT)) s.advance();
                varType = parseRustType(s);
            }

            s.expect(TOK_EQ);
            Expression init = parseExpression(s);
            s.matchTok(TOK_SEMI);
            VariableDeclStatement decl = new VariableDeclStatement(varName, varType, init, stmtLoc);
            if (!isMut) s.constDecls.add(decl);
            return decl;
        }

        // if
        if (s.check(TOK_IF)) {
            s.advance();
            Expression cond = parseExpression(s);
            s.expect(TOK_LBRACE);
            List<Statement> thenBlock = new ArrayList<>();
            while (!s.check(TOK_RBRACE) && !s.check(TOK_EOF)) {
                Statement stmt = parseStatement(s);
                if (stmt != null) thenBlock.add(stmt);
            }
            s.expect(TOK_RBRACE);

            List<Statement> elseBlock = null;
            if (s.check(TOK_ELSE)) {
                s.advance();
                if (s.check(TOK_IF)) {
                    Statement nested = parseStatement(s);
                    elseBlock = new ArrayList<>();
                    if (nested != null) elseBlock.add(nested);
                } else {
                    s.expect(TOK_LBRACE);
                    elseBlock = new ArrayList<>();
                    while (!s.check(TOK_RBRACE) && !s.check(TOK_EOF)) {
                        Statement stmt = parseStatement(s);
                        if (stmt != null) elseBlock.add(stmt);
                    }
                    s.expect(TOK_RBRACE);
                }
            }
            return new IfStatement(cond, thenBlock, elseBlock, stmtLoc);
        }

        // for var in start..end { ... }
        if (s.check(TOK_FOR)) {
            s.advance();
            String varName = "i";
            if (s.peek().kind == TOK_IDENT) {
                varName = s.idents.declare(s.peek().value, snakeToCamel(s.peek().value));
                s.advance();
            }

            s.expect(TOK_IN);
            // Two loop headers, both of them real Rust that iterates exactly
            // these values:
            //
            //   for i in a..b         -> a, a+1, … b-1  (ascending)
            //   for i in (a..b).rev() -> b-1, b-2, … a  (DESCENDING)
            //
            // `.rev()` is what lets the Rust surface spell a countdown. A Rust
            // range only ever ascends — `(5..2)` is empty — so `step = -1` was
            // unreachable from this surface and no fixture could exercise it
            // across all nine. `Iterator::rev` reverses the half-open range:
            // the descending loop starts at `b - 1` and ends at `a` INCLUSIVE,
            // which is why the guard below is `>=` against `a`.
            boolean hasParen = s.check(TOK_LPAREN);
            if (hasParen) s.advance();

            Expression rangeStart = parseExpression(s);
            s.expect(TOK_DOTDOT);
            Expression rangeEnd = parseExpression(s);

            boolean descending = false;
            if (hasParen) {
                s.expect(TOK_RPAREN);
                s.expect(TOK_DOT);
                Token methodTok = s.advance();
                if (!"rev".equals(methodTok.value)) {
                    s.errors.add("unsupported range method '." + methodTok.value
                        + "()' in for loop — only '.rev()' is supported");
                }
                s.expect(TOK_LPAREN);
                s.expect(TOK_RPAREN);
                descending = true;
            }

            // `(a..b).rev()` starts at `b - 1`. The unrolled loop model needs
            // that start as a compile-time literal — it synthesizes iteration
            // k as `start + k*step` — so fold the subtraction here when `b` is
            // one, and otherwise hand the un-foldable expression straight
            // through so ANF lowering raises its own "Cannot determine loop
            // start" diagnostic rather than this parser inventing a second
            // wording for the same rule.
            Expression startExpr;
            Expression endExpr;
            if (descending) {
                BigInteger upper = literalIntValue(rangeEnd);
                startExpr = upper == null
                    ? rangeEnd
                    : new BigIntLiteral(upper.subtract(BigInteger.ONE));
                endExpr = rangeStart;
            } else {
                startExpr = rangeStart;
                endExpr = rangeEnd;
            }

            s.expect(TOK_LBRACE);
            List<Statement> loopBody = new ArrayList<>();
            while (!s.check(TOK_RBRACE) && !s.check(TOK_EOF)) {
                Statement stmt = parseStatement(s);
                if (stmt != null) loopBody.add(stmt);
            }
            s.expect(TOK_RBRACE);

            VariableDeclStatement initStmt = new VariableDeclStatement(
                varName,
                new PrimitiveType(PrimitiveTypeName.BIGINT),
                startExpr,
                stmtLoc
            );
            Expression loopCondition = new BinaryExpr(
                descending ? Expression.BinaryOp.GE : Expression.BinaryOp.LT,
                new Identifier(varName),
                endExpr
            );
            ExpressionStatement update = new ExpressionStatement(
                descending
                    ? new DecrementExpr(new Identifier(varName), false)
                    : new IncrementExpr(new Identifier(varName), false),
                stmtLoc
            );

            return new ForStatement(initStmt, loopCondition, update, loopBody, stmtLoc);
        }

        // return [value];
        if (s.check(TOK_RETURN)) {
            s.advance();
            Expression value = null;
            if (!s.check(TOK_SEMI) && !s.check(TOK_RBRACE)) {
                value = parseExpression(s);
            }
            s.matchTok(TOK_SEMI);
            return new ReturnStatement(value, stmtLoc);
        }

        // Expression / assignment statement
        Expression expr = parseExpression(s);

        if (s.check(TOK_EQ)) {
            s.advance();
            Expression value = parseExpression(s);
            s.matchTok(TOK_SEMI);
            Expression target = convertSelfAccess(expr);
            return new AssignmentStatement(target, value, stmtLoc);
        }

        if (s.check(TOK_PLUSEQ)) {
            s.advance();
            Expression rhs = parseExpression(s);
            s.matchTok(TOK_SEMI);
            Expression target = convertSelfAccess(expr);
            return new AssignmentStatement(
                target,
                new BinaryExpr(Expression.BinaryOp.ADD, target, rhs),
                stmtLoc
            );
        }

        if (s.check(TOK_MINUSEQ)) {
            s.advance();
            Expression rhs = parseExpression(s);
            s.matchTok(TOK_SEMI);
            Expression target = convertSelfAccess(expr);
            return new AssignmentStatement(
                target,
                new BinaryExpr(Expression.BinaryOp.SUB, target, rhs),
                stmtLoc
            );
        }

        s.matchTok(TOK_SEMI);
        return new ExpressionStatement(expr, stmtLoc);
    }

    private static Expression convertSelfAccess(Expression expr) {
        if (expr instanceof MemberExpr m
            && m.object() instanceof Identifier id
            && id.name().equals("self")) {
            return new PropertyAccessExpr(snakeToCamel(m.property()));
        }
        return expr;
    }

    // -----------------------------------------------------------------
    // Expression parsing (precedence climbing)
    // -----------------------------------------------------------------

    private static Expression parseExpression(State s) {
        return s.nest.nested(() -> parseOr(s));
    }

    private static Expression parseOr(State s) {
        SourceLocation start = s.loc();
        Expression left = parseAnd(s);
        while (s.matchTok(TOK_PIPEPIPE)) {
            Expression right = parseAnd(s);
            left = new BinaryExpr(Expression.BinaryOp.OR, left, right, start);
        }
        return left;
    }

    private static Expression parseAnd(State s) {
        SourceLocation start = s.loc();
        Expression left = parseBitOr(s);
        while (s.matchTok(TOK_AMPAMP)) {
            Expression right = parseBitOr(s);
            left = new BinaryExpr(Expression.BinaryOp.AND, left, right, start);
        }
        return left;
    }

    private static Expression parseBitOr(State s) {
        SourceLocation start = s.loc();
        Expression left = parseBitXor(s);
        while (s.matchTok(TOK_PIPE)) {
            Expression right = parseBitXor(s);
            left = new BinaryExpr(Expression.BinaryOp.BIT_OR, left, right, start);
        }
        return left;
    }

    private static Expression parseBitXor(State s) {
        SourceLocation start = s.loc();
        Expression left = parseBitAnd(s);
        while (s.matchTok(TOK_CARET)) {
            Expression right = parseBitAnd(s);
            left = new BinaryExpr(Expression.BinaryOp.BIT_XOR, left, right, start);
        }
        return left;
    }

    private static Expression parseBitAnd(State s) {
        SourceLocation start = s.loc();
        Expression left = parseEquality(s);
        while (s.matchTok(TOK_AMP)) {
            Expression right = parseEquality(s);
            left = new BinaryExpr(Expression.BinaryOp.BIT_AND, left, right, start);
        }
        return left;
    }

    private static Expression parseEquality(State s) {
        SourceLocation start = s.loc();
        Expression left = parseComparison(s);
        while (true) {
            if (s.matchTok(TOK_EQEQ)) {
                Expression right = parseComparison(s);
                left = new BinaryExpr(Expression.BinaryOp.EQ, left, right, start);
            } else if (s.matchTok(TOK_BANGEQ)) {
                Expression right = parseComparison(s);
                left = new BinaryExpr(Expression.BinaryOp.NEQ, left, right, start);
            } else {
                break;
            }
        }
        return left;
    }

    private static Expression parseComparison(State s) {
        SourceLocation start = s.loc();
        Expression left = parseShift(s);
        while (true) {
            if (s.matchTok(TOK_LT)) {
                Expression right = parseShift(s);
                left = new BinaryExpr(Expression.BinaryOp.LT, left, right, start);
            } else if (s.matchTok(TOK_LTEQ)) {
                Expression right = parseShift(s);
                left = new BinaryExpr(Expression.BinaryOp.LE, left, right, start);
            } else if (s.matchTok(TOK_GT)) {
                Expression right = parseShift(s);
                left = new BinaryExpr(Expression.BinaryOp.GT, left, right, start);
            } else if (s.matchTok(TOK_GTEQ)) {
                Expression right = parseShift(s);
                left = new BinaryExpr(Expression.BinaryOp.GE, left, right, start);
            } else {
                break;
            }
        }
        return left;
    }

    private static Expression parseShift(State s) {
        SourceLocation start = s.loc();
        Expression left = parseAddSub(s);
        while (true) {
            if (s.matchTok(TOK_LSHIFT)) {
                Expression right = parseAddSub(s);
                left = new BinaryExpr(Expression.BinaryOp.SHL, left, right, start);
            } else if (s.matchTok(TOK_RSHIFT)) {
                Expression right = parseAddSub(s);
                left = new BinaryExpr(Expression.BinaryOp.SHR, left, right, start);
            } else {
                break;
            }
        }
        return left;
    }

    private static Expression parseAddSub(State s) {
        SourceLocation start = s.loc();
        Expression left = parseMulDiv(s);
        while (true) {
            if (s.matchTok(TOK_PLUS)) {
                Expression right = parseMulDiv(s);
                left = new BinaryExpr(Expression.BinaryOp.ADD, left, right, start);
            } else if (s.matchTok(TOK_MINUS)) {
                Expression right = parseMulDiv(s);
                left = new BinaryExpr(Expression.BinaryOp.SUB, left, right, start);
            } else {
                break;
            }
        }
        return left;
    }

    private static Expression parseMulDiv(State s) {
        SourceLocation start = s.loc();
        Expression left = parseUnary(s);
        while (true) {
            if (s.matchTok(TOK_STAR)) {
                Expression right = parseUnary(s);
                left = new BinaryExpr(Expression.BinaryOp.MUL, left, right, start);
            } else if (s.matchTok(TOK_SLASH)) {
                Expression right = parseUnary(s);
                left = new BinaryExpr(Expression.BinaryOp.DIV, left, right, start);
            } else if (s.matchTok(TOK_PERCENT)) {
                Expression right = parseUnary(s);
                left = new BinaryExpr(Expression.BinaryOp.MOD, left, right, start);
            } else {
                break;
            }
        }
        return left;
    }

    private static Expression parseUnary(State s) {
        SourceLocation opLoc = s.loc();
        if (s.matchTok(TOK_BANG)) {
            return new UnaryExpr(Expression.UnaryOp.NOT, s.nest.nested(() -> parseUnary(s)), opLoc);
        }
        if (s.matchTok(TOK_MINUS)) {
            // F-026: a signed-suffix minimum (`128i8`) is legal under this
            // minus, through parentheses, as rustc's overflowing_literals lint.
            int k = s.pos;
            while (k < s.tokens.size() && s.tokens.get(k).kind == TOK_LPAREN) k++;
            int opens = k - s.pos;
            if (k < s.tokens.size() && s.tokens.get(k).kind == TOK_NUMBER && s.tokens.get(k).negOnly) {
                boolean closed = true;
                for (int j = 1; j <= opens; j++) {
                    if (k + j >= s.tokens.size() || s.tokens.get(k + j).kind != TOK_RPAREN) closed = false;
                }
                if (closed) s.tokens.get(k).negOnly = false;
            }
            return new UnaryExpr(Expression.UnaryOp.NEG, s.nest.nested(() -> parseUnary(s)), opLoc);
        }
        if (s.matchTok(TOK_TILDE)) {
            return new UnaryExpr(Expression.UnaryOp.BIT_NOT, s.nest.nested(() -> parseUnary(s)), opLoc);
        }
        if (s.check(TOK_AMP)) {
            // & or &mut — borrow operators, no AST node.
            s.advance();
            if (s.check(TOK_MUT)) s.advance();
            return parsePostfix(s);
        }
        return parsePostfix(s);
    }

    private static Expression parsePostfix(State s) {
        Expression expr = parsePrimary(s);

        while (true) {
            if (s.check(TOK_LPAREN)) {
                s.advance();
                List<Expression> args = new ArrayList<>();
                while (!s.check(TOK_RPAREN) && !s.check(TOK_EOF)) {
                    args.add(parseExpression(s));
                    if (!s.check(TOK_RPAREN)) s.expect(TOK_COMMA);
                }
                s.expect(TOK_RPAREN);
                // .clone() — strip Rust borrow-checker artifact.
                if (args.isEmpty()
                    && expr instanceof MemberExpr m
                    && m.property().equals("clone")) {
                    expr = m.object();
                    continue;
                }
                expr = new CallExpr(expr, args);
            } else if (s.check(TOK_DOT)) {
                s.advance();
                String prop = "unknown";
                if (s.peek().kind == TOK_IDENT) {
                    prop = snakeToCamel(s.peek().value);
                    s.advance();
                } else {
                    s.advance();
                }
                if (expr instanceof Identifier id && id.name().equals("self")) {
                    expr = new PropertyAccessExpr(prop);
                    continue;
                }
                expr = new MemberExpr(expr, prop);
            } else if (s.check(TOK_COLONCOLON)) {
                s.advance();
                if (s.peek().kind == TOK_IDENT) {
                    String name = snakeToCamel(s.peek().value);
                    s.advance();
                    expr = new Identifier(name);
                }
            } else if (s.check(TOK_LBRACKET)) {
                s.advance();
                Expression index = parseExpression(s);
                s.expect(TOK_RBRACKET);
                expr = new IndexAccessExpr(expr, index);
            } else {
                break;
            }
        }
        return expr;
    }

    private static Expression parsePrimary(State s) {
        Token tok = s.peek();

        if (tok.kind == TOK_NUMBER) {
            if (tok.negOnly) s.errors.add(LexDiag.at(s.filename, tok.line, tok.col, IntLiteral.invalid("rs", tok.raw)));
            s.advance();
            BigInteger value;
            try {
                value = new BigInteger(tok.value);
            } catch (NumberFormatException nfe) {
                value = BigInteger.ZERO;
            }
            return new BigIntLiteral(value);
        }

        if (tok.kind == TOK_HEX_STRING) {
            s.advance();
            return new ByteStringLiteral(tok.value, new SourceLocation(s.filename, tok.line, tok.col));
        }

        if (tok.kind == TOK_TRUE) {
            s.advance();
            return new BoolLiteral(true);
        }

        if (tok.kind == TOK_FALSE) {
            s.advance();
            return new BoolLiteral(false);
        }

        if (tok.kind == TOK_SELF) {
            s.advance();
            return new Identifier("self");
        }

        if (tok.kind == TOK_LPAREN) {
            s.advance();
            Expression expr = parseExpression(s);
            s.expect(TOK_RPAREN);
            return expr;
        }

        if (tok.kind == TOK_LBRACKET) {
            return parseArrayLiteral(s);
        }

        if (tok.kind == TOK_IDENT) {
            s.advance();
            return new Identifier(mapBuiltinName(tok.value), new SourceLocation(s.filename, tok.line, tok.col));
        }

        s.addError("unsupported token \"" + tok.value + "\" (kind " + tok.kind
            + ") at " + tok.line + ":" + tok.col);
        s.advance();
        return new Identifier("unknown");
    }

    private static Expression parseArrayLiteral(State s) {
        s.expect(TOK_LBRACKET);
        List<Expression> elements = new ArrayList<>();
        while (!s.check(TOK_RBRACKET) && !s.check(TOK_EOF)) {
            elements.add(parseExpression(s));
            if (!s.matchTok(TOK_COMMA)) break;
        }
        s.expect(TOK_RBRACKET);
        return new ArrayLiteralExpr(elements);
    }
}
