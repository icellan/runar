package runar.compiler.frontend;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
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
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.TypeNode;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;
import runar.compiler.passes.SighashDirective;

/**
 * Parses {@code .runar.py} source into a Rúnar {@link ContractNode}.
 *
 * <p>Hand-written tokenizer with INDENT/DEDENT plus a recursive-descent
 * parser. Mirrors {@code compilers/python/runar_compiler/frontend/parser_python.py}
 * and {@code compilers/go/frontend/parser_python.go} so all six compilers
 * produce byte-identical AST output for the same Python contract source.
 *
 * <p>The Python surface understood here is the Rúnar subset: a single
 * {@code class} extending {@code SmartContract} or {@code StatefulSmartContract},
 * type-annotated fields, an optional {@code __init__}, and methods marked
 * {@code @public}. Snake_case identifiers are converted to camelCase so the
 * downstream IR matches the TypeScript reference.
 */
public final class PyParser {

    /**
     * Emitted for a {@code range} step the unrolled loop model cannot
     * represent. Shared verbatim with the other six tiers.
     */
    static final String RANGE_STEP_DIAGNOSTIC =
        "range() step must be 1 or -1. The unrolled loop carries only a start value "
        + "and a unit step, so any other step -- range(0, 10, 2), say -- cannot be "
        + "represented and would be discarded.";


    private PyParser() {}

    public static ContractNode parse(String source, String filename) throws ParseException {
        // DoS-bound size guard, enforced at every exported parser entry, not
        // just ParserDispatch.parse. N-136.
        try {
            InputLimits.assertSourceBytesUnderLimit(source);
        } catch (ParserDispatch.ParseException e) {
            throw new ParseException(e.getMessage());
        }
        // X-0008: the dispatcher's separator refusal, here too (a lone CR stays
        // allowed on this surface).
        String separator = ParserDispatch.lineBreakGuardMessage(source, true);
        if (separator != null) {
            throw new ParseException(separator);
        }
        PyParserImpl impl = new PyParserImpl(filename);
        List<String> lex = new ArrayList<>();
        List<Token> raw = tokenizeRaw(source, filename, lex);
        // F-011: refuse an unterminated literal before parsing what follows it.
        if (!lex.isEmpty()) throw new ParseException(String.join("; ", lex));
        impl.tokens = insertIndentation(raw);
        impl.pos = 0;
        // F-213: measures (A) and (B).
        ContractNode contract = SourceNesting.guard(impl::parseContract, ParseException::new);
        String collision = impl.idents.message();
        if (collision != null) impl.errors.add(collision);
        if (!impl.errors.isEmpty()) {
            throw new ParseException(String.join("\n", impl.errors));
        }
        return contract;
    }

    // -----------------------------------------------------------------
    // Public exception type
    // -----------------------------------------------------------------

    public static final class ParseException extends Exception {
        public ParseException(String message) {
            super(message);
        }
    }

    // -----------------------------------------------------------------
    // Token kinds
    // -----------------------------------------------------------------

    private enum TokKind {
        EOF,
        IDENT,
        NUMBER,
        STRING,
        LPAREN,
        RPAREN,
        LBRACKET,
        RBRACKET,
        LBRACE,
        RBRACE,
        COMMA,
        DOT,
        COLON,
        SEMICOLON,
        ASSIGN,
        EQEQ,
        NOTEQ,
        LT,
        LTEQ,
        GT,
        GTEQ,
        PLUS,
        MINUS,
        STAR,
        SLASH,
        PERCENT,
        BANG,
        TILDE,
        AMP,
        PIPE,
        CARET,
        AMPAMP,
        PIPEPIPE,
        PLUSEQ,
        MINUSEQ,
        STAREQ,
        SLASHEQ,
        PERCENTEQ,
        AT,
        SLASHSLASH,
        STARSTAR,
        ARROW,
        LSHIFT,
        RSHIFT,
        INDENT,
        DEDENT,
        NEWLINE
    }

    private static final class Token {
        final TokKind kind;
        final String value;
        final int line;
        final int col;
        /**
         * Marks a STRING token that came from a {@code b'..'} literal (its
         * value is hex). N-093: only a str literal is a sighash flag spec.
         */
        final boolean isBytes;

        Token(TokKind kind, String value, int line, int col) {
            this(kind, value, line, col, false);
        }

        Token(TokKind kind, String value, int line, int col, boolean isBytes) {
            this.kind = kind;
            this.value = value;
            this.line = line;
            this.col = col;
            this.isBytes = isBytes;
        }
    }

    // -----------------------------------------------------------------
    // Special name mappings (snake_case -> camelCase)
    // -----------------------------------------------------------------

    private static final Map<String, String> SPECIAL_NAMES = buildSpecialNames();

    private static Map<String, String> buildSpecialNames() {
        Map<String, String> m = new HashMap<>();
        m.put("assert_", "assert");
        m.put("__init__", "constructor");
        m.put("check_sig", "checkSig");
        m.put("check_multi_sig", "checkMultiSig");
        m.put("check_preimage", "checkPreimage");
        m.put("verify_wots", "verifyWOTS");
        m.put("verify_wots_plus", "verifyWOTSPlus");
        m.put("verify_slh_dsa_sha2_128s", "verifySLHDSA_SHA2_128s");
        m.put("verify_slh_dsa_sha2_128f", "verifySLHDSA_SHA2_128f");
        m.put("verify_slh_dsa_sha2_192s", "verifySLHDSA_SHA2_192s");
        m.put("verify_slh_dsa_sha2_192f", "verifySLHDSA_SHA2_192f");
        m.put("verify_slh_dsa_sha2_256s", "verifySLHDSA_SHA2_256s");
        m.put("verify_slh_dsa_sha2_256f", "verifySLHDSA_SHA2_256f");
        m.put("verify_rabin_sig", "verifyRabinSig");
        m.put("ec_add", "ecAdd");
        m.put("ec_mul", "ecMul");
        m.put("ec_mul_gen", "ecMulGen");
        m.put("ec_negate", "ecNegate");
        m.put("ec_on_curve", "ecOnCurve");
        m.put("ec_mod_reduce", "ecModReduce");
        m.put("ec_encode_compressed", "ecEncodeCompressed");
        m.put("ec_make_point", "ecMakePoint");
        m.put("ec_point_x", "ecPointX");
        m.put("ec_point_y", "ecPointY");
        m.put("p256_add", "p256Add");
        m.put("p256_mul", "p256Mul");
        m.put("p256_mul_gen", "p256MulGen");
        m.put("p256_negate", "p256Negate");
        m.put("p256_on_curve", "p256OnCurve");
        m.put("p256_encode_compressed", "p256EncodeCompressed");
        m.put("verify_ecdsa_p256", "verifyECDSA_P256");
        m.put("p384_add", "p384Add");
        m.put("p384_mul", "p384Mul");
        m.put("p384_mul_gen", "p384MulGen");
        m.put("p384_negate", "p384Negate");
        m.put("p384_on_curve", "p384OnCurve");
        m.put("p384_encode_compressed", "p384EncodeCompressed");
        m.put("verify_ecdsa_p384", "verifyECDSA_P384");
        m.put("add_output", "addOutput");
        m.put("add_raw_output", "addRawOutput");
        m.put("add_data_output", "addDataOutput");
        m.put("get_state_script", "getStateScript");
        m.put("extract_locktime", "extractLocktime");
        m.put("extract_output_hash", "extractOutputHash");
        m.put("extract_sequence", "extractSequence");
        m.put("extract_version", "extractVersion");
        m.put("extract_amount", "extractAmount");
        m.put("extract_hash_prevouts", "extractHashPrevouts");
        m.put("extract_hash_sequence", "extractHashSequence");
        m.put("extract_outpoint", "extractOutpoint");
        m.put("extract_script_code", "extractScriptCode");
        m.put("extract_input_index", "extractInputIndex");
        m.put("extract_sig_hash_type", "extractSigHashType");
        m.put("extract_outputs", "extractOutputs");
        m.put("mul_div", "mulDiv");
        m.put("percent_of", "percentOf");
        m.put("reverse_bytes", "reverseBytes");
        m.put("safe_div", "safediv");
        m.put("safe_mod", "safemod");
        m.put("sha256", "sha256");
        m.put("ripemd160", "ripemd160");
        m.put("hash160", "hash160");
        m.put("hash256", "hash256");
        m.put("num2bin", "num2bin");
        m.put("bin2num", "bin2num");
        m.put("int_to_str", "int2str");
        // The all-caps PKH token does not survive snake -> camel
        // (it would come back as `requireOutputP2pkh`).
        m.put("require_output_p2pkh", "requireOutputP2PKH");
        m.put("log2", "log2");
        m.put("div_mod", "divmod");
        m.put("EC_P", "EC_P");
        m.put("EC_N", "EC_N");
        m.put("EC_G", "EC_G");
        return m;
    }

    /** Convert a Python snake_case name to Rúnar camelCase. */
    static String pyConvertName(String name) {
        // 1. Special names first.
        String special = SPECIAL_NAMES.get(name);
        if (special != null) {
            return special;
        }
        // 2. No underscores → return as-is.
        if (name.indexOf('_') < 0) {
            return name;
        }
        // 3. Dunder names (e.g. __init__) — preserved untouched after the
        //    SPECIAL_NAMES lookup so future dunders flow through.
        if (name.startsWith("__") && name.endsWith("__")) {
            return name;
        }
        // 4. Names ending with `_` that aren't in SPECIAL_NAMES drop the
        //    trailing underscore unless an explicit alias exists for the
        //    "name_" form. Mirrors the Python parser's two-pass lookup so
        //    `assert_` → `assert` flows through SPECIAL_NAMES while
        //    `something_` falls through to the normal camelCase path on the
        //    cleaned-up form.
        String cleaned = stripTrailingUnderscore(name);
        if (!cleaned.equals(name)) {
            String key = cleaned + "_";
            if (SPECIAL_NAMES.containsKey(key)) {
                return SPECIAL_NAMES.get(key);
            }
        }
        // 5. Strip a single leading underscore on private names.
        String stripped = name;
        if (stripped.startsWith("_") && !stripped.startsWith("__")) {
            stripped = stripped.substring(1);
        }
        // 6. snake_case → camelCase.
        String[] parts = stripped.split("_", -1);
        if (parts.length <= 1) {
            return stripped;
        }
        StringBuilder sb = new StringBuilder(parts[0]);
        for (int i = 1; i < parts.length; i++) {
            String p = parts[i];
            if (!p.isEmpty()) {
                sb.append(Character.toUpperCase(p.charAt(0))).append(p.substring(1));
            }
        }
        return sb.toString();
    }

    private static String stripTrailingUnderscore(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '_') end--;
        return s.substring(0, end);
    }

    // -----------------------------------------------------------------
    // Type parsing helpers
    // -----------------------------------------------------------------

    private static final Map<String, String> TYPE_MAP = buildTypeMap();

    private static Map<String, String> buildTypeMap() {
        Map<String, String> m = new HashMap<>();
        m.put("int", "bigint");
        m.put("Int", "bigint");
        m.put("Bigint", "bigint");
        m.put("bigint", "bigint");
        m.put("bool", "boolean");
        m.put("Bool", "boolean");
        m.put("boolean", "boolean");
        m.put("bytes", "ByteString");
        m.put("ByteString", "ByteString");
        m.put("PubKey", "PubKey");
        m.put("Sig", "Sig");
        m.put("Sha256", "Sha256");
        m.put("Sha256Digest", "Sha256");
        m.put("Ripemd160", "Ripemd160");
        m.put("Addr", "Addr");
        m.put("SigHashPreimage", "SigHashPreimage");
        m.put("RabinSig", "RabinSig");
        m.put("RabinPubKey", "RabinPubKey");
        m.put("Point", "Point");
        m.put("P256Point", "P256Point");
        m.put("P384Point", "P384Point");
        return m;
    }

    private static final Set<String> PRIMITIVE_TYPE_NAMES = new HashSet<>(Arrays.asList(
        "bigint", "boolean", "ByteString", "PubKey", "Sig", "Sha256", "Ripemd160",
        "Addr", "SigHashPreimage", "RabinSig", "RabinPubKey", "Point", "P256Point", "P384Point"
    ));

    private static TypeNode parsePyType(String name) {
        String mapped = TYPE_MAP.get(name);
        if (mapped != null) {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(mapped));
        }
        if (PRIMITIVE_TYPE_NAMES.contains(name)) {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(name));
        }
        return new CustomType(name);
    }

    // -----------------------------------------------------------------
    // Byte-string helpers
    // -----------------------------------------------------------------

    /**
     * F-203: the decoded body of a .runar.py quoted literal: its text, its
     * bytes as hex (meaningful for bytes only) and the first refusal, or null.
     */
    record PyLiteral(String text, String hex, String error) {}

    private static boolean isOctal(char c) {
        return c >= '0' && c <= '7';
    }

    private static boolean isHexDigit(String s, int i) {
        if (i >= s.length()) return false;
        char c = s.charAt(i);
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static int simpleEscape(char e) {
        switch (e) {
            case '\\': return 0x5c;
            case '\'': return 0x27;
            case '"': return 0x22;
            case 'a': return 0x07;
            case 'b': return 0x08;
            case 'f': return 0x0c;
            case 'n': return 0x0a;
            case 'r': return 0x0d;
            case 't': return 0x09;
            case 'v': return 0x0b;
            default: return -1;
        }
    }

    /**
     * F-203: decode the body of a .runar.py quoted literal (the text between
     * the quotes) the way CPython decodes a bytes ({@code bytes = true}) or str
     * literal — the TS reference's decodePyLiteral. Defined escapes decode;
     * any other (including str's backslash-N, -u and -U, which the surface does
     * not support), a short or non-hex x escape and an octal escape above
     * 0o377 are refused; a non-ASCII character in bytes is refused. A trailing
     * lone backslash (only in an unterminated literal, already refused) is
     * dropped. The two hex digits of an x escape are kept verbatim in hex.
     */
    static PyLiteral decodePyLiteral(String body, boolean bytes) {
        StringBuilder text = new StringBuilder();
        StringBuilder hex = new StringBuilder();
        int i = 0;
        int n = body.length();
        while (i < n) {
            char c = body.charAt(i);
            if (bytes && c >= 0x80) return new PyLiteral(text.toString(), hex.toString(), LexDiag.PY_BYTES_NON_ASCII);
            if (c != '\\') {
                text.append(c);
                if (bytes) hex.append(String.format("%02x", (int) c));
                i++;
                continue;
            }
            if (i + 1 >= n) break;
            char e = body.charAt(i + 1);
            int simple = simpleEscape(e);
            if (simple >= 0) {
                text.append((char) simple);
                hex.append(String.format("%02x", simple));
                i += 2;
                continue;
            }
            if (isOctal(e)) {
                int j = i + 1;
                while (j < n && j < i + 4 && isOctal(body.charAt(j))) j++;
                int v = Integer.parseInt(body.substring(i + 1, j), 8);
                if (v > 0xff) {
                    return new PyLiteral(text.toString(), hex.toString(), LexDiag.invalidEscapeSequence(body.substring(i, j)));
                }
                text.append((char) v);
                hex.append(String.format("%02x", v));
                i = j;
                continue;
            }
            if (e == 'x') {
                if (!isHexDigit(body, i + 2) || !isHexDigit(body, i + 3)) {
                    return new PyLiteral(text.toString(), hex.toString(), LexDiag.invalidEscapeSequence("\\x"));
                }
                text.append((char) Integer.parseInt(body.substring(i + 2, i + 4), 16));
                hex.append(body, i + 2, i + 4);
                i += 4;
                continue;
            }
            if (bytes && e >= 0x80) return new PyLiteral(text.toString(), hex.toString(), LexDiag.PY_BYTES_NON_ASCII);
            String esc = "\\" + new String(Character.toChars(body.codePointAt(i + 1)));
            return new PyLiteral(text.toString(), hex.toString(), LexDiag.invalidEscapeSequence(esc));
        }
        return new PyLiteral(text.toString(), hex.toString(), null);
    }

    // -----------------------------------------------------------------
    // Tokenizer (raw — without INDENT/DEDENT)
    // -----------------------------------------------------------------

    private static boolean isIdentStart(char ch) {
        // N-407: ASCII only, as the TS reference; a non-ASCII letter is
        // refused as an unexpected character.
        return LexDiag.isAsciiLetter(ch) || ch == '_';
    }

    private static boolean isIdentPart(char ch) {
        return LexDiag.isAsciiLetter(ch) || (ch >= '0' && ch <= '9') || ch == '_';
    }

    private static boolean isHexDigit(char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
    }

    private static List<Token> tokenizeRaw(String source, String filename, List<String> lex) {
        List<Token> tokens = new ArrayList<>();
        int line = 1;
        int col = 0;
        int i = 0;
        int parenDepth = 0;
        int n = source.length();

        while (i < n) {
            char ch = source.charAt(i);

            // Newlines (consume \r\n as one).
            if (ch == '\n' || ch == '\r') {
                if (ch == '\r') {
                    i++;
                    if (i < n && source.charAt(i) == '\n') {
                        i++;
                    }
                } else {
                    i++;
                }
                if (parenDepth == 0) {
                    tokens.add(new Token(TokKind.NEWLINE, "\n", line, col));
                }
                line++;
                col = 0;
                continue;
            }

            // Whitespace.
            if (ch == ' ' || ch == '\t') {
                i++;
                col++;
                continue;
            }

            // Comment.
            if (ch == '#') {
                while (i < n && source.charAt(i) != '\n' && source.charAt(i) != '\r') {
                    i++;
                }
                continue;
            }

            int startCol = col;

            // Byte string literals: b'...' / b"..."
            if (ch == 'b' && i + 1 < n && (source.charAt(i + 1) == '\'' || source.charAt(i + 1) == '"')) {
                char quote = source.charAt(i + 1);
                i += 2;
                col += 2;
                int start = i;
                // F-011: a literal that reaches a line break (escaped or not) or end
                // of file is unterminated; it must never run on into the next lines.
                while (i < n && source.charAt(i) != quote && source.charAt(i) != '\n' && source.charAt(i) != '\r') {
                    if (source.charAt(i) == '\\') {
                        if (i + 1 >= n || source.charAt(i + 1) == '\n' || source.charAt(i + 1) == '\r') break;
                        i++;
                        col++;
                    }
                    i++;
                    col++;
                }
                String val = source.substring(start, Math.min(i, n));
                if (i < n && source.charAt(i) == quote) {
                    i++;
                    col++;
                } else {
                    lex.add(LexDiag.at(filename, line, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                }
                // F-203: escapes decode as in a CPython bytes literal.
                PyLiteral dec = decodePyLiteral(val, true);
                if (dec.error() != null) lex.add(LexDiag.at(filename, line, startCol, dec.error()));
                tokens.add(new Token(TokKind.STRING, dec.hex(), line, startCol, true));
                continue;
            }

            // String literals: '…' / "…" / triple-quoted docstrings (skipped).
            if (ch == '\'' || ch == '"') {
                char quote = ch;
                if (i + 2 < n && source.charAt(i + 1) == quote && source.charAt(i + 2) == quote) {
                    // Triple-quoted: docstring — consume without emitting a token.
                    i += 3;
                    col += 3;
                    int openLine = line;
                    while (i + 2 < n) {
                        if (source.charAt(i) == quote
                            && source.charAt(i + 1) == quote
                            && source.charAt(i + 2) == quote) {
                            break;
                        }
                        // F-0216: a backslash escapes the next character, so an
                        // escaped quote never closes the string (CPython).
                        if (source.charAt(i) == '\\') {
                            i++;
                            col++;
                        }
                        if (source.charAt(i) == '\n') {
                            line++;
                            col = 0;
                        } else {
                            col++;
                        }
                        i++;
                    }
                    if (i + 2 < n) {
                        i += 3;
                        col += 3;
                    } else {
                        // F-011: still open at end of file.
                        lex.add(LexDiag.at(filename, openLine, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                        i = n;
                    }
                    continue;
                }
                i++;
                col++;
                int start = i;
                // F-011: a literal that reaches a line break (escaped or not) or end
                // of file is unterminated; it must never run on into the next lines.
                while (i < n && source.charAt(i) != quote && source.charAt(i) != '\n' && source.charAt(i) != '\r') {
                    if (source.charAt(i) == '\\') {
                        if (i + 1 >= n || source.charAt(i + 1) == '\n' || source.charAt(i + 1) == '\r') break;
                        i++;
                        col++;
                    }
                    i++;
                    col++;
                }
                String val = source.substring(start, Math.min(i, n));
                if (i < n && source.charAt(i) == quote) {
                    i++;
                    col++;
                } else {
                    lex.add(LexDiag.at(filename, line, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                }
                // F-203: a str literal decodes the same escapes as CPython does.
                PyLiteral dec = decodePyLiteral(val, false);
                if (dec.error() != null) lex.add(LexDiag.at(filename, line, startCol, dec.error()));
                tokens.add(new Token(TokKind.STRING, dec.text(), line, startCol));
                continue;
            }

            // Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
            if (ch >= '0' && ch <= '9') {
                IntLiteral.Scan sc = IntLiteral.lex("py", source, i, lex, filename, line, startCol);
                col += sc.end() - i;
                i = sc.end();
                tokens.add(new Token(TokKind.NUMBER, sc.value(), line, startCol));
                continue;
            }

            // Identifiers & keywords.
            if (isIdentStart(ch)) {
                int start = i;
                while (i < n && isIdentPart(source.charAt(i))) {
                    i++;
                    col++;
                }
                String word = source.substring(start, i);
                switch (word) {
                    case "and" -> tokens.add(new Token(TokKind.AMPAMP, "and", line, startCol));
                    case "or" -> tokens.add(new Token(TokKind.PIPEPIPE, "or", line, startCol));
                    case "not" -> tokens.add(new Token(TokKind.BANG, "not", line, startCol));
                    default -> tokens.add(new Token(TokKind.IDENT, word, line, startCol));
                }
                continue;
            }

            // Three-char operators.
            if (i + 2 < n) {
                String three = source.substring(i, i + 3);
                if ("//=".equals(three)) {
                    tokens.add(new Token(TokKind.SLASHEQ, "//=", line, startCol));
                    i += 3;
                    col += 3;
                    continue;
                }
            }

            // Two-char operators.
            if (i + 1 < n) {
                String two = source.substring(i, i + 2);
                TokKind twoKind = switch (two) {
                    case "==" -> TokKind.EQEQ;
                    case "!=" -> TokKind.NOTEQ;
                    case "<=" -> TokKind.LTEQ;
                    case ">=" -> TokKind.GTEQ;
                    case "+=" -> TokKind.PLUSEQ;
                    case "-=" -> TokKind.MINUSEQ;
                    case "*=" -> TokKind.STAREQ;
                    case "%=" -> TokKind.PERCENTEQ;
                    case "//" -> TokKind.SLASHSLASH;
                    case "**" -> TokKind.STARSTAR;
                    case "->" -> TokKind.ARROW;
                    case "<<" -> TokKind.LSHIFT;
                    case ">>" -> TokKind.RSHIFT;
                    default -> null;
                };
                if (twoKind != null) {
                    tokens.add(new Token(twoKind, two, line, startCol));
                    i += 2;
                    col += 2;
                    continue;
                }
            }

            // Single-char operators.
            TokKind oneKind = switch (ch) {
                case '(' -> TokKind.LPAREN;
                case ')' -> TokKind.RPAREN;
                case '[' -> TokKind.LBRACKET;
                case ']' -> TokKind.RBRACKET;
                case ',' -> TokKind.COMMA;
                case '.' -> TokKind.DOT;
                case ':' -> TokKind.COLON;
                case '=' -> TokKind.ASSIGN;
                case '<' -> TokKind.LT;
                case '>' -> TokKind.GT;
                case '+' -> TokKind.PLUS;
                case '-' -> TokKind.MINUS;
                case '*' -> TokKind.STAR;
                case '/' -> TokKind.SLASH;
                case '%' -> TokKind.PERCENT;
                case '!' -> TokKind.BANG;
                case '~' -> TokKind.TILDE;
                case '&' -> TokKind.AMP;
                case '|' -> TokKind.PIPE;
                case '^' -> TokKind.CARET;
                case '@' -> TokKind.AT;
                default -> null;
            };
            if (oneKind != null) {
                if (ch == '(' || ch == '[' || ch == '{') {
                    parenDepth++;
                } else if (ch == ')' || ch == ']' || ch == '}') {
                    if (parenDepth > 0) parenDepth--;
                }
                tokens.add(new Token(oneKind, String.valueOf(ch), line, startCol));
                i++;
                col++;
                continue;
            }

            // N-033: a character the TS reference does not tokenize (`;`,
            // `{`, `}`, `$`, `?`, ...) is refused, never skipped.
            lex.add(LexDiag.at(filename, line, startCol, "Unexpected character '" + ch + "'"));
            i++;
            col++;
        }

        // Ensure final NEWLINE before EOF.
        if (tokens.isEmpty() || tokens.get(tokens.size() - 1).kind != TokKind.NEWLINE) {
            tokens.add(new Token(TokKind.NEWLINE, "\n", line, col));
        }
        tokens.add(new Token(TokKind.EOF, "", line, col));
        return tokens;
    }

    // -----------------------------------------------------------------
    // Indentation insertion (NEWLINE → INDENT/DEDENT layout)
    // -----------------------------------------------------------------

    private static List<Token> insertIndentation(List<Token> raw) {
        List<Token> result = new ArrayList<>(raw.size());
        List<Integer> indentStack = new ArrayList<>();
        indentStack.add(0);
        boolean atLineStart = true;
        int i = 0;
        while (i < raw.size()) {
            Token tok = raw.get(i);

            if (tok.kind == TokKind.NEWLINE) {
                result.add(tok);
                atLineStart = true;
                i++;
                continue;
            }

            if (tok.kind == TokKind.EOF) {
                while (indentStack.size() > 1) {
                    result.add(new Token(TokKind.DEDENT, "", tok.line, tok.col));
                    indentStack.remove(indentStack.size() - 1);
                }
                result.add(tok);
                break;
            }

            if (atLineStart) {
                atLineStart = false;
                int indent = tok.col;
                int currentIndent = indentStack.get(indentStack.size() - 1);
                if (indent > currentIndent) {
                    indentStack.add(indent);
                    result.add(new Token(TokKind.INDENT, "", tok.line, tok.col));
                } else if (indent < currentIndent) {
                    while (indentStack.size() > 1 && indentStack.get(indentStack.size() - 1) > indent) {
                        indentStack.remove(indentStack.size() - 1);
                        result.add(new Token(TokKind.DEDENT, "", tok.line, tok.col));
                    }
                }
            }

            result.add(tok);
            i++;
        }
        return result;
    }

    // -----------------------------------------------------------------
    // Recursive-descent parser
    // -----------------------------------------------------------------

    private static final class PyParserImpl {
        final String fileName;
        List<Token> tokens = new ArrayList<>();
        int pos = 0;
        final List<String> errors = new ArrayList<>();
        /** F-213 measure (A): parse nesting. */
        final SourceNesting.Counter nest = new SourceNesting.Counter();
        /** F-0916: the first {@code <}-class operator of the comparison parsed last. */
        Token lastRelational = null;
        /** F-017: declared (spelling, Rúnar name) pairs. */
        final IdentifierCollision.Declared idents = new IdentifierCollision.Declared();
        /**
         * N-046: the locals already bound in the current method, so a later
         * {@code name = expr} of one of them is emitted as an
         * AssignmentStatement, not a fresh VariableDeclStatement. Python is
         * function-scoped, so rebinding an existing local inside a loop body
         * or an if-arm IS an assignment; ANF lowering alpha-renames a
         * declaration that reuses an enclosing binding's name.
         * Snapshot/restored around if-branches and loop bodies exactly as the
         * Ruby parser's declaredLocals.
         */
        Set<String> declaredLocals = new HashSet<>();
        /** F-0035: the current method's parameters (AST names). */
        Set<String> methodParams = new HashSet<>();
        /**
         * F-0428 (round 2): every `for` loop variable of the class, as
         * {AST name, source spelling, line, column}, checked against the
         * property names once the whole class is parsed.
         */
        List<Object[]> loopVars = new ArrayList<>();
        /** F-0035: statement-list nesting; 1 is the method body itself. */
        int blockDepth = 0;

        /** F-0035: record the parameters of the method being parsed. */
        void setMethodParams(List<ParamNode> params) {
            methodParams = new HashSet<>();
            for (ParamNode p : params) methodParams.add(p.name());
        }

        PyParserImpl(String fileName) {
            this.fileName = fileName;
        }

        /**
         * N-046: {@code name = init} is an assignment when the method already
         * bound {@code name}, otherwise a declaration.
         */
        Statement bindLocal(String name, String rawName, TypeNode type, Expression init, SourceLocation location) {
            // F-0466: `self` is the receiver, never a local. Left as an assignment
            // to a name nothing declares, it is refused by the type checker.
            if (rawName.equals("self") || declaredLocals.contains(name)) {
                return new AssignmentStatement(new Identifier(name), init, location);
            }
            // F-0035: a block-local declaration that shadows a parameter is refused.
            if (blockDepth > 1 && methodParams.contains(name)) {
                errors.add(LexDiag.at(fileName, location.line(), location.column(),
                    LexDiag.parameterRebindInBlock(rawName)));
            }
            declaredLocals.add(name);
            return new VariableDeclStatement(name, type, init, location);
        }

        // -- Token helpers ----------------------------------------------------

        Token peek() {
            if (pos < tokens.size()) return tokens.get(pos);
            return new Token(TokKind.EOF, "", 0, 0);
        }

        Token advance() {
            Token t = peek();
            if (pos < tokens.size()) pos++;
            return t;
        }

        Token expect(TokKind kind) {
            Token t = advance();
            if (t.kind != kind) {
                addError("line " + t.line + ": expected token kind " + kind
                    + ", got " + t.kind + " (" + repr(t.value) + ")");
            }
            return t;
        }

        Token expectIdent(String value) {
            Token t = advance();
            if (t.kind != TokKind.IDENT || !t.value.equals(value)) {
                addError("line " + t.line + ": expected '" + value + "', got " + repr(t.value));
            }
            return t;
        }

        boolean check(TokKind kind) {
            return peek().kind == kind;
        }

        boolean checkIdent(String value) {
            Token t = peek();
            return t.kind == TokKind.IDENT && t.value.equals(value);
        }

        boolean match(TokKind kind) {
            if (check(kind)) {
                advance();
                return true;
            }
            return false;
        }

        boolean matchIdent(String value) {
            if (checkIdent(value)) {
                advance();
                return true;
            }
            return false;
        }

        SourceLocation loc() {
            Token t = peek();
            return new SourceLocation(fileName, t.line, t.col);
        }

        void skipNewlines() {
            while (check(TokKind.NEWLINE)) advance();
        }

        void addError(String msg) {
            errors.add(msg);
        }

        static String repr(String v) {
            return "'" + v + "'";
        }

        // -- Type parsing -----------------------------------------------------

        TypeNode parseTypeAnnotation() {
            Token tok = peek();
            if (tok.kind != TokKind.IDENT) {
                addError("line " + tok.line + ": expected type name, got " + repr(tok.value));
                advance();
                return new CustomType("unknown");
            }
            String name = tok.value;
            advance();

            if (name.equals("Readonly")) {
                if (match(TokKind.LBRACKET)) {
                    TypeNode inner = nest.nested(this::parseTypeAnnotation);
                    expect(TokKind.RBRACKET);
                    return inner;
                }
                return new CustomType(name);
            }

            if (name.equals("FixedArray")) {
                if (match(TokKind.LBRACKET)) {
                    TypeNode elem = nest.nested(this::parseTypeAnnotation);
                    expect(TokKind.COMMA);
                    Token sizeTok = expect(TokKind.NUMBER);
                    int size;
                    try {
                        size = parseIntFlexible(sizeTok.value);
                    } catch (NumberFormatException e) {
                        size = 0;
                        addError("line " + sizeTok.line + ": FixedArray size must be integer");
                    }
                    expect(TokKind.RBRACKET);
                    return new FixedArrayType(elem, size);
                }
                return new CustomType(name);
            }

            // F-0723: no other type takes arguments. Skip them after the error.
            if (check(TokKind.LBRACKET)) {
                addError(LexDiag.at(fileName, tok.line, tok.col, LexDiag.PY_NO_TYPE_ARGS));
                advance();
                int depth = 1;
                while (depth > 0 && !check(TokKind.EOF)) {
                    if (check(TokKind.LBRACKET)) depth++;
                    if (check(TokKind.RBRACKET)) {
                        depth--;
                        if (depth == 0) {
                            advance();
                            break;
                        }
                    }
                    advance();
                }
                return parsePyType(name);
            }

            return parsePyType(name);
        }

        // -- Top-level contract parsing --------------------------------------

        ContractNode parseContract() throws ParseException {
            skipNewlines();

            // Skip module-level import / from statements.
            while (checkIdent("from") || checkIdent("import")) {
                while (!check(TokKind.NEWLINE) && !check(TokKind.EOF)) {
                    if (checkIdent("as") && pos + 1 < tokens.size()
                        && LexDiag.pyImportAliasRenames(tokens.get(pos - 1).value, tokens.get(pos + 1).value)) {
                        addError("line " + peek().line + ": " + LexDiag.PY_IMPORT_ALIAS);
                    }
                    advance();
                }
                skipNewlines();
            }

            if (!matchIdent("class")) {
                throw new ParseException("expected 'class' keyword");
            }

            Token nameTok = expect(TokKind.IDENT);
            String contractName = nameTok.value;

            String parentClassName = "SmartContract";
            if (match(TokKind.LPAREN)) {
                Token parentTok = expect(TokKind.IDENT);
                parentClassName = parentTok.value;
                expect(TokKind.RPAREN);
            }

            ParentClass parentClass;
            switch (parentClassName) {
                case "SmartContract" -> parentClass = ParentClass.SMART_CONTRACT;
                case "StatefulSmartContract" -> parentClass = ParentClass.STATEFUL_SMART_CONTRACT;
                case "UnsafeSmartContract" -> parentClass = ParentClass.UNSAFE_SMART_CONTRACT;
                default -> throw new ParseException("unknown parent class: '" + parentClassName
                    + "', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract");
            }

            expect(TokKind.COLON);
            skipNewlines();
            expect(TokKind.INDENT);

            List<PropertyNode> properties = new ArrayList<>();
            MethodNode constructor = null;
            List<MethodNode> methods = new ArrayList<>();

            while (!check(TokKind.DEDENT) && !check(TokKind.EOF)) {
                skipNewlines();
                if (check(TokKind.DEDENT) || check(TokKind.EOF)) break;

                // Decorators: @public. N-050: a method may carry several
                // (`@public @staticmethod`), so read them all. F-0425: any other
                // one is refused, not dropped: a misspelled `@public` made the
                // method private, so the script lost that spending path.
                if (check(TokKind.AT)) {
                    List<String> decorators = new ArrayList<>();
                    List<String> unknown = new ArrayList<>();
                    List<String> sighashSpecs = new ArrayList<>();
                    while (check(TokKind.AT)) {
                        advance();
                        Token decTok = expect(TokKind.IDENT);
                        String decName = decTok.value;
                        decorators.add(decName);
                        if (!decName.equals("public") && !decName.equals("staticmethod") && !decName.equals("classmethod")) {
                            unknown.add("line " + decTok.line + ": unsupported decorator @" + decName + " (expected @public)");
                        }
                        // N-093: `@public(sighash="FLAGS")` is the native
                        // spelling of the `@sighash` directive.
                        if (decName.equals("public") && check(TokKind.LPAREN)) {
                            sighashSpecs.addAll(parsePublicDecoratorArgs());
                        }
                        skipNewlines();
                    }
                    String decorator = decorators.get(decorators.size() - 1);
                    // N-093: the constructor is not a spending entry point.
                    if (!sighashSpecs.isEmpty() && checkIdent("def")
                        && pos + 1 < tokens.size() && tokens.get(pos + 1).value.equals("__init__")) {
                        addError(SighashDirective.lostDirectiveMessage("@sighash"));
                        sighashSpecs.clear();
                    }
                    if (checkIdent("def")) {
                        if (decorators.contains("staticmethod") || decorators.contains("classmethod")) {
                            // N-050: a class-level function is not a contract method.
                            addError(LexDiag.staticMethod(pos + 1 < tokens.size() ? tokens.get(pos + 1).value : ""));
                        }
                        if (pos + 1 < tokens.size() && tokens.get(pos + 1).value.equals("__init__")) {
                            // N-303: the TS reference decides "constructor" from
                            // the name alone; decorators on __init__ are ignored.
                            if (constructor != null) addError("duplicate constructor");
                            constructor = parseConstructor(properties);
                            continue;
                        }
                        unknown.forEach(this::addError);
                        String visibility = decorators.contains("public") ? "public" : "private";
                        MethodNode method = parseMethod(visibility);
                        SighashDirective.Result sighash = SighashDirective.resolveNativeSighash(
                            method.name(), visibility.equals("public"), sighashSpecs);
                        if (sighash != null && sighash.isError()) {
                            addError(sighash.error());
                        } else if (sighash != null) {
                            method = new MethodNode(method.name(), method.params(), method.body(),
                                method.visibility(), method.sourceLocation(), sighash.value(),
                                method.bindingVariant(), method.returnType());
                        }
                        methods.add(method);
                    } else {
                        addError("line " + peek().line + ": expected 'def' after @" + decorator);
                    }
                    continue;
                }

                // def __init__ / def method
                if (checkIdent("def")) {
                    if (pos + 1 < tokens.size() && tokens.get(pos + 1).value.equals("__init__")) {
                        if (constructor != null) addError("duplicate constructor");
                        constructor = parseConstructor(properties);
                    } else {
                        methods.add(parseMethod("private"));
                    }
                    continue;
                }

                // pass
                if (matchIdent("pass")) {
                    skipNewlines();
                    continue;
                }

                // Property: name: Type [ = init ]
                if (peek().kind == TokKind.IDENT && isPropertyDecl()) {
                    PropertyNode p = parseProperty(parentClassName);
                    if (p != null) properties.add(p);
                    continue;
                }

                // N-033: any other token is refused, never skipped.
                refuseClassBodyToken();
            }

            match(TokKind.DEDENT);

            // N-410: nothing but blank lines may follow the class (N-004 did
            // this for .runar.rb); a method or class after it used to be
            // dropped unread.
            skipNewlines();
            if (!check(TokKind.EOF)) {
                Token t = peek();
                String text = t.kind == TokKind.INDENT ? "INDENT" : t.kind == TokKind.DEDENT ? "DEDENT" : t.value;
                errors.add(LexDiag.at(fileName, t.line, t.col, LexDiag.unexpectedTokenAfterClass(text)));
            }

            if (constructor == null) {
                // N-032: auto-generate from the uninitialized properties
                // (declaration order): super(...) first, then self.p = p.
                SourceLocation ctorLoc = new SourceLocation(fileName, 1, 0);
                List<ParamNode> ctorParams = new ArrayList<>();
                List<Expression> superArgs = new ArrayList<>();
                List<Statement> ctorBody = new ArrayList<>();
                for (PropertyNode pn : properties) {
                    if (pn.initializer() == null) {
                        ctorParams.add(new ParamNode(pn.name(), pn.type()));
                        superArgs.add(new Identifier(pn.name()));
                    }
                }
                ctorBody.add(new ExpressionStatement(
                    new CallExpr(new Identifier("super"), superArgs), ctorLoc));
                for (PropertyNode pn : properties) {
                    if (pn.initializer() == null) {
                        ctorBody.add(new AssignmentStatement(
                            new PropertyAccessExpr(pn.name()),
                            new Identifier(pn.name()), ctorLoc));
                    }
                }
                constructor = new MethodNode(
                    "constructor", ctorParams, ctorBody, Visibility.PUBLIC, ctorLoc);
            }

            // F-0428 (round 2): a loop variable named like a property (a
            // bare name that is not a local reads the property here).
            for (Object[] lv : loopVars) {
                for (PropertyNode pn : properties) {
                    if (pn.name().equals(lv[0])) {
                        errors.add(LexDiag.at(fileName, (Integer) lv[2], (Integer) lv[3],
                            LexDiag.loopVariableRebind((String) lv[1])));
                        break;
                    }
                }
            }

            return new ContractNode(contractName, parentClass, properties, constructor, methods, fileName);
        }

        /**
         * N-033: a class-body token that begins no property, method,
         * decorator or {@code pass} is refused at that token (N-004's
         * diagnostic), and the rest of its line is skipped.
         */
        void refuseClassBodyToken() {
            Token t = advance();
            String text = t.kind == TokKind.INDENT ? "INDENT" : t.value;
            errors.add(LexDiag.at(fileName, t.line, t.col, LexDiag.unexpectedClassBodyToken(text)));
            while (!check(TokKind.NEWLINE) && !check(TokKind.DEDENT) && !check(TokKind.EOF)) advance();
        }

        boolean isPropertyDecl() {
            if (pos + 1 >= tokens.size()) return false;
            return tokens.get(pos + 1).kind == TokKind.COLON;
        }

        // -- Property parsing -------------------------------------------------

        PropertyNode parseProperty(String parentClassName) {
            SourceLocation location = loc();
            Token nameTok = expect(TokKind.IDENT);
            String propName = idents.declare(nameTok.value, pyConvertName(nameTok.value));
            expect(TokKind.COLON);

            // Readonly[T]. N-093: `EmbedAlways[T]` is the native spelling of
            // the `@embedAlways` directive; the two wrappers compose in either
            // order.
            boolean isReadonly = false;
            boolean embedAlways = false;
            int wrappers = 0;
            while (checkIdent("Readonly") || checkIdent("EmbedAlways")) {
                if (advance().value.equals("Readonly")) isReadonly = true;
                else embedAlways = true;
                expect(TokKind.LBRACKET);
                wrappers++;
            }
            // In SmartContract (and UnsafeSmartContract), all properties
            // are automatically readonly.
            if (parentClassName.equals("SmartContract")
                || parentClassName.equals("UnsafeSmartContract")) {
                isReadonly = true;
            }

            TypeNode typeNode = parseTypeAnnotation();
            for (int w = 0; w < wrappers; w++) {
                expect(TokKind.RBRACKET);
            }

            Expression initializer = null;
            if (match(TokKind.ASSIGN)) {
                initializer = parseExpression();
            }
            // F-026: the field declaration ends at its line break.
            expectStatementEnd();
            skipNewlines();

            return new PropertyNode(propName, typeNode, isReadonly, initializer, location, null, embedAlways);
        }

        /**
         * N-093: the argument list of {@code @public(...)}. The only argument
         * is the keyword {@code sighash=<str>}; each one yields its string, and
         * any other argument (positional, another keyword, a non-str value)
         * yields {@code null}, which is refused as a malformed spelling.
         * Mirrors parsePublicDecoratorArgs in the TS reference
         * (01-parse-python.ts).
         */
        List<String> parsePublicDecoratorArgs() {
            List<String> specs = new ArrayList<>();
            expect(TokKind.LPAREN);
            while (!check(TokKind.RPAREN) && !check(TokKind.NEWLINE) && !check(TokKind.EOF)) {
                boolean isSighashKw = checkIdent("sighash")
                    && pos + 1 < tokens.size() && tokens.get(pos + 1).kind == TokKind.ASSIGN;
                if (isSighashKw) {
                    advance(); // 'sighash'
                    advance(); // '='
                }
                // One argument value: up to the next top-level ',' or ')'.
                Token first = peek();
                int count = 0;
                int depth = 0;
                while (!check(TokKind.NEWLINE) && !check(TokKind.EOF)) {
                    TokKind k = peek().kind;
                    if ((k == TokKind.COMMA || k == TokKind.RPAREN) && depth == 0) break;
                    if (k == TokKind.LPAREN || k == TokKind.LBRACKET) depth++;
                    if (k == TokKind.RPAREN || k == TokKind.RBRACKET) depth--;
                    advance();
                    count++;
                }
                specs.add(isSighashKw && count == 1 && first.kind == TokKind.STRING && !first.isBytes
                    ? first.value : null);
                if (!match(TokKind.COMMA)) break;
            }
            expect(TokKind.RPAREN);
            return specs;
        }

        // -- Constructor parsing ---------------------------------------------

        MethodNode parseConstructor(List<PropertyNode> properties) {
            SourceLocation location = loc();
            expectIdent("def");
            expectIdent("__init__");

            // N-046: reset local tracking for this method's scope.
            declaredLocals = new HashSet<>();

            List<ParamNode> params = parseParams();
            setMethodParams(params);

            if (match(TokKind.ARROW)) {
                advance(); // skip return type
            }

            expect(TokKind.COLON);
            List<Statement> body = parseBlock();

            // Transform `super().__init__(...)` (or `super().constructor(...)`)
            // into the canonical `super(...)` call form.
            List<Statement> ctorBody = new ArrayList<>();
            for (Statement stmt : body) {
                Statement transformed = stmt;
                if (stmt instanceof ExpressionStatement es
                    && es.expression() instanceof CallExpr call
                    && call.callee() instanceof MemberExpr me
                    && (me.property().equals("__init__") || me.property().equals("constructor"))
                    && me.object() instanceof CallExpr superCall
                    && superCall.callee() instanceof Identifier sid
                    && sid.name().equals("super")) {
                    transformed = new ExpressionStatement(
                        new CallExpr(new Identifier("super"), call.args()),
                        es.sourceLocation()
                    );
                }
                ctorBody.add(transformed);
            }
            return new MethodNode("constructor", params, ctorBody, Visibility.PUBLIC, location);
        }

        // -- Method parsing ---------------------------------------------------

        MethodNode parseMethod(String visibility) {
            SourceLocation location = loc();
            expectIdent("def");
            Token nameTok = expect(TokKind.IDENT);
            String name = idents.declare(nameTok.value, pyConvertName(nameTok.value));

            // N-046: reset local tracking for this method's scope.
            declaredLocals = new HashSet<>();

            List<ParamNode> params = parseParams();
            setMethodParams(params);

            TypeNode declaredReturn = null;
            if (match(TokKind.ARROW)) {
                // N-331 refuses an unknown name. `None` is Python's spelling of
                // "returns nothing". D12 FE-F4: the declared type is kept.
                TypeNode returnType = parseTypeAnnotation();
                if (!(returnType instanceof CustomType ct && ct.name().equals("None"))) {
                    String unknownReturn = LexDiag.unknownReturnType(returnType, nameTok.value, visibility.equals("public"));
                    if (unknownReturn != null) addError(unknownReturn);
                    declaredReturn = MethodNode.declaredReturnType(returnType);
                }
            }

            expect(TokKind.COLON);
            List<Statement> body = parseBlock();

            Visibility vis = visibility.equals("public") ? Visibility.PUBLIC : Visibility.PRIVATE;
            return new MethodNode(name, params, body, vis, location, null, null, declaredReturn);
        }

        // -- Parameters -------------------------------------------------------

        List<ParamNode> parseParams() {
            expect(TokKind.LPAREN);
            List<ParamNode> params = new ArrayList<>();

            while (!check(TokKind.RPAREN) && !check(TokKind.EOF)) {
                Token nameTok = expect(TokKind.IDENT);
                String paramName = nameTok.value;

                if (paramName.equals("self")) {
                    if (!match(TokKind.COMMA)) break;
                    continue;
                }

                TypeNode typ = null;
                if (match(TokKind.COLON)) {
                    typ = parseTypeAnnotation();
                }

                params.add(new ParamNode(idents.declare(paramName, pyConvertName(paramName)), typ));

                if (!match(TokKind.COMMA)) break;
            }

            expect(TokKind.RPAREN);
            return params;
        }

        // -- Block ------------------------------------------------------------

        List<Statement> parseBlock() {
            skipNewlines();
            expect(TokKind.INDENT);

            List<Statement> stmts = new ArrayList<>();
            blockDepth++;
            while (!check(TokKind.DEDENT) && !check(TokKind.EOF)) {
                skipNewlines();
                if (check(TokKind.DEDENT) || check(TokKind.EOF)) break;
                Statement s = parseStatement();
                if (s != null) stmts.add(s);
                expectStatementEnd();
            }
            blockDepth--;
            match(TokKind.DEDENT);
            return stmts;
        }

        /**
         * F-026: a simple statement ends at its line break; compound statements
         * end on a NEWLINE / DEDENT they consumed themselves. Pre-fix,
         * {@code lim = 0b1010} parsed as {@code lim = 0} plus a second statement
         * {@code b1010}.
         */
        void expectStatementEnd() {
            if (check(TokKind.NEWLINE) || check(TokKind.DEDENT) || check(TokKind.EOF)) return;
            if (pos > 0) {
                TokKind prev = tokens.get(pos - 1).kind;
                if (prev == TokKind.NEWLINE || prev == TokKind.DEDENT) return;
            }
            Token t = tokens.get(pos);
            errors.add(LexDiag.at(fileName, t.line, t.col, LexDiag.PY_STATEMENT_LINE_BREAK));
            while (!check(TokKind.NEWLINE) && !check(TokKind.DEDENT) && !check(TokKind.EOF)) advance();
        }

        // -- Statement parsing -----------------------------------------------

        Statement parseStatement() {
            return nest.nested(this::parseStatementInner);
        }

        Statement parseStatementInner() {
            SourceLocation location = loc();

            if (checkIdent("assert") || checkIdent("assert_")) {
                return parseAssert(location);
            }
            if (checkIdent("if")) {
                return parseIf(location);
            }
            if (checkIdent("for")) {
                return parseFor(location);
            }
            if (checkIdent("return")) {
                return parseReturn(location);
            }
            if (matchIdent("pass")) {
                skipNewlines();
                return null;
            }
            if (checkIdent("break") || checkIdent("continue")) {
                String kw = peek().value;
                advance();
                skipNewlines();
                addError("line " + location.line() + ": Unsupported statement kind: "
                    + kw + " — Rúnar does not support loop early-exit");
                return null;
            }
            // N-053: a statement must start with a name or a token that can
            // begin an expression; anything else (a stray `elif`, `from`,
            // `@`, an unexpected indent, ...) is refused with the shared
            // diagnostic.
            Token tok = peek();
            boolean refused = tok.kind == TokKind.IDENT
                ? PY_NON_EXPR_KEYWORDS.contains(tok.value)
                : !PY_EXPR_START_KINDS.contains(tok.kind);
            if (refused) {
                advance();
                String text = switch (tok.kind) {
                    case INDENT -> "INDENT";
                    case DEDENT -> "DEDENT";
                    case NEWLINE -> "NEWLINE";
                    case EOF -> "eof";
                    default -> tok.value;
                };
                addError("line " + tok.line + ": " + LexDiag.unsupportedStatement(text));
                return null;
            }
            return parseExprOrAssign(location);
        }

        /** N-053: the non-name tokens that can begin an expression. */
        private static final Set<TokKind> PY_EXPR_START_KINDS = EnumSet.of(
            TokKind.NUMBER, TokKind.STRING, TokKind.LPAREN, TokKind.LBRACKET,
            TokKind.MINUS, TokKind.TILDE, TokKind.BANG);

        /**
         * N-053: the keywords the TS reference lexes as their own tokens that
         * begin neither a statement form nor an expression.
         */
        private static final Set<String> PY_NON_EXPR_KEYWORDS = Set.of(
            "class", "def", "elif", "else", "in", "range", "from", "import");

        Statement parseAssert(SourceLocation location) {
            Token tok = advance();
            if (tok.value.equals("assert_")) {
                expect(TokKind.LPAREN);
                Expression expr = parseExpression();
                expect(TokKind.RPAREN);
                skipNewlines();
                return new ExpressionStatement(
                    new CallExpr(new Identifier("assert"), List.of(expr)),
                    location
                );
            }
            // Plain `assert` keyword: optional parens.
            if (check(TokKind.LPAREN)) {
                advance();
                Expression expr = parseExpression();
                expect(TokKind.RPAREN);
                skipNewlines();
                return new ExpressionStatement(
                    new CallExpr(new Identifier("assert"), List.of(expr)),
                    location
                );
            }
            Expression expr = parseExpression();
            skipNewlines();
            return new ExpressionStatement(
                new CallExpr(new Identifier("assert"), List.of(expr)),
                location
            );
        }

        Statement parseIf(SourceLocation location) {
            expectIdent("if");
            return parseIfBody(location);
        }

        Statement parseIfBody(SourceLocation location) {
            Expression condition = parseExpression();
            expect(TokKind.COLON);
            // N-046: a name first bound inside a branch stays branch-local.
            Set<String> localsBefore = new HashSet<>(declaredLocals);
            List<Statement> thenBlock = parseBlock();
            declaredLocals = new HashSet<>(localsBefore);

            List<Statement> elseBlock = null;
            skipNewlines();
            if (checkIdent("elif")) {
                SourceLocation elifLoc = loc();
                advance();
                // F-213 A1: an elif is a statement of the else branch.
                Statement elif = nest.nested(() -> parseIfBody(elifLoc));
                declaredLocals = new HashSet<>(localsBefore);
                elseBlock = new ArrayList<>();
                elseBlock.add(elif);
            } else if (matchIdent("else")) {
                expect(TokKind.COLON);
                elseBlock = parseBlock();
                declaredLocals = new HashSet<>(localsBefore);
            }
            return new IfStatement(condition, thenBlock, elseBlock, location);
        }

        /**
         * The integer value of a literal expression, or {@code null} when it
         * is not one.
         *
         * <p>A negative literal arrives as a unary minus over a positive one,
         * so both shapes have to be walked — the same walk ANF lowering does,
         * for the same reason (N-138).
         */
        private static BigInteger literalIntValue(Expression expr) {
            if (expr instanceof BigIntLiteral lit) return lit.value();
            if (expr instanceof UnaryExpr un && un.op() == Expression.UnaryOp.NEG) {
                BigInteger inner = literalIntValue(un.operand());
                return inner == null ? null : inner.negate();
            }
            return null;
        }

        Statement parseFor(SourceLocation location) {
            expectIdent("for");
            Token varTok = expect(TokKind.IDENT);
            if (varTok.value.equals("self")) { // F-0466
                errors.add(LexDiag.at(fileName, varTok.line, varTok.col,
                    "'self' is the contract and cannot be a loop variable"));
            }
            String varName = idents.declare(varTok.value, pyConvertName(varTok.value));
            // F-0428: Python keeps the loop variable bound after the loop;
            // Rúnar scopes it to the body. A loop variable that names an
            // existing local or parameter would leave reads after the loop
            // on the old value: refuse it.
            if (declaredLocals.contains(varName) || methodParams.contains(varName)) {
                errors.add(LexDiag.at(fileName, varTok.line, varTok.col,
                    LexDiag.loopVariableRebind(varTok.value)));
            } else {
                loopVars.add(new Object[] {varName, varTok.value, varTok.line, varTok.col});
            }

            expectIdent("in");
            expectIdent("range");
            expect(TokKind.LPAREN);

            // range(n), range(a, b), or range(a, b, step) with step in {1, -1}.
            //
            // The third argument is what lets the Python surface spell a
            // COUNTDOWN. Until it existed, `range` was the surface's only loop
            // syntax and it could only ascend, so `step = -1` — a shape the
            // ANF loop node has carried since issue #121 and every tier lowers
            // — was unreachable from Python, and no fixture could exercise it
            // across all nine surfaces.
            //
            // Only ±1 is accepted: the ANF loop node synthesizes iteration k
            // as `start + k*step` with a unit step, so `range(0, 10, 2)` has
            // no representation. Refusing it is the same rule the for-header
            // surfaces enforce on `i += 2` (N-061), in Python's spelling.
            Expression first = parseExpression();
            Expression initExpr;
            Expression limitExpr;
            boolean descending = false;
            if (match(TokKind.COMMA)) {
                initExpr = first;
                limitExpr = parseExpression();
                if (match(TokKind.COMMA)) {
                    BigInteger step = literalIntValue(parseExpression());
                    if (BigInteger.ONE.equals(step)) {
                        descending = false;
                    } else if (BigInteger.valueOf(-1).equals(step)) {
                        descending = true;
                    } else {
                        errors.add(RANGE_STEP_DIAGNOSTIC);
                    }
                }
            } else {
                initExpr = new BigIntLiteral(BigInteger.ZERO);
                limitExpr = first;
            }
            expect(TokKind.RPAREN);
            expect(TokKind.COLON);

            // N-046: the loop variable and the body's first bindings are
            // body-local; a rebinding of the loop variable inside the body is
            // an assignment.
            Set<String> localsBeforeBody = new HashSet<>(declaredLocals);
            declaredLocals.add(varName);
            List<Statement> body = parseBlock();
            declaredLocals = localsBeforeBody;

            VariableDeclStatement init = new VariableDeclStatement(
                varName,
                new PrimitiveType(PrimitiveTypeName.BIGINT),
                initExpr,
                location
            );
            // `range` is half-open at BOTH ends: `range(5, 1, -1)` yields
            // 5, 4, 3, 2, so the descending guard is `i > stop`, exactly as
            // `<` is for ascending.
            BinaryExpr condition = new BinaryExpr(
                descending ? Expression.BinaryOp.GT : Expression.BinaryOp.LT,
                new Identifier(varName),
                limitExpr
            );
            ExpressionStatement update = new ExpressionStatement(
                descending
                    ? new DecrementExpr(new Identifier(varName), false)
                    : new IncrementExpr(new Identifier(varName), false),
                location
            );

            return new ForStatement(init, condition, update, body, location);
        }

        Statement parseReturn(SourceLocation location) {
            expectIdent("return");
            Expression value = null;
            if (!check(TokKind.NEWLINE) && !check(TokKind.DEDENT) && !check(TokKind.EOF)) {
                value = parseExpression();
            }
            skipNewlines();
            return new ReturnStatement(value, location);
        }

        Statement parseExprOrAssign(SourceLocation location) {
            // Variable declaration: name: Type [ = expr ]
            if (peek().kind == TokKind.IDENT
                && pos + 1 < tokens.size()
                && tokens.get(pos + 1).kind == TokKind.COLON) {
                Token nameTok = advance();
                String varName = idents.declare(nameTok.value, pyConvertName(nameTok.value));
                expect(TokKind.COLON);
                TypeNode typeNode = parseTypeAnnotation();
                Expression init;
                if (match(TokKind.ASSIGN)) {
                    init = parseExpression();
                } else {
                    // F-0260: a bare annotation `fee: Bigint` binds nothing in
                    // Python and is refused (spec/grammar.md requires an
                    // initializer); the zero placeholder only keeps the AST
                    // well-formed after the error.
                    addError(LexDiag.missingInitializer(location, nameTok.value));
                    init = new BigIntLiteral(BigInteger.ZERO);
                }
                skipNewlines();
                // N-046: rebinding a local of this method is an assignment in Python.
                return bindLocal(varName, nameTok.value, typeNode, init, location);
            }

            Token targetTok = peek();
            Expression expr = parseExpression();
            if (expr == null) {
                advance();
                skipNewlines();
                return null;
            }

            // Assignment: target = value
            if (match(TokKind.ASSIGN)) {
                Expression value = parseExpression();
                skipNewlines();
                if (expr instanceof Identifier id) {
                    if (targetTok.kind == TokKind.IDENT) idents.declare(targetTok.value, id.name());
                    // N-046: rebinding a local of this method is an assignment
                    // in Python (function-scoped).
                    return bindLocal(id.name(), targetTok.kind == TokKind.IDENT ? targetTok.value : id.name(),
                        null, value, location);
                }
                return new AssignmentStatement(expr, value, location);
            }

            // Compound assignments: +=, -=, *=, /= (incl. //=), %=
            Expression.BinaryOp compoundOp = null;
            TokKind compoundKind = null;
            if (check(TokKind.PLUSEQ)) { compoundOp = Expression.BinaryOp.ADD; compoundKind = TokKind.PLUSEQ; }
            else if (check(TokKind.MINUSEQ)) { compoundOp = Expression.BinaryOp.SUB; compoundKind = TokKind.MINUSEQ; }
            else if (check(TokKind.STAREQ)) { compoundOp = Expression.BinaryOp.MUL; compoundKind = TokKind.STAREQ; }
            else if (check(TokKind.SLASHEQ)) { compoundOp = Expression.BinaryOp.DIV; compoundKind = TokKind.SLASHEQ; }
            else if (check(TokKind.PERCENTEQ)) { compoundOp = Expression.BinaryOp.MOD; compoundKind = TokKind.PERCENTEQ; }
            if (compoundOp != null) {
                advance(); // consume operator
                Expression right = parseExpression();
                skipNewlines();
                Expression value = new BinaryExpr(compoundOp, expr, right);
                return new AssignmentStatement(expr, value, location);
            }

            skipNewlines();
            return new ExpressionStatement(expr, location);
        }

        // -- Expression parsing ----------------------------------------------

        Expression parseExpression() {
            return nest.nested(this::parseTernary);
        }

        Expression parseTernary() {
            Expression expr = parseOr();
            if (checkIdent("if")) {
                advance();
                Expression condition = parseOr();
                expectIdent("else");
                Expression alternate = nest.nested(this::parseTernary);
                return new TernaryExpr(condition, expr, alternate);
            }
            return expr;
        }

        Expression parseOr() {
            SourceLocation start = loc();
            Expression left = parseAnd();
            while (match(TokKind.PIPEPIPE)) {
                Expression right = parseAnd();
                left = new BinaryExpr(Expression.BinaryOp.OR, left, right, start);
            }
            return left;
        }

        Expression parseAnd() {
            SourceLocation start = loc();
            Expression left = parseNot();
            while (match(TokKind.AMPAMP)) {
                Expression right = parseNot();
                left = new BinaryExpr(Expression.BinaryOp.AND, left, right, start);
            }
            return left;
        }

        Expression parseNot() {
            SourceLocation opLoc = loc();
            if (match(TokKind.BANG)) {
                Expression operand = nest.nested(this::parseNot);
                return new UnaryExpr(Expression.UnaryOp.NOT, operand, opLoc);
            }
            return parseBitwiseOr();
        }

        Expression parseBitwiseOr() {
            SourceLocation start = loc();
            Expression left = parseBitwiseXor();
            while (match(TokKind.PIPE)) {
                Expression right = parseBitwiseXor();
                left = new BinaryExpr(Expression.BinaryOp.BIT_OR, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseXor() {
            SourceLocation start = loc();
            Expression left = parseBitwiseAnd();
            while (match(TokKind.CARET)) {
                Expression right = parseBitwiseAnd();
                left = new BinaryExpr(Expression.BinaryOp.BIT_XOR, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseAnd() {
            SourceLocation start = loc();
            Expression left = parseEquality();
            while (match(TokKind.AMP)) {
                Expression right = parseEquality();
                left = new BinaryExpr(Expression.BinaryOp.BIT_AND, left, right, start);
            }
            return left;
        }

        /**
         * F-0916: Python reads {@code a == b == c} as {@code a == b and b == c},
         * with all comparison operators on one level; this parser folds left
         * over two levels. A second comparison operator in one unparenthesised
         * comparison is refused. noteRelational and noteEquality run before
         * every token of their loops.
         */
        Token noteRelational(Token first) {
            Token t = peek();
            if (t.kind != TokKind.LT && t.kind != TokKind.LTEQ && t.kind != TokKind.GT && t.kind != TokKind.GTEQ) {
                lastRelational = first;
                return first;
            }
            if (first == null) return t;
            refuseChain(t);
            return first;
        }

        int noteEquality(int count) {
            Token rel = lastRelational;
            lastRelational = null;
            Token t = peek();
            boolean isEq = t.kind == TokKind.EQEQ || t.kind == TokKind.NOTEQ;
            if (isEq && (count > 0 || rel != null)) refuseChain(t);
            else if (count > 0 && rel != null) refuseChain(rel);
            return isEq ? count + 1 : count;
        }

        void refuseChain(Token t) {
            errors.add(LexDiag.at(fileName, t.line, t.col, LexDiag.PY_CHAINED_COMPARISON));
        }

        Expression parseEquality() {
            SourceLocation start = loc();
            Expression left = parseComparison();
            int count = 0;
            while (true) {
                count = noteEquality(count);
                if (match(TokKind.EQEQ)) {
                    Expression right = parseComparison();
                    left = new BinaryExpr(Expression.BinaryOp.EQ, left, right, start);
                } else if (match(TokKind.NOTEQ)) {
                    Expression right = parseComparison();
                    left = new BinaryExpr(Expression.BinaryOp.NEQ, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseComparison() {
            SourceLocation start = loc();
            Expression left = parseShift();
            Token first = null;
            while (true) {
                first = noteRelational(first);
                if (match(TokKind.LT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LT, left, right, start);
                } else if (match(TokKind.LTEQ)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LE, left, right, start);
                } else if (match(TokKind.GT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.GT, left, right, start);
                } else if (match(TokKind.GTEQ)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.GE, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseShift() {
            SourceLocation start = loc();
            Expression left = parseAdditive();
            while (true) {
                if (match(TokKind.LSHIFT)) {
                    Expression right = parseAdditive();
                    left = new BinaryExpr(Expression.BinaryOp.SHL, left, right, start);
                } else if (match(TokKind.RSHIFT)) {
                    Expression right = parseAdditive();
                    left = new BinaryExpr(Expression.BinaryOp.SHR, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseAdditive() {
            SourceLocation start = loc();
            Expression left = parseMultiplicative();
            while (true) {
                if (match(TokKind.PLUS)) {
                    Expression right = parseMultiplicative();
                    left = new BinaryExpr(Expression.BinaryOp.ADD, left, right, start);
                } else if (match(TokKind.MINUS)) {
                    Expression right = parseMultiplicative();
                    left = new BinaryExpr(Expression.BinaryOp.SUB, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseMultiplicative() {
            SourceLocation start = loc();
            Expression left = parseUnary();
            while (true) {
                if (match(TokKind.STAR)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.MUL, left, right, start);
                } else if (match(TokKind.SLASHSLASH)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.DIV, left, right, start);
                } else if (match(TokKind.SLASH)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.DIV, left, right, start);
                } else if (match(TokKind.PERCENT)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.MOD, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseUnary() {
            SourceLocation opLoc = loc();
            if (match(TokKind.MINUS)) {
                Expression operand = nest.nested(this::parseUnary);
                return new UnaryExpr(Expression.UnaryOp.NEG, operand, opLoc);
            }
            if (match(TokKind.TILDE)) {
                Expression operand = nest.nested(this::parseUnary);
                return new UnaryExpr(Expression.UnaryOp.BIT_NOT, operand, opLoc);
            }
            if (match(TokKind.BANG)) {
                Expression operand = nest.nested(this::parseUnary);
                return new UnaryExpr(Expression.UnaryOp.NOT, operand, opLoc);
            }
            return parsePower();
        }

        Expression parsePower() {
            Expression base = parsePostfix();
            if (match(TokKind.STARSTAR)) {
                // F-213 A4: the right operand recurses outside parseExpression.
                Expression exp = nest.nested(this::parseUnary);
                return new CallExpr(new Identifier("pow"), List.of(base, exp));
            }
            return base;
        }

        Expression parsePostfix() {
            Expression expr = parsePrimary();
            while (true) {
                if (match(TokKind.DOT)) {
                    Token propTok = expect(TokKind.IDENT);
                    String propName = pyConvertName(propTok.value);
                    if (check(TokKind.LPAREN)) {
                        List<Expression> args = parseCallArgs();
                        if (expr instanceof Identifier id && id.name().equals("self")) {
                            expr = new CallExpr(
                                new MemberExpr(new Identifier("this"), propName),
                                args
                            );
                        } else {
                            expr = new CallExpr(new MemberExpr(expr, propName), args);
                        }
                    } else {
                        if (expr instanceof Identifier id && id.name().equals("self")) {
                            expr = new PropertyAccessExpr(propName);
                        } else {
                            expr = new MemberExpr(expr, propName);
                        }
                    }
                } else if (match(TokKind.LBRACKET)) {
                    Expression index = parseExpression();
                    expect(TokKind.RBRACKET);
                    expr = new IndexAccessExpr(expr, index);
                } else if (match(TokKind.LPAREN)) {
                    List<Expression> args = new ArrayList<>();
                    while (!check(TokKind.RPAREN) && !check(TokKind.EOF)) {
                        args.add(parseExpression());
                        if (!match(TokKind.COMMA)) break;
                    }
                    expect(TokKind.RPAREN);
                    expr = new CallExpr(expr, args);
                } else {
                    break;
                }
            }
            return expr;
        }

        Expression parsePrimary() {
            Token tok = peek();

            if (tok.kind == TokKind.NUMBER) {
                advance();
                return numberLiteral(tok.value);
            }

            if (tok.kind == TokKind.STRING) {
                advance();
                return new ByteStringLiteral(tok.value, new SourceLocation(fileName, tok.line, tok.col));
            }

            if (tok.kind == TokKind.IDENT) {
                advance();
                String name = tok.value;
                if (name.equals("true") || name.equals("false")) {
                    addError(LexDiag.at(fileName, tok.line, tok.col, LexDiag.PY_LOWERCASE_BOOL));
                }
                if (name.equals("True") || name.equals("true")) return new BoolLiteral(true);
                if (name.equals("False") || name.equals("false")) return new BoolLiteral(false);
                if (name.equals("None")) {
                    // X-0014: None as a value is refused (it used to read as
                    // 0); the zero placeholder only keeps the AST well-formed.
                    addError(LexDiag.at(fileName, tok.line, tok.col, LexDiag.PY_NONE_VALUE));
                    return new BigIntLiteral(BigInteger.ZERO);
                }
                if (name.equals("self")) return new Identifier("self");
                if (name.equals("super")) return new Identifier("super");

                // bytes.fromhex("dead") special form
                if (name.equals("bytes") && check(TokKind.DOT)) {
                    return parseBytesMethod();
                }

                String converted = pyConvertName(name);
                if (check(TokKind.LPAREN)) {
                    List<Expression> args = parseCallArgs();
                    return new CallExpr(new Identifier(converted, new SourceLocation(fileName, tok.line, tok.col)), args);
                }
                return new Identifier(converted, new SourceLocation(fileName, tok.line, tok.col));
            }

            if (tok.kind == TokKind.LPAREN) {
                advance();
                Expression e = parseExpression();
                expect(TokKind.RPAREN);
                return e;
            }

            if (tok.kind == TokKind.LBRACKET) {
                return parseArrayLiteral();
            }

            addError("line " + tok.line + ": unexpected token " + repr(tok.value));
            advance();
            return new BigIntLiteral(BigInteger.ZERO);
        }

        Expression parseBytesMethod() {
            expect(TokKind.DOT);
            Token methodTok = expect(TokKind.IDENT);
            if (methodTok.value.equals("fromhex")) {
                expect(TokKind.LPAREN);
                Token strTok = peek();
                SourceLocation strLoc = new SourceLocation(fileName, strTok.line, strTok.col);
                // F-0432: only a str literal. A bytes literal used to be taken
                // as hex text (CPython raises TypeError); anything else is
                // refused too.
                if (strTok.kind != TokKind.STRING || strTok.isBytes) {
                    errors.add(LexDiag.at(fileName, strTok.line, strTok.col, LexDiag.PY_FROMHEX_STRING_LITERAL));
                    if (strTok.kind != TokKind.RPAREN) advance();
                    expect(TokKind.RPAREN);
                    return new ByteStringLiteral("", strLoc);
                }
                advance();
                expect(TokKind.RPAREN);
                return new ByteStringLiteral(strTok.value, strLoc);
            }
            if (check(TokKind.LPAREN)) {
                List<Expression> args = parseCallArgs();
                return new CallExpr(
                    new MemberExpr(new Identifier("bytes"), methodTok.value),
                    args
                );
            }
            return new MemberExpr(new Identifier("bytes"), methodTok.value);
        }

        Expression parseArrayLiteral() {
            expect(TokKind.LBRACKET);
            List<Expression> elements = new ArrayList<>();
            while (!check(TokKind.RBRACKET) && !check(TokKind.EOF)) {
                elements.add(parseExpression());
                if (!match(TokKind.COMMA)) break;
            }
            expect(TokKind.RBRACKET);
            return new ArrayLiteralExpr(elements);
        }

        List<Expression> parseCallArgs() {
            expect(TokKind.LPAREN);
            List<Expression> args = new ArrayList<>();
            while (!check(TokKind.RPAREN) && !check(TokKind.EOF)) {
                args.add(parseExpression());
                if (!match(TokKind.COMMA)) break;
            }
            expect(TokKind.RPAREN);
            return args;
        }
    }

    // -----------------------------------------------------------------
    // Number parsing helper
    // -----------------------------------------------------------------

    private static Expression numberLiteral(String s) {
        try {
            return new BigIntLiteral(parseBigIntFlexible(s));
        } catch (NumberFormatException e) {
            return new BigIntLiteral(BigInteger.ZERO);
        }
    }

    /** Parses 0x / 0X hex prefixes as well as plain base-10. Mirrors {@code int(s, 0)}. */
    private static BigInteger parseBigIntFlexible(String s) {
        if (s.startsWith("0x") || s.startsWith("0X")) {
            return new BigInteger(s.substring(2), 16);
        }
        if (s.isEmpty()) return BigInteger.ZERO;
        return new BigInteger(s);
    }

    private static int parseIntFlexible(String s) {
        if (s.startsWith("0x") || s.startsWith("0X")) {
            return Integer.parseInt(s.substring(2), 16);
        }
        return Integer.parseInt(s);
    }
}
