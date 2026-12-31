package runar.compiler.frontend;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.BoolLiteral;
import runar.compiler.ir.ast.ByteStringLiteral;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.CustomType;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IncrementExpr;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MemberExpr;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.ParamNode;
import runar.compiler.ir.ast.ParentClass;
import runar.compiler.ir.ast.FixedArrayType;
import runar.compiler.ir.ast.PrimitiveType;
import runar.compiler.ir.ast.PrimitiveTypeName;
import runar.compiler.ir.ast.PropertyAccessExpr;
import runar.compiler.ir.ast.PropertyNode;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.SourceLocation;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TypeNode;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;
import runar.compiler.passes.SighashDirective;

/**
 * Move-style ({@code .runar.move}) parser for the Rúnar Java compiler.
 *
 * <p>Hand-rolled tokenizer + recursive-descent parser ported from
 * {@code compilers/python/runar_compiler/frontend/parser_move.py} (and the
 * Go reference at {@code compilers/go/frontend/parser_move.go}). All six
 * compilers must produce byte-identical Rúnar AST for the same source.
 */
public final class MoveParser {

    private MoveParser() {}

    // ---------------------------------------------------------------
    // Public API
    // ---------------------------------------------------------------

    /** Parse a {@code .runar.move} source file into a Rúnar contract AST. */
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
        List<String> lex = new ArrayList<>();
        List<Token> tokens = tokenize(source, filename, lex);
        // F-011: refuse an unterminated literal before parsing what follows it.
        if (!lex.isEmpty()) throw new ParseException(String.join("; ", lex));
        Parser p = new Parser(tokens, filename);
        // F-213: measures (A) and (B).
        ContractNode contract = SourceNesting.guard(p::parseModule, ParseException::new);
        String collision = p.idents.message();
        if (collision != null) p.errors.add(collision);
        if (!p.errors.isEmpty()) {
            throw new ParseException(String.join("; ", p.errors));
        }
        return contract;
    }

    // ---------------------------------------------------------------
    // Token kinds
    // ---------------------------------------------------------------

    private enum Kind {
        EOF, IDENT, NUMBER, STRING,
        LBRACE, RBRACE, LPAREN, RPAREN, LBRACKET, RBRACKET,
        SEMICOLON, COMMA, DOT, COLON, COLONCOLON,
        ASSIGN, EQEQ, NOTEQ,
        LT, LTEQ, GT, GTEQ,
        PLUS, MINUS, STAR, SLASH, PERCENT,
        BANG, TILDE,
        AMP, PIPE, CARET,
        AMPAMP, PIPEPIPE,
        PLUSPLUS, MINUSMINUS,
        PLUSEQ, MINUSEQ, STAREQ, SLASHEQ, PERCENTEQ,
        QUESTION, ARROW,
        SHL, SHR,
        /** N-093: {@code #} directly before {@code [} (an attribute opener). */
        HASH
    }

    /**
     * N-093: one parsed {@code #[...]} attribute (see {@code parseAttributes}).
     * {@code kind} is {@code "embed_always"} or {@code "sighash"}; {@code flags}
     * is the sighash flag text, {@code null} when malformed.
     */
    private record MoveAttribute(String kind, String flags) {}

    private record Token(Kind kind, String value, int line, int column) {}

    // ---------------------------------------------------------------
    // Tokenizer
    // ---------------------------------------------------------------

    private static List<Token> tokenize(String source, String filename, List<String> lex) {
        List<Token> out = new ArrayList<>();
        int i = 0;
        int n = source.length();
        int line = 1;
        int col = 0;

        while (i < n) {
            char ch = source.charAt(i);

            if (ch == '\n') {
                line++;
                col = 0;
                i++;
                continue;
            }
            if (ch == '\r') {
                i++;
                if (i < n && source.charAt(i) == '\n') {
                    i++;
                }
                line++;
                col = 0;
                continue;
            }

            if (ch == ' ' || ch == '\t') {
                i++;
                col++;
                continue;
            }

            // Single-line comment //
            if (ch == '/' && i + 1 < n && source.charAt(i + 1) == '/') {
                while (i < n && source.charAt(i) != '\n') {
                    i++;
                }
                continue;
            }

            // Multi-line comment /* ... */. F-0183: block comments nest, as in
            // the Move compiler: each `/*` opens a level and each `*/` closes
            // one, so a function commented out around an inner comment stays
            // commented out. A comment still open at end of file is refused.
            if (ch == '/' && i + 1 < n && source.charAt(i + 1) == '*') {
                int openLine = line;
                int openCol = col;
                i += 2;
                col += 2;
                int depth = 1;
                while (depth > 0 && i < n) {
                    if (i + 1 < n && source.charAt(i) == '/' && source.charAt(i + 1) == '*') {
                        depth++;
                        i += 2;
                        col += 2;
                        continue;
                    }
                    if (i + 1 < n && source.charAt(i) == '*' && source.charAt(i + 1) == '/') {
                        depth--;
                        i += 2;
                        col += 2;
                        continue;
                    }
                    if (source.charAt(i) == '\n') {
                        line++;
                        col = 0;
                    } else {
                        col++;
                    }
                    i++;
                }
                if (depth > 0) {
                    lex.add(LexDiag.at(filename, openLine, openCol, LexDiag.UNTERMINATED_BLOCK_COMMENT));
                }
                continue;
            }

            int startCol = col;

            // String literals (" or ')
            if (ch == '"' || ch == '\'') {
                char quote = ch;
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
                    // N-019: this surface has no quoted literal; a terminated one
                    // is refused as an unexpected character (as the TS reference).
                    lex.add(LexDiag.at(filename, line, startCol, "Unexpected character '" + quote + "'"));
                } else {
                    lex.add(LexDiag.at(filename, line, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                }
                out.add(new Token(Kind.STRING, val, line, startCol));
                continue;
            }

            // Numbers
            if (ch >= '0' && ch <= '9') {
                if (ch == '0' && i + 1 < n && source.charAt(i + 1) == 'x') {
                    // F-026: a lowercase `0x` is a ByteString literal on this
                    // surface, whatever its length (as the TS reference).
                    i += 2;
                    col += 2;
                    int hexStart = i;
                    while (i < n && isHexDigit(source.charAt(i))) {
                        i++;
                        col++;
                    }
                    out.add(new Token(Kind.STRING, source.substring(hexStart, i), line, startCol));
                    continue;
                }
                // F-026: the whole glued [0-9A-Za-z_] run is one Move literal.
                IntLiteral.Scan sc = IntLiteral.lex("move", source, i, lex, filename, line, startCol);
                col += sc.end() - i;
                i = sc.end();
                out.add(new Token(Kind.NUMBER, sc.value(), line, startCol));
                continue;
            }

            // Identifiers and keywords
            if (isIdentStart(ch)) {
                int start = i;
                while (i < n && isIdentPart(source.charAt(i))) {
                    i++;
                    col++;
                }
                if (i < n && source.charAt(i) == '!') {
                    out.add(new Token(Kind.IDENT, source.substring(start, i) + "!", line, startCol));
                    i++;
                    col++;
                    continue;
                }
                out.add(new Token(Kind.IDENT, source.substring(start, i), line, startCol));
                continue;
            }

            // N-093: `#[` opens an attribute (`#[embed_always]`,
            // `#[sighash(...)]`). A `#` not followed by `[` is refused below
            // like any unknown character.
            if (ch == '#' && i + 1 < n && source.charAt(i + 1) == '[') {
                out.add(new Token(Kind.HASH, "#", line, startCol));
                i++;
                col++;
                continue;
            }

            // Two-character operators
            if (i + 1 < n) {
                String two = source.substring(i, i + 2);
                Kind k = TWO_CHAR_OPS.get(two);
                if (k != null) {
                    out.add(new Token(k, two, line, startCol));
                    i += 2;
                    col += 2;
                    continue;
                }
            }

            // Single-character operators
            Kind k1 = ONE_CHAR_OPS.get(ch);
            if (k1 != null) {
                out.add(new Token(k1, String.valueOf(ch), line, startCol));
                i++;
                col++;
                continue;
            }

            // N-214: an unrecognised character is refused, as the TS reference
            // does, rather than skipped: skipping compiled `a + § b` as `a + b`.
            lex.add(LexDiag.at(filename, line, startCol, "Unexpected character '" + ch + "'"));
            i++;
            col++;
        }

        out.add(new Token(Kind.EOF, "", line, col));
        return out;
    }

    private static boolean isHexDigit(char ch) {
        return (ch >= '0' && ch <= '9')
            || (ch >= 'a' && ch <= 'f')
            || (ch >= 'A' && ch <= 'F');
    }

    private static boolean isIdentStart(char ch) {
        // N-424: ASCII only, as the TS reference; a non-ASCII letter is refused
        // as an unexpected character.
        return LexDiag.isAsciiLetter(ch) || ch == '_';
    }

    private static boolean isIdentPart(char ch) {
        return LexDiag.isAsciiLetter(ch) || (ch >= '0' && ch <= '9') || ch == '_';
    }

    private static final Map<String, Kind> TWO_CHAR_OPS = Map.ofEntries(
        Map.entry("::", Kind.COLONCOLON),
        Map.entry("==", Kind.EQEQ),
        Map.entry("!=", Kind.NOTEQ),
        Map.entry("<=", Kind.LTEQ),
        Map.entry(">=", Kind.GTEQ),
        Map.entry("&&", Kind.AMPAMP),
        Map.entry("||", Kind.PIPEPIPE),
        Map.entry("++", Kind.PLUSPLUS),
        Map.entry("--", Kind.MINUSMINUS),
        Map.entry("+=", Kind.PLUSEQ),
        Map.entry("-=", Kind.MINUSEQ),
        Map.entry("*=", Kind.STAREQ),
        Map.entry("/=", Kind.SLASHEQ),
        Map.entry("%=", Kind.PERCENTEQ),
        Map.entry("->", Kind.ARROW),
        Map.entry("<<", Kind.SHL),
        Map.entry(">>", Kind.SHR)
    );

    private static final Map<Character, Kind> ONE_CHAR_OPS = Map.ofEntries(
        Map.entry('{', Kind.LBRACE),
        Map.entry('}', Kind.RBRACE),
        Map.entry('(', Kind.LPAREN),
        Map.entry(')', Kind.RPAREN),
        Map.entry('[', Kind.LBRACKET),
        Map.entry(']', Kind.RBRACKET),
        Map.entry(';', Kind.SEMICOLON),
        Map.entry(',', Kind.COMMA),
        Map.entry('.', Kind.DOT),
        Map.entry(':', Kind.COLON),
        Map.entry('=', Kind.ASSIGN),
        Map.entry('<', Kind.LT),
        Map.entry('>', Kind.GT),
        Map.entry('+', Kind.PLUS),
        Map.entry('-', Kind.MINUS),
        Map.entry('*', Kind.STAR),
        Map.entry('/', Kind.SLASH),
        Map.entry('%', Kind.PERCENT),
        Map.entry('!', Kind.BANG),
        Map.entry('~', Kind.TILDE),
        Map.entry('&', Kind.AMP),
        Map.entry('|', Kind.PIPE),
        Map.entry('^', Kind.CARET),
        Map.entry('?', Kind.QUESTION)
    );

    // ---------------------------------------------------------------
    // Name conversion: snake_case → camelCase
    // ---------------------------------------------------------------

    private static String snakeToCamel(String s) {
        // `-1` keeps trailing empty fields: without it `tmp_` split to ["tmp"]
        // and came back as `tmp_`, where the reference and the other five
        // tiers say `tmp` (F-017).
        String[] parts = s.split("_", -1);
        if (parts.length <= 1) {
            return s;
        }
        StringBuilder sb = new StringBuilder(parts[0]);
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i];
            if (!part.isEmpty()) {
                sb.append(Character.toUpperCase(part.charAt(0))).append(part.substring(1));
            }
        }
        return sb.toString();
    }

    // ---------------------------------------------------------------
    // Move builtin / type maps (mirrors parser_move.py exactly)
    // ---------------------------------------------------------------

    private static final Map<String, String> MOVE_BUILTIN_MAP = Map.<String, String>ofEntries(
        Map.entry("check_sig",       "checkSig"),
        Map.entry("check_multi_sig", "checkMultiSig"),
        Map.entry("check_preimage",  "checkPreimage"),
        Map.entry("hash_160",        "hash160"),
        Map.entry("hash_256",        "hash256"),
        Map.entry("sha_256",         "sha256"),
        Map.entry("ripemd_160",      "ripemd160"),
        Map.entry("num_2_bin",       "num2bin"),
        Map.entry("bin_2_num",       "bin2num"),
        Map.entry("reverse_bytes",   "reverseBytes"),
        Map.entry("hash160",         "hash160"),
        Map.entry("hash256",         "hash256"),
        Map.entry("sha256",          "sha256"),
        Map.entry("ripemd160",       "ripemd160"),
        Map.entry("num2bin",         "num2bin"),
        Map.entry("bin2num",         "bin2num"),
        Map.entry("abs",             "abs"),
        Map.entry("min",             "min"),
        Map.entry("max",             "max"),
        Map.entry("within",          "within"),
        Map.entry("len",             "len"),
        Map.entry("pack",            "pack"),
        Map.entry("unpack",          "unpack"),
        Map.entry("verify_wots",                   "verifyWOTS"),
        Map.entry("verifyWots",                    "verifyWOTS"),
        Map.entry("verifyWOTS",                    "verifyWOTS"),
        Map.entry("verify_wots_plus",              "verifyWOTSPlus"),
        Map.entry("verifyWotsPlus",                "verifyWOTSPlus"),
        Map.entry("verifyWOTSPlus",                "verifyWOTSPlus"),
        Map.entry("verify_slhdsa_sha2_128s",       "verifySLHDSA_SHA2_128s"),
        Map.entry("verify_slh_dsa_sha2_128s",      "verifySLHDSA_SHA2_128s"),
        Map.entry("verifySlhdsaSha2128s",          "verifySLHDSA_SHA2_128s"),
        Map.entry("verifySlhDsaSha2128s",          "verifySLHDSA_SHA2_128s"),
        Map.entry("verify_slhdsa_sha2_128f",       "verifySLHDSA_SHA2_128f"),
        Map.entry("verify_slh_dsa_sha2_128f",      "verifySLHDSA_SHA2_128f"),
        Map.entry("verifySlhdsaSha2128f",          "verifySLHDSA_SHA2_128f"),
        Map.entry("verifySlhDsaSha2128f",          "verifySLHDSA_SHA2_128f"),
        Map.entry("verify_slhdsa_sha2_192s",       "verifySLHDSA_SHA2_192s"),
        Map.entry("verify_slh_dsa_sha2_192s",      "verifySLHDSA_SHA2_192s"),
        Map.entry("verifySlhdsaSha2192s",          "verifySLHDSA_SHA2_192s"),
        Map.entry("verifySlhDsaSha2192s",          "verifySLHDSA_SHA2_192s"),
        Map.entry("verify_slhdsa_sha2_192f",       "verifySLHDSA_SHA2_192f"),
        Map.entry("verify_slh_dsa_sha2_192f",      "verifySLHDSA_SHA2_192f"),
        Map.entry("verifySlhdsaSha2192f",          "verifySLHDSA_SHA2_192f"),
        Map.entry("verifySlhDsaSha2192f",          "verifySLHDSA_SHA2_192f"),
        Map.entry("verify_slhdsa_sha2_256s",       "verifySLHDSA_SHA2_256s"),
        Map.entry("verify_slh_dsa_sha2_256s",      "verifySLHDSA_SHA2_256s"),
        Map.entry("verifySlhdsaSha2256s",          "verifySLHDSA_SHA2_256s"),
        Map.entry("verifySlhDsaSha2256s",          "verifySLHDSA_SHA2_256s"),
        Map.entry("verify_slhdsa_sha2_256f",       "verifySLHDSA_SHA2_256f"),
        Map.entry("verify_slh_dsa_sha2_256f",      "verifySLHDSA_SHA2_256f"),
        Map.entry("verifySlhdsaSha2256f",          "verifySLHDSA_SHA2_256f"),
        Map.entry("verifySlhDsaSha2256f",          "verifySLHDSA_SHA2_256f"),
        Map.entry("p256_add",               "p256Add"),
        Map.entry("p256_mul",               "p256Mul"),
        Map.entry("p256_mul_gen",           "p256MulGen"),
        Map.entry("p256_negate",            "p256Negate"),
        Map.entry("p256_on_curve",          "p256OnCurve"),
        Map.entry("p256_encode_compressed", "p256EncodeCompressed"),
        Map.entry("verify_ecdsa_p256",      "verifyECDSA_P256"),
        Map.entry("p384_add",               "p384Add"),
        Map.entry("p384_mul",               "p384Mul"),
        Map.entry("p384_mul_gen",           "p384MulGen"),
        Map.entry("p384_negate",            "p384Negate"),
        Map.entry("p384_on_curve",          "p384OnCurve"),
        Map.entry("p384_encode_compressed", "p384EncodeCompressed"),
        Map.entry("verify_ecdsa_p384",      "verifyECDSA_P384"),
        // Pre-camelCased forms also accepted (matches the canonical TS Move
        // parser, whose regex preserves the literal `_P` boundary).
        Map.entry("verifyECDSA_P256",       "verifyECDSA_P256"),
        Map.entry("verifyECDSA_P384",       "verifyECDSA_P384")
    );

    private static String mapBuiltin(String name) {
        String mapped = MOVE_BUILTIN_MAP.get(name);
        if (mapped != null) {
            return mapped;
        }
        return snakeToCamel(name);
    }

    private static TypeNode mapType(String name) {
        if (name.equals("u64") || name.equals("u128") || name.equals("u256")
            || name.equals("Int") || name.equals("Bigint")) {
            return new PrimitiveType(PrimitiveTypeName.BIGINT);
        }
        if (name.equals("bool") || name.equals("Bool")) {
            return new PrimitiveType(PrimitiveTypeName.BOOLEAN);
        }
        // R-183: `Bytes` and `address` are accepted here for parity with the
        // other six tiers' Move type tables.
        if (name.equals("vector") || name.equals("Bytes")) {
            return new PrimitiveType(PrimitiveTypeName.BYTE_STRING);
        }
        if (name.equals("address")) {
            return new PrimitiveType(PrimitiveTypeName.ADDR);
        }
        String camel = snakeToCamel(name);
        try {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(camel));
        } catch (IllegalArgumentException ignored) {
            // not a primitive in canonical form
        }
        try {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(name));
        } catch (IllegalArgumentException ignored) {
            // not a primitive in original form
        }
        return new CustomType(camel);
    }

    // ---------------------------------------------------------------
    // Parser
    // ---------------------------------------------------------------

    private static final class Parser {
        final List<Token> tokens;
        final String filename;
        int pos = 0;
        final List<String> errors = new ArrayList<>();
        /** F-213 measure (A): parse nesting. */
        final SourceNesting.Counter nest = new SourceNesting.Counter();
        /** F-017: declared (spelling, Rúnar name) pairs. */
        final IdentifierCollision.Declared idents = new IdentifierCollision.Declared();

        Parser(List<Token> tokens, String filename) {
            this.tokens = tokens;
            this.filename = filename;
        }

        // -- token helpers ---------------------------------------------------

        Token peek() {
            if (pos < tokens.size()) {
                return tokens.get(pos);
            }
            return new Token(Kind.EOF, "", 0, 0);
        }

        Token advance() {
            Token t = peek();
            if (pos < tokens.size()) {
                pos++;
            }
            return t;
        }

        Token expect(Kind k) {
            Token t = advance();
            if (t.kind() != k) {
                errors.add("line " + t.line() + ": expected token kind " + k
                    + ", got " + t.kind() + " (" + repr(t.value()) + ")");
            }
            return t;
        }

        Token expectIdent(String value) {
            Token t = advance();
            if (t.kind() != Kind.IDENT || !t.value().equals(value)) {
                errors.add("line " + t.line() + ": expected '" + value
                    + "', got " + repr(t.value()));
            }
            return t;
        }

        boolean check(Kind k) {
            return peek().kind() == k;
        }

        boolean checkIdent(String value) {
            Token t = peek();
            return t.kind() == Kind.IDENT && t.value().equals(value);
        }

        boolean match(Kind k) {
            if (check(k)) {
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
            return new SourceLocation(filename, t.line(), t.column());
        }

        // -- module ----------------------------------------------------------

        ContractNode parseModule() throws ParseException {
            // F-0424: `use` lines go inside the module.
            while (checkIdent("use")) {
                SourceLocation l = loc();
                errors.add(LexDiag.at(l.file(), l.line(), l.column(), LexDiag.OUTSIDE_CONTRACT));
                skipUseDecl();
            }

            // `unsafe module Name { ... }` marks an UnsafeSmartContract --
            // the asm-escape-hatch base class. Plain `module Name { ... }`
            // infers SmartContract / StatefulSmartContract structurally as
            // before.
            boolean isUnsafe = matchIdent("unsafe");

            // N-490: the synthesized constructor is anchored at the first
            // struct's `struct` keyword (the `resource` token when it stands
            // alone), or at `module` when the contract declares no struct.
            SourceLocation ctorLoc = loc();
            boolean sawStruct = false;
            if (!matchIdent("module")) {
                throw new ParseException("expected 'module' keyword");
            }

            Token nameTok = expect(Kind.IDENT);
            String moduleName = nameTok.value();

            expect(Kind.LBRACE);

            List<PropertyNode> properties = new ArrayList<>();
            List<MethodNode> methods = new ArrayList<>();
            ParentClass parentClass = isUnsafe
                ? ParentClass.UNSAFE_SMART_CONTRACT
                : ParentClass.SMART_CONTRACT;
            int unknownEnd = -1; // where the last run of unknown tokens ended

            while (!check(Kind.RBRACE) && !check(Kind.EOF)) {
                // N-093: attributes before a function (`#[sighash(...)]`).
                // Anything else they precede reads neither directive, so each
                // one is refused.
                List<MoveAttribute> attrs = parseAttributes();
                if (!attrs.isEmpty() && !checkIdent("public") && !checkIdent("fun")) {
                    reportLostAttributes(attrs);
                }

                if (checkIdent("use")) {
                    skipUseDecl();
                    continue;
                }

                if (checkIdent("resource") || checkIdent("struct")) {
                    boolean isResource = checkIdent("resource");
                    SourceLocation kindLoc = loc();
                    if (isResource) {
                        advance();
                        if (checkIdent("struct")) kindLoc = loc();
                    }
                    if (!sawStruct) {
                        sawStruct = true;
                        ctorLoc = kindLoc;
                    } else {
                        errors.add(LexDiag.at(kindLoc.file(), kindLoc.line(), kindLoc.column(), LexDiag.MOVE_SECOND_STRUCT));
                    }
                    List<PropertyNode> props = parseStruct();
                    boolean anyMutable = false;
                    for (PropertyNode p : props) {
                        if (!p.readonly()) {
                            anyMutable = true;
                            break;
                        }
                    }
                    if (!isUnsafe && (isResource || anyMutable || namesStateful)) {
                        parentClass = ParentClass.STATEFUL_SMART_CONTRACT;
                    }
                    properties.addAll(props);
                    continue;
                }

                if (checkIdent("public") || checkIdent("fun")) {
                    FnResult r = parseFunction(attrs);
                    if (r.hasMut && !isUnsafe) {
                        parentClass = ParentClass.STATEFUL_SMART_CONTRACT;
                    }
                    methods.add(r.method);
                    continue;
                }

                // F-0424: one error for a run of unknown tokens.
                if (pos != unknownEnd) {
                    SourceLocation l = loc();
                    errors.add(LexDiag.at(l.file(), l.line(), l.column(), LexDiag.MOVE_UNKNOWN_ITEM));
                }
                advance();
                unknownEnd = pos;
            }

            expect(Kind.RBRACE);
            if (!check(Kind.EOF)) {
                SourceLocation l = loc();
                errors.add(LexDiag.at(l.file(), l.line(), l.column(), LexDiag.OUTSIDE_CONTRACT));
            }

            MethodNode constructor = buildConstructor(properties, ctorLoc);

            return new ContractNode(
                moduleName,
                parentClass,
                properties,
                constructor,
                methods,
                filename
            );
        }

        void skipUseDecl() {
            while (!check(Kind.SEMICOLON) && !check(Kind.EOF)) {
                advance();
            }
            match(Kind.SEMICOLON);
        }

        // -- struct ----------------------------------------------------------

        /** `struct C has StatefulSmartContract` (F-0455). */
        private boolean namesStateful = false;

        List<PropertyNode> parseStruct() {
            expectIdent("struct");

            expect(Kind.IDENT);

            if (checkIdent("has")) {
                advance();
                while (peek().kind() == Kind.IDENT || peek().kind() == Kind.COMMA) {
                    if (advance().value().equals("StatefulSmartContract")) namesStateful = true;
                }
            }

            expect(Kind.LBRACE);

            List<PropertyNode> props = new ArrayList<>();
            while (!check(Kind.RBRACE) && !check(Kind.EOF)) {
                // N-093: `#[embed_always]` before a field is the native
                // spelling of `@embedAlways`; `#[sighash(...)]` here annotates
                // nothing.
                boolean embedAlways = false;
                for (MoveAttribute attr : parseAttributes()) {
                    if (attr.kind().equals("embed_always")) embedAlways = true;
                    else reportLostAttributes(List.of(attr));
                }
                Token nameTok = expect(Kind.IDENT);
                String fieldName = idents.declare(nameTok.value(), snakeToCamel(nameTok.value()));

                expect(Kind.COLON);

                boolean isMut = check(Kind.AMP)
                    && pos + 1 < tokens.size()
                    && tokens.get(pos + 1).kind() == Kind.IDENT
                    && tokens.get(pos + 1).value().equals("mut");

                TypeNode typeNode = parseTypeNode();

                boolean readonly = !isMut;

                Expression initializer = null;
                if (match(Kind.ASSIGN)) {
                    initializer = parseExpression();
                }

                props.add(new PropertyNode(
                    fieldName,
                    typeNode,
                    readonly,
                    initializer,
                    loc(),
                    null,
                    embedAlways
                ));

                match(Kind.COMMA);
            }

            expect(Kind.RBRACE);
            return props;
        }

        String parseTypeName() {
            if (match(Kind.AMP)) {
                matchIdent("mut");
            }

            Token nameTok = expect(Kind.IDENT);
            String name = nameTok.value();

            while (match(Kind.COLONCOLON)) {
                Token nxt = expect(Kind.IDENT);
                name = nxt.value();
            }

            if (!name.equals("FixedArray") && check(Kind.LT)) {
                String msg = name.equals("vector") ? LexDiag.MOVE_NO_VECTOR : "type '" + name + "' takes no type arguments";
                errors.add(LexDiag.at(filename, nameTok.line(), nameTok.column(), msg));
            }

            if (match(Kind.LT)) {
                int depth = 1;
                while (depth > 0 && !check(Kind.EOF)) {
                    if (check(Kind.LT)) {
                        depth++;
                        advance();
                        continue;
                    }
                    if (check(Kind.GT)) {
                        depth--;
                        advance();
                        continue;
                    }
                    if (check(Kind.SHR)) {
                        // `>>` closes two nested generic argument lists.
                        depth -= 2;
                        if (depth < 0) depth = 0;
                        advance();
                        continue;
                    }
                    advance();
                }
            }

            return name;
        }

        /**
         * Move-style type parser that returns a TypeNode, with full nested
         * {@code FixedArray<T, N>} support. The lexer eagerly forms
         * {@code >>} as a shift token; {@link #consumeGenericClose()}
         * splits it back into two {@code >} when closing a nested
         * generic argument list.
         */
        TypeNode parseTypeNode() {
            if (match(Kind.AMP)) {
                matchIdent("mut");
            }

            Token nameTok = expect(Kind.IDENT);
            String name = nameTok.value();

            while (match(Kind.COLONCOLON)) {
                Token nxt = expect(Kind.IDENT);
                name = nxt.value();
            }

            if (name.equals("FixedArray") && check(Kind.LT)) {
                advance(); // <
                TypeNode inner = nest.nested(this::parseTypeNode);
                expect(Kind.COMMA);
                Token sizeTok = expect(Kind.NUMBER);
                int length;
                try {
                    length = Integer.parseInt(sizeTok.value());
                    if (length < 0) throw new NumberFormatException();
                } catch (NumberFormatException ex) {
                    errors.add("FixedArray length must be a non-negative integer literal, got '"
                        + sizeTok.value() + "'");
                    length = 0;
                }
                consumeGenericClose();
                return new FixedArrayType(inner, length);
            }

            if (name.equals("vector") && check(Kind.LT)) {
                errors.add(LexDiag.at(filename, nameTok.line(), nameTok.column(), LexDiag.MOVE_NO_VECTOR));
                advance();
                nest.nested(this::parseTypeNode);
                consumeGenericClose();
                return new PrimitiveType(PrimitiveTypeName.BYTE_STRING);
            }

            // F-0723: no other type takes arguments. Skip them after the error.
            if (check(Kind.LT)) {
                errors.add(LexDiag.at(filename, nameTok.line(), nameTok.column(), "type '" + name + "' takes no type arguments"));
                advance();
                int depth = 1;
                while (depth > 0 && !check(Kind.EOF)) {
                    if (check(Kind.LT)) {
                        depth++;
                        advance();
                        continue;
                    }
                    if (check(Kind.GT)) {
                        depth--;
                        advance();
                        continue;
                    }
                    if (check(Kind.SHR)) {
                        depth -= 2;
                        if (depth < 0) depth = 0;
                        advance();
                        continue;
                    }
                    advance();
                }
            }

            return mapType(name);
        }

        /**
         * Close a generic-argument list. Accepts either a plain {@code >}
         * or splits a {@code >>} shift token in place into two {@code >}
         * so an enclosing close can consume the remaining half.
         */
        private void consumeGenericClose() {
            if (check(Kind.GT)) {
                advance();
                return;
            }
            if (check(Kind.SHR)) {
                // Rewrite the current `>>` to `>` in place.
                Token tok = tokens.get(pos);
                tokens.set(pos, new Token(Kind.GT, ">", tok.line(), tok.column() + 1));
                return;
            }
            expect(Kind.GT);
        }

        // -- function --------------------------------------------------------

        private record FnResult(MethodNode method, boolean hasMut) {}

        /**
         * N-093: parse {@code #[...]} attributes. Only {@code #[embed_always]}
         * and {@code #[sighash(FLAGS)]} exist; any other attribute is refused
         * (it would otherwise be ignored). For {@code sighash}, the flags are
         * the {@code |}-joined identifier list, or {@code null} when the
         * parentheses hold anything else or are missing. Mirrors
         * parseAttributes in the TS reference (01-parse-move.ts).
         */
        List<MoveAttribute> parseAttributes() {
            List<MoveAttribute> attrs = new ArrayList<>();
            while (check(Kind.HASH)) {
                advance();
                expect(Kind.LBRACKET);
                String name = check(Kind.IDENT) ? advance().value() : "";
                String flags = null;
                boolean hasArgs = false;
                if (check(Kind.LPAREN)) {
                    hasArgs = true;
                    advance();
                    StringBuilder text = new StringBuilder();
                    boolean ok = true;
                    int depth = 1;
                    while (!check(Kind.EOF)) {
                        Token t = peek();
                        if (t.kind() == Kind.LPAREN) depth++;
                        if (t.kind() == Kind.RPAREN && --depth == 0) break;
                        if (t.kind() == Kind.IDENT) text.append(t.value());
                        else if (t.kind() == Kind.PIPE) text.append('|');
                        else ok = false;
                        advance();
                    }
                    expect(Kind.RPAREN);
                    flags = ok ? text.toString() : null;
                }
                while (!check(Kind.RBRACKET) && !check(Kind.EOF)) advance();
                expect(Kind.RBRACKET);
                if (name.equals("embed_always") && !hasArgs) {
                    attrs.add(new MoveAttribute("embed_always", null));
                } else if (name.equals("sighash")) {
                    attrs.add(new MoveAttribute("sighash", flags));
                } else {
                    errors.add(SighashDirective.unknownMoveAttributeMessage(name + (hasArgs ? "(...)" : "")));
                }
            }
            return attrs;
        }

        /** N-093: refuse each attribute that annotates nothing that reads it. */
        void reportLostAttributes(List<MoveAttribute> attrs) {
            for (MoveAttribute attr : attrs) {
                errors.add(SighashDirective.lostDirectiveMessage(
                    attr.kind().equals("sighash") ? "@sighash" : "@embedAlways"));
            }
        }

        FnResult parseFunction(List<MoveAttribute> attrs) {
            SourceLocation location = loc();
            Visibility visibility = Visibility.PRIVATE;

            if (matchIdent("public")) {
                visibility = Visibility.PUBLIC;
            }

            expectIdent("fun");

            Token nameTok = expect(Kind.IDENT);
            String name = idents.declare(nameTok.value(), snakeToCamel(nameTok.value()));

            ParamsResult pr = parseParams();
            List<ParamNode> params = pr.params;
            boolean hasMut = pr.hasMut;

            boolean hasReturnType = false;
            TypeNode declaredReturn = null;
            if (match(Kind.COLON)) {
                // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
                TypeNode returnType = parseTypeNode();
                String unknownReturn = LexDiag.unknownReturnType(returnType, name, visibility == Visibility.PUBLIC);
                if (unknownReturn != null) errors.add(unknownReturn);
                declaredReturn = MethodNode.declaredReturnType(returnType);
                hasReturnType = true;
            }

            List<Statement> body = parseBlock();
            // Every nested block folded itself on the way up, so a stub that
            // survives to here — at ANY depth — is a `while` the bounded-loop
            // model cannot represent. Refuse it rather than lower a dummy
            // iterator.
            List<Statement> unfoldedWhiles = new ArrayList<>();
            collectUnfoldedWhiles(body, unfoldedWhiles);
            for (int w = 0; w < unfoldedWhiles.size(); w++) {
                errors.add(MOVE_WHILE_SHAPE_DIAGNOSTIC);
            }

            // N-511: also through the arms of a trailing if/else.
            if (hasReturnType) body = TailReturn.promote(body, true);

            // N-093: `#[sighash(FLAGS)]` on the function; `#[embed_always]`
            // here annotates nothing.
            List<MoveAttribute> lost = new ArrayList<>();
            List<String> sighashSpecs = new ArrayList<>();
            for (MoveAttribute a : attrs) {
                if (a.kind().equals("sighash")) sighashSpecs.add(a.flags());
                else lost.add(a);
            }
            reportLostAttributes(lost);
            SighashDirective.Result sighash =
                SighashDirective.resolveNativeSighash(name, visibility == Visibility.PUBLIC, sighashSpecs);
            if (sighash != null && sighash.isError()) {
                errors.add(sighash.error());
            }

            return new FnResult(
                new MethodNode(name, params, body, visibility, location,
                    sighash == null || sighash.isError() ? null : sighash.value(), null, declaredReturn),
                hasMut
            );
        }

        private record ParamsResult(List<ParamNode> params, boolean hasMut) {}

        ParamsResult parseParams() {
            expect(Kind.LPAREN);
            List<ParamNode> params = new ArrayList<>();
            boolean hasMutReceiver = false;

            while (!check(Kind.RPAREN) && !check(Kind.EOF)) {
                if (checkIdent("self")) {
                    advance();
                    if (match(Kind.COMMA)) continue;
                    break;
                }

                boolean isMut = false;
                if (check(Kind.AMP)) {
                    advance();
                    if (matchIdent("mut")) {
                        isMut = true;
                    }
                }

                SourceLocation nameLoc = loc();
                Token nameTok = expect(Kind.IDENT);
                String paramName = nameTok.value();

                expect(Kind.COLON);

                boolean typeIsMut = false;
                if (check(Kind.AMP)) {
                    advance();
                    if (matchIdent("mut")) {
                        typeIsMut = true;
                    }
                }

                String typeName = parseTypeName();

                if (paramName.equals("self") || paramName.equals("contract")) {
                    if (isMut || typeIsMut) {
                        hasMutReceiver = true;
                    }
                    if (match(Kind.COMMA)) continue;
                    break;
                }

                if (isMut || typeIsMut) {
                    errors.add(LexDiag.at(nameLoc.file(), nameLoc.line(), nameLoc.column(), LexDiag.MOVE_MUT_PARAM));
                }
                String camelName = idents.declare(paramName, snakeToCamel(paramName));
                params.add(new ParamNode(camelName, mapType(typeName)));

                if (!match(Kind.COMMA)) break;
            }

            expect(Kind.RPAREN);
            return new ParamsResult(params, hasMutReceiver);
        }

        // -- blocks ----------------------------------------------------------

        List<Statement> parseBlock() {
            expect(Kind.LBRACE);
            List<Statement> stmts = new ArrayList<>();
            while (!check(Kind.RBRACE) && !check(Kind.EOF)) {
                if (match(Kind.SEMICOLON)) continue;
                Statement s = parseStatement();
                if (s != null) {
                    stmts.add(s);
                }
            }
            expect(Kind.RBRACE);
            return foldWhileAsFor(stmts);
        }

        // -- statements ------------------------------------------------------

        Statement parseStatement() {
            return nest.nested(this::parseStatementInner);
        }

        Statement parseStatementInner() {
            SourceLocation location = loc();

            if (checkIdent("let")) return parseLetDecl(location);
            if (checkIdent("assert!") || checkIdent("assert_eq!")) return parseAssert(location);
            if (checkIdent("if")) return parseIf(location);
            if (checkIdent("while")) return parseWhile(location);
            if (checkIdent("loop")) return parseLoop(location);
            if (checkIdent("return")) return parseReturn(location);
            return parseExprStatement(location);
        }

        Statement parseLetDecl(SourceLocation location) {
            expectIdent("let");

            matchIdent("mut");
            Token nameTok = expect(Kind.IDENT);
            String varName = idents.declare(nameTok.value(), snakeToCamel(nameTok.value()));

            TypeNode typeNode = null;
            if (match(Kind.COLON)) {
                String typeName = parseTypeName();
                typeNode = mapType(typeName);
            }

            Expression init;
            if (match(Kind.ASSIGN)) {
                init = parseExpression();
            } else {
                // F-0260: refused (spec/grammar.md requires an initializer); the
                // zero placeholder only keeps the AST well-formed after the error.
                errors.add(LexDiag.missingInitializer(location, nameTok.value()));
                init = new BigIntLiteral(BigInteger.ZERO);
            }

            expect(Kind.SEMICOLON);

            return new VariableDeclStatement(varName, typeNode, init, location);
        }

        /** Skips the optional error code of an assert!, an integer literal (F-0484). */
        private void parseAssertCode() {
            if (!match(Kind.COMMA)) return;
            SourceLocation l = loc();
            if (!(parseExpression() instanceof runar.compiler.ir.ast.BigIntLiteral)) {
                errors.add(LexDiag.at(l.file(), l.line(), l.column(), LexDiag.MOVE_ASSERT_CODE));
            }
        }

        Statement parseAssert(SourceLocation location) {
            Token tok = advance();

            expect(Kind.LPAREN);

            if (tok.value().equals("assert_eq!")) {
                Expression left = parseExpression();
                expect(Kind.COMMA);
                Expression right = parseExpression();
                if (match(Kind.COMMA)) {
                    SourceLocation l = loc();
                    errors.add(LexDiag.at(l.file(), l.line(), l.column(), LexDiag.MOVE_ASSERT_EQ_CODE));
                    parseExpression();
                }
                expect(Kind.RPAREN);
                expect(Kind.SEMICOLON);

                Expression assertCall = new CallExpr(
                    new Identifier("assert"),
                    List.of(new BinaryExpr(Expression.BinaryOp.EQ, left, right))
                );
                return new ExpressionStatement(assertCall, location);
            }

            Expression expr = parseExpression();
            parseAssertCode();
            expect(Kind.RPAREN);
            expect(Kind.SEMICOLON);

            return new ExpressionStatement(
                new CallExpr(new Identifier("assert"), List.of(expr)),
                location
            );
        }

        Statement parseIf(SourceLocation location) {
            expectIdent("if");

            boolean hasParen = match(Kind.LPAREN);
            Expression condition = parseExpression();
            if (hasParen) {
                expect(Kind.RPAREN);
            }

            List<Statement> thenBlock = parseBlock();

            List<Statement> elseBlock = null;
            if (matchIdent("else")) {
                if (checkIdent("if")) {
                    // F-213 A1: an else-if is a statement of the else branch.
                    Statement nested = nest.nested(() -> parseIf(loc()));
                    elseBlock = new ArrayList<>();
                    elseBlock.add(nested);
                } else {
                    elseBlock = parseBlock();
                }
            }

            return new IfStatement(condition, thenBlock, elseBlock, location);
        }

        Statement parseWhile(SourceLocation location) {
            expectIdent("while");

            boolean hasParen = match(Kind.LPAREN);
            Expression condition = parseExpression();
            if (hasParen) {
                expect(Kind.RPAREN);
            }

            List<Statement> body = parseBlock();

            VariableDeclStatement init = new VariableDeclStatement(
                MOVE_WHILE_STUB_ITER, null, new BigIntLiteral(BigInteger.ZERO), location
            );
            Statement update = new ExpressionStatement(
                new BigIntLiteral(BigInteger.ZERO), location
            );
            return new ForStatement(init, condition, update, body, location);
        }

        Statement parseLoop(SourceLocation location) {
            expectIdent("loop");

            List<Statement> body = parseBlock();

            VariableDeclStatement init = new VariableDeclStatement(
                "_l", null, new BigIntLiteral(BigInteger.ZERO), location
            );
            Statement update = new ExpressionStatement(
                new BigIntLiteral(BigInteger.ZERO), location
            );
            return new ForStatement(init, new BoolLiteral(true), update, body, location);
        }

        Statement parseReturn(SourceLocation location) {
            expectIdent("return");
            Expression value = null;
            if (!check(Kind.SEMICOLON) && !check(Kind.RBRACE)) {
                value = parseExpression();
            }
            match(Kind.SEMICOLON);
            return new ReturnStatement(value, location);
        }

        Statement parseExprStatement(SourceLocation location) {
            Expression expr = parseExpression();
            if (expr == null) {
                advance();
                return null;
            }

            if (match(Kind.ASSIGN)) {
                Expression value = parseExpression();
                expect(Kind.SEMICOLON);
                return new AssignmentStatement(expr, value, location);
            }

            Expression.BinaryOp compound = compoundOpFor(peek().kind());
            if (compound != null) {
                advance();
                Expression right = parseExpression();
                expect(Kind.SEMICOLON);
                Expression value = new BinaryExpr(compound, expr, right);
                return new AssignmentStatement(expr, value, location);
            }

            match(Kind.SEMICOLON);
            return new ExpressionStatement(expr, location);
        }

        private static Expression.BinaryOp compoundOpFor(Kind k) {
            return switch (k) {
                case PLUSEQ -> Expression.BinaryOp.ADD;
                case MINUSEQ -> Expression.BinaryOp.SUB;
                case STAREQ -> Expression.BinaryOp.MUL;
                case SLASHEQ -> Expression.BinaryOp.DIV;
                case PERCENTEQ -> Expression.BinaryOp.MOD;
                default -> null;
            };
        }

        // -- expressions (precedence climbing) ------------------------------

        Expression parseExpression() {
            return nest.nested(this::parseOr);
        }

        Expression parseOr() {
            SourceLocation start = loc();
            Expression left = parseAnd();
            while (match(Kind.PIPEPIPE)) {
                Expression right = parseAnd();
                left = new BinaryExpr(Expression.BinaryOp.OR, left, right, start);
            }
            return left;
        }

        Expression parseAnd() {
            SourceLocation start = loc();
            Expression left = parseBitOr();
            while (match(Kind.AMPAMP)) {
                Expression right = parseBitOr();
                left = new BinaryExpr(Expression.BinaryOp.AND, left, right, start);
            }
            return left;
        }

        Expression parseBitOr() {
            SourceLocation start = loc();
            Expression left = parseBitXor();
            while (match(Kind.PIPE)) {
                Expression right = parseBitXor();
                left = new BinaryExpr(Expression.BinaryOp.BIT_OR, left, right, start);
            }
            return left;
        }

        Expression parseBitXor() {
            SourceLocation start = loc();
            Expression left = parseBitAnd();
            while (match(Kind.CARET)) {
                Expression right = parseBitAnd();
                left = new BinaryExpr(Expression.BinaryOp.BIT_XOR, left, right, start);
            }
            return left;
        }

        Expression parseBitAnd() {
            SourceLocation start = loc();
            Expression left = parseEquality();
            while (match(Kind.AMP)) {
                Expression right = parseEquality();
                left = new BinaryExpr(Expression.BinaryOp.BIT_AND, left, right, start);
            }
            return left;
        }

        Expression parseEquality() {
            SourceLocation start = loc();
            Expression left = parseComparison();
            while (true) {
                if (match(Kind.EQEQ)) {
                    Expression right = parseComparison();
                    left = new BinaryExpr(Expression.BinaryOp.EQ, left, right, start);
                } else if (match(Kind.NOTEQ)) {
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
            while (true) {
                if (match(Kind.LT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LT, left, right, start);
                } else if (match(Kind.LTEQ)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LE, left, right, start);
                } else if (match(Kind.GT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.GT, left, right, start);
                } else if (match(Kind.GTEQ)) {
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
                if (match(Kind.SHL)) {
                    Expression right = parseAdditive();
                    left = new BinaryExpr(Expression.BinaryOp.SHL, left, right, start);
                } else if (match(Kind.SHR)) {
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
                if (match(Kind.PLUS)) {
                    Expression right = parseMultiplicative();
                    left = new BinaryExpr(Expression.BinaryOp.ADD, left, right, start);
                } else if (match(Kind.MINUS)) {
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
                if (match(Kind.STAR)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.MUL, left, right, start);
                } else if (match(Kind.SLASH)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.DIV, left, right, start);
                } else if (match(Kind.PERCENT)) {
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
            if (match(Kind.BANG)) {
                return new UnaryExpr(Expression.UnaryOp.NOT, nest.nested(this::parseUnary), opLoc);
            }
            if (match(Kind.MINUS)) {
                return new UnaryExpr(Expression.UnaryOp.NEG, nest.nested(this::parseUnary), opLoc);
            }
            if (match(Kind.TILDE)) {
                return new UnaryExpr(Expression.UnaryOp.BIT_NOT, nest.nested(this::parseUnary), opLoc);
            }
            if (match(Kind.AMP)) {
                matchIdent("mut");
                return nest.nested(this::parseUnary);
            }
            if (check(Kind.STAR) && isDeref()) {
                advance();
                return nest.nested(this::parseUnary);
            }
            return parsePostfix();
        }

        boolean isDeref() {
            if (pos + 1 < tokens.size()) {
                Token nxt = tokens.get(pos + 1);
                return nxt.kind() == Kind.IDENT || nxt.kind() == Kind.LPAREN;
            }
            return false;
        }

        Expression parsePostfix() {
            Expression expr = parsePrimary();
            while (true) {
                if (match(Kind.DOT)) {
                    Token propTok = expect(Kind.IDENT);
                    String propName = snakeToCamel(propTok.value());

                    if (check(Kind.LPAREN)) {
                        List<Expression> args = parseCallArgs();
                        if (expr instanceof Identifier id
                            && (id.name().equals("self") || id.name().equals("contract"))) {
                            expr = new CallExpr(
                                new MemberExpr(new Identifier("this"), propName),
                                args
                            );
                        } else {
                            expr = new CallExpr(new MemberExpr(expr, propName), args);
                        }
                    } else {
                        if (expr instanceof Identifier id
                            && (id.name().equals("self") || id.name().equals("contract"))) {
                            expr = new PropertyAccessExpr(propName);
                        } else {
                            expr = new MemberExpr(expr, propName);
                        }
                    }
                } else if (match(Kind.LBRACKET)) {
                    Expression index = parseExpression();
                    expect(Kind.RBRACKET);
                    expr = new IndexAccessExpr(expr, index);
                } else if (match(Kind.PLUSPLUS)) {
                    expr = new IncrementExpr(expr, false);
                } else if (match(Kind.MINUSMINUS)) {
                    expr = new DecrementExpr(expr, false);
                } else {
                    break;
                }
            }
            return expr;
        }

        Expression parsePrimary() {
            Token tok = peek();

            if (tok.kind() == Kind.NUMBER) {
                advance();
                return parseMoveNumber(tok.value());
            }

            if (tok.kind() == Kind.STRING) {
                advance();
                return new ByteStringLiteral(tok.value(), new SourceLocation(filename, tok.line(), tok.column()));
            }

            if (tok.kind() == Kind.IDENT) {
                advance();
                String name = tok.value();

                if (name.equals("true")) {
                    return new BoolLiteral(true);
                }
                if (name.equals("false")) {
                    return new BoolLiteral(false);
                }
                if (name.equals("self") || name.equals("contract")) {
                    return new Identifier(name);
                }

                if (match(Kind.COLONCOLON)) {
                    Token nxt = expect(Kind.IDENT);
                    name = nxt.value();
                    while (match(Kind.COLONCOLON)) {
                        Token segment = expect(Kind.IDENT);
                        name = segment.value();
                    }
                }

                String mappedName = mapBuiltin(name);

                if (check(Kind.LPAREN)) {
                    List<Expression> args = parseCallArgs();
                    if (!args.isEmpty()
                        && args.get(0) instanceof Identifier id
                        && (id.name().equals("contract") || id.name().equals("self"))) {
                        args = new ArrayList<>(args.subList(1, args.size()));
                    }
                    return new CallExpr(new Identifier(mappedName, new SourceLocation(filename, tok.line(), tok.column())), args);
                }

                return new Identifier(mappedName, new SourceLocation(filename, tok.line(), tok.column()));
            }

            if (tok.kind() == Kind.LPAREN) {
                advance();
                Expression e = parseExpression();
                expect(Kind.RPAREN);
                return e;
            }

            if (tok.kind() == Kind.LBRACKET) {
                return parseArrayLiteral();
            }

            errors.add("line " + tok.line() + ": unexpected token " + repr(tok.value()));
            advance();
            return new BigIntLiteral(BigInteger.ZERO);
        }

        // Parse a bare array literal `[a, b, c]` and emit an ArrayLiteralExpr.
        Expression parseArrayLiteral() {
            expect(Kind.LBRACKET);
            List<Expression> elements = new ArrayList<>();
            while (!check(Kind.RBRACKET) && !check(Kind.EOF)) {
                elements.add(parseExpression());
                if (!match(Kind.COMMA)) {
                    break;
                }
            }
            expect(Kind.RBRACKET);
            return new ArrayLiteralExpr(elements);
        }

        List<Expression> parseCallArgs() {
            expect(Kind.LPAREN);
            List<Expression> args = new ArrayList<>();
            while (!check(Kind.RPAREN) && !check(Kind.EOF)) {
                args.add(parseExpression());
                if (!match(Kind.COMMA)) break;
            }
            expect(Kind.RPAREN);
            return args;
        }

        // -- constructor synthesis ------------------------------------------

        MethodNode buildConstructor(List<PropertyNode> properties, SourceLocation loc) {
            List<PropertyNode> uninit = new ArrayList<>();
            for (PropertyNode p : properties) {
                if (p.initializer() == null) uninit.add(p);
            }

            List<ParamNode> params = new ArrayList<>(uninit.size());
            List<Expression> superArgs = new ArrayList<>(uninit.size());
            for (PropertyNode p : uninit) {
                params.add(new ParamNode(p.name(), p.type()));
                superArgs.add(new Identifier(p.name()));
            }

            List<Statement> body = new ArrayList<>();
            body.add(new ExpressionStatement(
                new CallExpr(new Identifier("super"), superArgs),
                loc
            ));
            for (PropertyNode p : uninit) {
                body.add(new AssignmentStatement(
                    new PropertyAccessExpr(p.name()),
                    new Identifier(p.name()),
                    loc
                ));
            }

            return new MethodNode("constructor", params, body, Visibility.PUBLIC, loc);
        }
    }

    // ---------------------------------------------------------------
    // Post-pass: fold while-with-counter into a canonical for-loop
    // ---------------------------------------------------------------

    /**
     * Iterator name of the synthetic {@link ForStatement} {@code parseWhile}
     * emits for a {@code while} that has not yet been folded into a counting
     * loop. It is a placeholder, never a real induction variable —
     * {@code collectUnfoldedWhiles} refuses any that survives the fold.
     */
    private static final String MOVE_WHILE_STUB_ITER = "_w";

    /** Emitted for a {@code while} that is not a representable bounded counting loop. */
    static final String MOVE_WHILE_SHAPE_DIAGNOSTIC =
        "Move `while` must be a bounded counting loop: "
        + "`let i = K; while (i < N) { ...; i = i + 1; }`, or the counting-down form "
        + "`let i = K; while (i > N) { ...; i = i - 1; }`. The iterator declaration, "
        + "the comparison direction and a unit step must all agree.";

    /**
     * Fold the canonical Move bounded-loop patterns
     *
     * <pre>
     *   let i: Int = K;          let i: Int = K;
     *   while (i &lt; N) {          while (i &gt; N) {
     *     ...                      ...
     *     i = i + 1;               i = i - 1;
     *   }                        }
     * </pre>
     *
     * into a single ForStatement whose init/condition/update match what
     * TypeScript's native for-loop produces, so downstream ANF lowering emits
     * identical bounded-loop IR across all formats.
     *
     * <p>The COUNTING-DOWN column used to be missing: the fold matched
     * {@code BinaryOp.ADD} only, so {@code i = i - 1} fell through to the
     * unfolded stub — a ForStatement over the dummy iterator {@code _w = 0} —
     * and ANF lowering read start 0 off the dummy, inferred step -1 from the
     * {@code >}, and computed a trip count of 0. The loop body, and every
     * assertion in it, was dropped with no diagnostic.
     *
     * <p>The step must be a literal 1 whose SIGN agrees with the comparison
     * direction. {@code i = i + 2} used to fold to {@code i++} and silently run
     * the wrong iterator values; {@code i = i - 1} under {@code i < N} never
     * terminates.
     */
    private static List<Statement> foldWhileAsFor(List<Statement> stmts) {
        List<Statement> out = new ArrayList<>(stmts.size());
        int i = 0;
        while (i < stmts.size()) {
            Statement s = stmts.get(i);
            if (i + 1 < stmts.size() && s instanceof VariableDeclStatement vd
                && isMoveWhileStub(stmts.get(i + 1))) {
                Statement folded = foldCountingWhile(vd, (ForStatement) stmts.get(i + 1));
                if (folded != null) {
                    out.add(folded);
                    i += 2;
                    continue;
                }
            }
            out.add(s);
            i++;
        }
        return out;
    }

    /** Whether {@code stmt} is the shape {@code parseWhile} emits unfolded. */
    private static boolean isMoveWhileStub(Statement stmt) {
        return stmt instanceof ForStatement fs
            && fs.init() != null
            && MOVE_WHILE_STUB_ITER.equals(fs.init().name());
    }

    /**
     * Fold {@code decl} + a {@code while} stub into a real counting
     * ForStatement, or return {@code null} when the pair is not a
     * representable counting loop.
     */
    private static Statement foldCountingWhile(VariableDeclStatement decl, ForStatement stub) {
        String iterName = decl.name();
        // N-115: `while (5 > i)` folds exactly like `while (i < 5)`.
        if (!(LoopCondition.normalize(stub.condition(), iterName) instanceof BinaryExpr cond)) return null;
        if (!(cond.left() instanceof Identifier condLeft) || !condLeft.name().equals(iterName)) {
            return null;
        }

        // `<`/`<=` counts up, `>`/`>=` counts down. Any other comparison is not
        // a loop bound the unrolled model can represent.
        boolean ascending;
        switch (cond.op()) {
            case LT, LE -> ascending = true;
            case GT, GE -> ascending = false;
            default -> {
                return null;
            }
        }

        // The step is the last statement of the while body.
        if (stub.body().isEmpty()) return null;
        Statement last = stub.body().get(stub.body().size() - 1);
        if (!(last instanceof AssignmentStatement asg)) return null;
        if (!(asg.target() instanceof Identifier asgTgt) || !asgTgt.name().equals(iterName)) {
            return null;
        }
        if (!(asg.value() instanceof BinaryExpr step)) return null;
        boolean stepIsAdd;
        if (step.op() == Expression.BinaryOp.ADD) {
            stepIsAdd = true;
        } else if (step.op() == Expression.BinaryOp.SUB) {
            stepIsAdd = false;
        } else {
            return null;
        }

        // Accept `i + 1`, `1 + i` (addition only) and `i - 1`.
        boolean unitStep = stepIsAdd
            ? (isLoopIter(step.left(), iterName) && isLiteralOne(step.right()))
                || (isLiteralOne(step.left()) && isLoopIter(step.right(), iterName))
            : isLoopIter(step.left(), iterName) && isLiteralOne(step.right());
        if (!unitStep) return null;
        // The step's sign must agree with the comparison direction.
        if (ascending != stepIsAdd) return null;

        Expression update = ascending
            ? new IncrementExpr(new Identifier(iterName), false)
            : new DecrementExpr(new Identifier(iterName), false);

        return new ForStatement(
            new VariableDeclStatement(iterName, decl.type(), decl.init(), decl.sourceLocation()),
            cond,
            new ExpressionStatement(update, stub.sourceLocation()),
            new ArrayList<>(stub.body().subList(0, stub.body().size() - 1)),
            stub.sourceLocation()
        );
    }

    private static boolean isLoopIter(Expression e, String iterName) {
        return e instanceof Identifier id && id.name().equals(iterName);
    }

    private static boolean isLiteralOne(Expression e) {
        return e instanceof BigIntLiteral lit && lit.value().equals(BigInteger.ONE);
    }

    /**
     * Collect every {@code while} stub that survived the fold, at any nesting
     * depth.
     *
     * <p>A surviving stub is not a loop — it is a ForStatement over a dummy
     * iterator, and every downstream pass reads a trip count off it as if it
     * were real. Refusing is the only honest outcome.
     */
    private static void collectUnfoldedWhiles(List<Statement> stmts, List<Statement> out) {
        for (Statement stmt : stmts) {
            if (stmt instanceof ForStatement fs) {
                if (isMoveWhileStub(fs)) out.add(fs);
                collectUnfoldedWhiles(fs.body(), out);
            } else if (stmt instanceof IfStatement ifs) {
                collectUnfoldedWhiles(ifs.thenBody(), out);
                if (ifs.elseBody() != null) collectUnfoldedWhiles(ifs.elseBody(), out);
            }
        }
    }

    // ---------------------------------------------------------------
    // Number parsing
    // ---------------------------------------------------------------

    private static Expression parseMoveNumber(String s) {
        for (String suffix : new String[]{"u256", "u128", "u64", "u32", "u16", "u8"}) {
            if (s.endsWith(suffix)) {
                s = s.substring(0, s.length() - suffix.length());
                break;
            }
        }
        BigInteger v;
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) {
                v = new BigInteger(s.substring(2), 16);
            } else if (s.isEmpty()) {
                v = BigInteger.ZERO;
            } else {
                v = new BigInteger(s, 10);
            }
        } catch (NumberFormatException e) {
            v = BigInteger.ZERO;
        }
        return new BigIntLiteral(v);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    private static String repr(String s) {
        return "'" + s + "'";
    }

    /** Checked exception for parse-time problems. */
    public static final class ParseException extends Exception {
        public ParseException(String message) {
            super(message);
        }
    }
}
