package runar.compiler.frontend;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import runar.compiler.passes.SighashDirective;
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
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;

/**
 * Parses {@code .runar.ts} source into a Rúnar {@link ContractNode}.
 *
 * <p>Hand-rolled tokenizer + recursive-descent parser, ported from the
 * Python reference at {@code compilers/python/runar_compiler/frontend/parser_ts.py}.
 * The grammar accepts the Rúnar TypeScript subset: imports from
 * {@code 'runar-lang'}, a single class extending {@code SmartContract} or
 * {@code StatefulSmartContract}, property declarations with TS type
 * annotations, a constructor (which must call {@code super(...)} first),
 * and methods using if/else, while, return, assert, let/const, arithmetic,
 * bitwise, comparison, member access, indexing, and call forms.
 *
 * <p>Output AST is byte-identical to what the Python, Go, and Ruby
 * {@code .runar.ts} parsers produce.
 */
public final class TsParser {

    private TsParser() {}

    // ---------------------------------------------------------------
    // Public API
    // ---------------------------------------------------------------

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
        List<CommentInfo> comments = new ArrayList<>();
        List<String> lex = new ArrayList<>();
        List<Token> tokens = tokenize(source, comments, filename, lex);
        // F-011: refuse an unterminated literal before parsing what follows it.
        if (!lex.isEmpty()) throw new ParseException(String.join("; ", lex));
        Parser p = new Parser(tokens, filename, comments, source);
        // F-213: measures (A) and (B). Counted to match the TS reference's
        // ts-morph mapping (tsChildNesting in passes/01-parse.ts).
        ContractNode contract = SourceNesting.guard(p::parseContract, ParseException::new);
        // N-342: `const` locals cannot be reassigned.
        p.errors.addAll(ConstReassign.check(contract, p.constDecls, filename));
        if (!p.errors.isEmpty()) {
            throw new ParseException(String.join("\n", p.errors));
        }
        return contract;
    }

    // Author-facing comment directives honoured ONLY on the .runar.ts surface
    // (issues #109 / #123), mirroring the TS /@embedAlways\b/ and /@sighash/
    // scans. N-039 (R85): @sighash has no word boundary, so
    // @sighashSINGLE|FORKID / @sighashType are refused as malformed, not prose.
    private static final Pattern EMBED_ALWAYS_RE = Pattern.compile("@embedAlways\\b");
    private static final Pattern SIGHASH_TOKEN_RE = Pattern.compile("@sighash");
    private static final Pattern BINDING_VARIANT_TOKEN_RE = Pattern.compile("@bindingVariant");

    /**
     * A source comment captured by the tokenizer, keyed by its start line and
     * column. The column is needed (F-282) to distinguish a comment that
     * leads a member from one that trails the PRECEDING tokens on the same
     * line — a pure line comparison cannot tell them apart when a member's
     * whole declaration sits on one line.
     */
    private record CommentInfo(int line, int col, String text, int start, int end) {}

    /** Checked exception for parse-time problems. */
    public static class ParseException extends Exception {
        public ParseException(String message) {
            super(message);
        }
    }

    // ---------------------------------------------------------------
    // Token kinds (mirror Python TOK_* constants)
    // ---------------------------------------------------------------

    /**
     * F-064: statement keywords the TS reference refuses, mapped to the
     * ts.SyntaxKind name its "Unsupported statement kind" diagnostic reports.
     */
    /**
     * F-0037: TypeScript keyword and literal types. None takes type
     * arguments, so a {@code <} after one is the less-than operator. Measured
     * against the TS tier: {@code a as K < b} compiles to {@code a < b} for
     * each (and {@code number} is refused, N-359).
     */
    private static final java.util.Set<String> TS_KEYWORD_TYPES = java.util.Set.of(
        "bigint", "boolean", "number", "string", "any", "unknown", "never", "void",
        "object", "symbol", "undefined", "null", "this", "true", "false");

    /** F-0037: type operators that precede a type inside a type argument list. */
    private static final java.util.Set<String> TS_TYPE_PREFIX_OPERATORS =
        java.util.Set.of("typeof", "keyof", "readonly", "unique", "infer");

    private static final java.util.Map<String, String> UNSUPPORTED_STATEMENT_KEYWORDS = java.util.Map.ofEntries(
        java.util.Map.entry("while", "WhileStatement"),
        java.util.Map.entry("do", "DoStatement"),
        java.util.Map.entry("switch", "SwitchStatement"),
        java.util.Map.entry("try", "TryStatement"),
        java.util.Map.entry("throw", "ThrowStatement"),
        java.util.Map.entry("debugger", "DebuggerStatement"),
        java.util.Map.entry("with", "WithStatement"),
        java.util.Map.entry("class", "ClassDeclaration"),
        java.util.Map.entry("function", "FunctionDeclaration"),
        java.util.Map.entry("break", "BreakStatement"),
        java.util.Map.entry("continue", "ContinueStatement"));

    private static final int TOK_EOF = 0;
    private static final int TOK_IDENT = 1;
    private static final int TOK_NUMBER = 2;
    private static final int TOK_STRING = 3;
    private static final int TOK_LBRACE = 4;
    private static final int TOK_RBRACE = 5;
    private static final int TOK_LPAREN = 6;
    private static final int TOK_RPAREN = 7;
    private static final int TOK_LBRACKET = 8;
    private static final int TOK_RBRACKET = 9;
    private static final int TOK_SEMICOLON = 10;
    private static final int TOK_COMMA = 11;
    private static final int TOK_DOT = 12;
    private static final int TOK_COLON = 13;
    private static final int TOK_ASSIGN = 14;
    private static final int TOK_EQEQ = 15;
    private static final int TOK_NOTEQ = 16;
    private static final int TOK_LT = 17;
    private static final int TOK_LTEQ = 18;
    private static final int TOK_GT = 19;
    private static final int TOK_GTEQ = 20;
    private static final int TOK_PLUS = 21;
    private static final int TOK_MINUS = 22;
    private static final int TOK_STAR = 23;
    private static final int TOK_SLASH = 24;
    private static final int TOK_PERCENT = 25;
    private static final int TOK_BANG = 26;
    private static final int TOK_TILDE = 27;
    private static final int TOK_AMP = 28;
    private static final int TOK_PIPE = 29;
    private static final int TOK_CARET = 30;
    private static final int TOK_AMPAMP = 31;
    private static final int TOK_PIPEPIPE = 32;
    private static final int TOK_PLUSEQ = 33;
    private static final int TOK_MINUSEQ = 34;
    private static final int TOK_STAREQ = 35;
    private static final int TOK_SLASHEQ = 36;
    private static final int TOK_PERCENTEQ = 37;
    private static final int TOK_QUESTION = 38;
    private static final int TOK_PLUSPLUS = 39;
    private static final int TOK_MINUSMINUS = 40;
    private static final int TOK_EQEQEQ = 41;
    private static final int TOK_NOTEQEQ = 42;
    private static final int TOK_LSHIFT = 43;
    private static final int TOK_RSHIFT = 44;
    private static final int TOK_ARROW = 45;

    private static final class Token {
        final int kind;
        final String value;
        final int line;
        final int col;
        /** Whether this is a backtick literal. */
        final boolean template;

        Token(int kind, String value, int line, int col) {
            this(kind, value, line, col, false);
        }

        Token(int kind, String value, int line, int col, boolean template) {
            this.kind = kind;
            this.value = value;
            this.line = line;
            this.col = col;
            this.template = template;
        }
    }

    // ---------------------------------------------------------------
    // Type mappings
    // ---------------------------------------------------------------

    private static final Map<String, String> TYPE_MAP = new HashMap<>();
    static {
        TYPE_MAP.put("bigint", "bigint");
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
        TYPE_MAP.put("void", "void");
    }

    private static TypeNode parseTsTypeName(String name) {
        String mapped = TYPE_MAP.get(name);
        if (mapped != null) {
            // "void" is not a Rúnar primitive; expose as CustomType so
            // downstream passes can recognise/strip it.
            try {
                return new PrimitiveType(PrimitiveTypeName.fromCanonical(mapped));
            } catch (IllegalArgumentException ex) {
                return new CustomType(mapped);
            }
        }
        // Try direct primitive lookup by canonical name.
        try {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(name));
        } catch (IllegalArgumentException ignored) {
        }
        if ("number".equals(name)) {
            return new PrimitiveType(PrimitiveTypeName.BIGINT);
        }
        return new CustomType(name);
    }

    // ---------------------------------------------------------------
    // Tokenizer
    // ---------------------------------------------------------------

    private static boolean isIdentStart(char ch) {
        // N-423: ASCII only, as the TS reference; a non-ASCII letter is
        // refused as an unexpected character.
        return LexDiag.isAsciiLetter(ch) || ch == '_' || ch == '$';
    }

    private static boolean isIdentPart(char ch) {
        return LexDiag.isAsciiLetter(ch) || (ch >= '0' && ch <= '9') || ch == '_' || ch == '$';
    }

    private static List<Token> tokenize(String source, List<CommentInfo> comments, String filename, List<String> lex) {
        List<Token> tokens = new ArrayList<>();
        int line = 1;
        int col = 0;
        int i = 0;
        int n = source.length();
        boolean optionalChainSeen = false; // N-121

        while (i < n) {
            char ch = source.charAt(i);

            if (ch == '\n') {
                i++;
                line++;
                col = 0;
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
                int commentStart = i;
                int commentLine = line;
                int commentCol = col;
                while (i < n && source.charAt(i) != '\n' && source.charAt(i) != '\r') {
                    i++;
                }
                // Capture leading trivia so the parser can detect .runar.ts
                // comment directives (#109 @embedAlways / #123 @sighash).
                comments.add(new CommentInfo(commentLine, commentCol, source.substring(commentStart, i), commentStart, i));
                continue;
            }

            // Multi-line comment /* ... */
            if (ch == '/' && i + 1 < n && source.charAt(i + 1) == '*') {
                int commentStart = i;
                int commentLine = line;
                int commentCol = col;
                i += 2;
                col += 2;
                boolean closed = false;
                while (i + 1 < n) {
                    if (source.charAt(i) == '*' && source.charAt(i + 1) == '/') {
                        i += 2;
                        col += 2;
                        closed = true;
                        break;
                    }
                    if (source.charAt(i) == '\n') {
                        line++;
                        col = 0;
                    } else {
                        col++;
                    }
                    i++;
                }
                if (!closed) {
                    lex.add(LexDiag.at(filename, commentLine, commentCol, LexDiag.UNTERMINATED_BLOCK_COMMENT));
                    if (i < n) i++;
                }
                comments.add(new CommentInfo(commentLine, commentCol, source.substring(commentStart, Math.min(i, n)),
                    commentStart, Math.min(i, n)));
                continue;
            }

            int startCol = col;

            // Template string literals (backticks)
            if (ch == '`') {
                int tickLine = line;
                i++;
                col++;
                int start = i;
                while (i < n && source.charAt(i) != '`') {
                    if (source.charAt(i) == '\\') {
                        i++;
                        col++;
                    }
                    if (i < n) {
                        if (source.charAt(i) == '\n') {
                            line++;
                            col = 0;
                        } else {
                            col++;
                        }
                        i++;
                    }
                }
                String val = source.substring(start, i);
                // F-011: this literal may span lines; only end of file leaves
                // it unterminated.
                if (i < n) {
                    i++;
                    col++;
                } else {
                    lex.add(LexDiag.at(filename, tickLine, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                }
                tokens.add(new Token(TOK_STRING, val, line, startCol, true));
                continue;
            }

            // String literals: single or double quotes
            if (ch == '\'' || ch == '"') {
                char quote = ch;
                i++;
                col++;
                int start = i;
                // F-011: a literal that reaches an unescaped line break or end of
                // file is unterminated (a backslash before the break continues it).
                while (i < n && source.charAt(i) != quote && source.charAt(i) != '\n' && source.charAt(i) != '\r') {
                    if (source.charAt(i) == '\\') {
                        if (i + 1 >= n) break;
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
                tokens.add(new Token(TOK_STRING, val, line, startCol));
                continue;
            }

            // Numbers (F-026): the whole glued [0-9A-Za-z_] run is one
            // TypeScript integer literal, BigInt suffix `n` included.
            if (ch >= '0' && ch <= '9') {
                IntLiteral.Scan sc = IntLiteral.lex("ts", source, i, lex, filename, line, startCol);
                col += sc.end() - i;
                i = sc.end();
                tokens.add(new Token(TOK_NUMBER, sc.value(), line, startCol));
                continue;
            }

            // Identifiers / keywords
            if (isIdentStart(ch)) {
                int start = i;
                while (i < n && isIdentPart(source.charAt(i))) {
                    i++;
                    col++;
                }
                String word = source.substring(start, i);
                tokens.add(new Token(TOK_IDENT, word, line, startCol));
                continue;
            }

            // N-121: `?.` not followed by a decimal digit is optional
            // chaining, which is disallowed. Report the first one; `?` is
            // still lexed below.
            if (ch == '?' && !optionalChainSeen && i + 1 < n && source.charAt(i + 1) == '.'
                    && !(i + 2 < n && source.charAt(i + 2) >= '0' && source.charAt(i + 2) <= '9')) {
                optionalChainSeen = true;
                lex.add(LexDiag.at(filename, line, startCol, LexDiag.OPTIONAL_CHAINING));
            }

            // Three-character operators
            if (i + 2 < n) {
                String three = source.substring(i, i + 3);
                Integer threeKind = THREE_CHAR_OPS.get(three);
                if (threeKind != null) {
                    tokens.add(new Token(threeKind, three, line, startCol));
                    i += 3;
                    col += 3;
                    continue;
                }
            }

            // Two-character operators
            if (i + 1 < n) {
                String two = source.substring(i, i + 2);
                Integer twoKind = TWO_CHAR_OPS.get(two);
                if (twoKind != null) {
                    tokens.add(new Token(twoKind, two, line, startCol));
                    i += 2;
                    col += 2;
                    continue;
                }
            }

            // Single-character operators
            Integer oneKind = ONE_CHAR_OPS.get(ch);
            if (oneKind != null) {
                tokens.add(new Token(oneKind, String.valueOf(ch), line, startCol));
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

        tokens.add(new Token(TOK_EOF, "", line, col));
        return tokens;
    }

    private static final Map<String, Integer> THREE_CHAR_OPS = new HashMap<>();
    static {
        THREE_CHAR_OPS.put("===", TOK_EQEQEQ);
        THREE_CHAR_OPS.put("!==", TOK_NOTEQEQ);
    }

    private static final Map<String, Integer> TWO_CHAR_OPS = new HashMap<>();
    static {
        TWO_CHAR_OPS.put("==", TOK_EQEQ);
        TWO_CHAR_OPS.put("!=", TOK_NOTEQ);
        TWO_CHAR_OPS.put("<=", TOK_LTEQ);
        TWO_CHAR_OPS.put(">=", TOK_GTEQ);
        TWO_CHAR_OPS.put("+=", TOK_PLUSEQ);
        TWO_CHAR_OPS.put("-=", TOK_MINUSEQ);
        TWO_CHAR_OPS.put("*=", TOK_STAREQ);
        TWO_CHAR_OPS.put("/=", TOK_SLASHEQ);
        TWO_CHAR_OPS.put("%=", TOK_PERCENTEQ);
        TWO_CHAR_OPS.put("&&", TOK_AMPAMP);
        TWO_CHAR_OPS.put("||", TOK_PIPEPIPE);
        TWO_CHAR_OPS.put("++", TOK_PLUSPLUS);
        TWO_CHAR_OPS.put("--", TOK_MINUSMINUS);
        TWO_CHAR_OPS.put("<<", TOK_LSHIFT);
        TWO_CHAR_OPS.put(">>", TOK_RSHIFT);
        TWO_CHAR_OPS.put("=>", TOK_ARROW);
    }

    private static final Map<Character, Integer> ONE_CHAR_OPS = new HashMap<>();
    static {
        ONE_CHAR_OPS.put('(', TOK_LPAREN);
        ONE_CHAR_OPS.put(')', TOK_RPAREN);
        ONE_CHAR_OPS.put('[', TOK_LBRACKET);
        ONE_CHAR_OPS.put(']', TOK_RBRACKET);
        ONE_CHAR_OPS.put('{', TOK_LBRACE);
        ONE_CHAR_OPS.put('}', TOK_RBRACE);
        ONE_CHAR_OPS.put(',', TOK_COMMA);
        ONE_CHAR_OPS.put('.', TOK_DOT);
        ONE_CHAR_OPS.put(':', TOK_COLON);
        ONE_CHAR_OPS.put(';', TOK_SEMICOLON);
        ONE_CHAR_OPS.put('=', TOK_ASSIGN);
        ONE_CHAR_OPS.put('<', TOK_LT);
        ONE_CHAR_OPS.put('>', TOK_GT);
        ONE_CHAR_OPS.put('+', TOK_PLUS);
        ONE_CHAR_OPS.put('-', TOK_MINUS);
        ONE_CHAR_OPS.put('*', TOK_STAR);
        ONE_CHAR_OPS.put('/', TOK_SLASH);
        ONE_CHAR_OPS.put('%', TOK_PERCENT);
        ONE_CHAR_OPS.put('!', TOK_BANG);
        ONE_CHAR_OPS.put('~', TOK_TILDE);
        ONE_CHAR_OPS.put('&', TOK_AMP);
        ONE_CHAR_OPS.put('|', TOK_PIPE);
        ONE_CHAR_OPS.put('^', TOK_CARET);
        ONE_CHAR_OPS.put('?', TOK_QUESTION);
    }

    // ---------------------------------------------------------------
    // Parser
    // ---------------------------------------------------------------

    private static final class Parser {
        final List<Token> tokens;
        final String fileName;
        final List<CommentInfo> comments;
        int pos = 0;
        final List<String> errors = new ArrayList<>();
        /** N-342: the declarations read as {@code const} (the AST keeps no mutability). */
        final java.util.Set<VariableDeclStatement> constDecls =
            java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        /** F-213 measure (A): parse nesting. */
        final SourceNesting.Counter nest = new SourceNesting.Counter();
        boolean fatal = false;
        String fatalMsg = null;

        /** N-199: raw source, and the comments each member kind read as leading trivia. */
        final String source;
        final List<CommentInfo> methodComments = new ArrayList<>();
        final List<CommentInfo> propertyComments = new ArrayList<>();

        Parser(List<Token> tokens, String fileName, List<CommentInfo> comments, String source) {
            this.tokens = tokens;
            this.fileName = fileName;
            this.comments = comments;
            this.source = source;
        }

        /**
         * Concatenate the text of every captured comment that leads the member
         * whose first token starts at {@code (memberLine, memberCol)} — i.e.
         * comments strictly after the previous token's line, and strictly
         * before the member's own first token. Mirrors ts-morph's leading-trivia
         * scan used by the TS reference, which has two position-sensitive
         * properties a pure line comparison cannot reproduce (F-282):
         *
         * <p>(1) A comment that shares a line with the PRECEDING token (no line
         * break yet encountered since it) is ts-morph's TRAILING trivia of that
         * preceding token, never this member's leading trivia — `c.line() >
         * afterLine` enforces that by requiring a strictly later line than the
         * previous token's.
         *
         * <p>(2) A comment on the member's OWN line that comes AFTER the
         * member's own first token (e.g. trailing `// @sighash ...` after a
         * one-line method body) is this member's own trailing trivia, not its
         * leading trivia, even though it shares `memberLine` — the column check
         * `c.col() < memberCol` excludes it where a `c.line() <= memberLine`
         * line-only check would wrongly include it.
         */
        String collectLeadingComments(int afterLine, int memberLine, int memberCol) {
            StringBuilder sb = new StringBuilder();
            for (CommentInfo c : leadingCommentInfos(afterLine, memberLine, memberCol)) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(c.text());
            }
            return sb.toString();
        }

        /** The comments {@link #collectLeadingComments} concatenates. */
        List<CommentInfo> leadingCommentInfos(int afterLine, int memberLine, int memberCol) {
            List<CommentInfo> out = new ArrayList<>();
            for (CommentInfo c : comments) {
                boolean afterPrevToken = c.line() > afterLine;
                boolean beforeMember = c.line() < memberLine
                    || (c.line() == memberLine && c.col() < memberCol);
                if (afterPrevToken && beforeMember) {
                    out.add(c);
                }
            }
            return out;
        }

        /**
         * N-199 (user decision R75): refuse a {@code @sighash} /
         * {@code @embedAlways} marker inside the contract class body that is
         * not in the leading comments of a member of the kind that reads it
         * ({@code @sighash} of a method, {@code @embedAlways} of a property).
         * A comment sharing a line with the preceding token never attaches
         * (F-282), so such a directive used to be dropped silently. Text
         * outside the class braces is prose and not scanned. Mirrors
         * reportLostDirectives in the TS reference (01-parse.ts).
         */
        void reportLostDirectives(Token open, Token close) {
            int bodyStart = offsetOf(open.line, open.col) + 1;
            int bodyEnd = close.kind == TOK_RBRACE ? offsetOf(close.line, close.col) : source.length();
            if (bodyEnd <= bodyStart) {
                return;
            }
            String body = source.substring(bodyStart, bodyEnd);
            java.util.TreeMap<Integer, String> lost = new java.util.TreeMap<>();
            scanLost(body, bodyStart, SIGHASH_TOKEN_RE, "@sighash", methodComments, lost);
            scanLost(body, bodyStart, BINDING_VARIANT_TOKEN_RE, "@bindingVariant", methodComments, lost);
            scanLost(body, bodyStart, EMBED_ALWAYS_RE, "@embedAlways", propertyComments, lost);
            for (Map.Entry<Integer, String> e : lost.entrySet()) {
                int pos = e.getKey();
                int lineStart = lineStartBefore(pos);
                int line = 1;
                for (int k = 0; k < pos; k++) {
                    if (source.charAt(k) == '\n') line++;
                }
                addError(LexDiag.at(fileName, line, pos - lineStart,
                    SighashDirective.lostDirectiveMessage(e.getValue())));
            }
        }

        private static void scanLost(String body, int bodyStart, Pattern re, String directive,
                                     List<CommentInfo> spans, Map<Integer, String> lost) {
            java.util.regex.Matcher m = re.matcher(body);
            while (m.find()) {
                int pos = bodyStart + m.start();
                boolean attached = false;
                for (CommentInfo c : spans) {
                    if (c.start() <= pos && pos < c.end()) {
                        attached = true;
                        break;
                    }
                }
                if (!attached) {
                    lost.put(pos, directive);
                }
            }
        }

        /** Offset of the first char after the last '\n' or '\r' before {@code pos}. */
        private int lineStartBefore(int pos) {
            for (int k = pos - 1; k >= 0; k--) {
                char c = source.charAt(k);
                if (c == '\n' || c == '\r') return k + 1;
            }
            return 0;
        }

        /** Source offset of a token at (line, col), using the tokenizer's line rules. */
        private int offsetOf(int line, int col) {
            int l = 1;
            int i = 0;
            int n = source.length();
            while (l < line && i < n) {
                char c = source.charAt(i++);
                if (c == '\n') {
                    l++;
                } else if (c == '\r') {
                    if (i < n && source.charAt(i) == '\n') i++;
                    l++;
                }
            }
            return i + col;
        }

        void addError(String msg) {
            errors.add(msg);
        }

        Token peek() {
            if (pos < tokens.size()) {
                return tokens.get(pos);
            }
            return new Token(TOK_EOF, "", 0, 0);
        }

        Token advance() {
            Token tok = peek();
            if (pos < tokens.size()) {
                pos++;
            }
            return tok;
        }

        /** The name of a kind passed to {@link #expect}, for LexDiag.expected (F-0944). */
        private static String tokenText(int kind) {
            return switch (kind) {
                case TOK_COLON -> "COLON";
                case TOK_COMMA -> "COMMA";
                case TOK_GT -> "GT";
                case TOK_IDENT -> "IDENT";
                case TOK_LBRACE -> "LBRACE";
                case TOK_LBRACKET -> "LBRACKET";
                case TOK_LPAREN -> "LPAREN";
                case TOK_NUMBER -> "NUMBER";
                case TOK_RBRACE -> "RBRACE";
                case TOK_RBRACKET -> "RBRACKET";
                case TOK_RPAREN -> "RPAREN";
                case TOK_SEMICOLON -> "SEMICOLON";
                default -> "token";
            };
        }

        Token expect(int kind) {
            Token tok = advance();
            if (tok.kind != kind) {
                errors.add(LexDiag.expected(fileName, tok.line, tok.col, tokenText(kind), tok.value));
            }
            return tok;
        }

        Token expectIdent(String value) {
            Token tok = advance();
            if (tok.kind != TOK_IDENT || !tok.value.equals(value)) {
                addError(String.format("line %d: expected '%s', got '%s'",
                    tok.line, value, tok.value));
            }
            return tok;
        }

        /**
         * Whether a line break separates the next token from the last one read.
         * F-0218: TypeScript allows none before a postfix {@code ++} / {@code --}
         * or between {@code return} and its value; there it ends the statement.
         */
        boolean onNewLine() {
            return pos > 0 && peek().line > tokens.get(pos - 1).line;
        }

        boolean check(int kind) {
            return peek().kind == kind;
        }

        boolean checkIdent(String value) {
            Token t = peek();
            return t.kind == TOK_IDENT && t.value.equals(value);
        }

        boolean match(int kind) {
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

        void skipSemicolons() {
            while (check(TOK_SEMICOLON)) {
                advance();
            }
        }

        int peekNextKind() {
            if (pos + 1 < tokens.size()) {
                return tokens.get(pos + 1).kind;
            }
            return TOK_EOF;
        }

        // -- Top-level ------------------------------------------------

        static final java.util.Set<String> VALID_BASE_CLASSES =
            java.util.Set.of("SmartContract", "StatefulSmartContract", "UnsafeSmartContract");

        ContractNode parseContract() throws ParseException {
            // N-011: mirror the TS reference (01-parse.ts). Scan EVERY top-level
            // class; only one whose `extends` names a valid base is the contract.
            // Other classes are ignored wherever they sit. Each valid class after
            // the first is an error, and the LAST valid class is the one parsed.
            List<Integer> valid = new ArrayList<>(); // token index of each valid `class` keyword
            // F-0193: token index just past each valid class's balanced body.
            java.util.Map<Integer, Integer> classEnd = new java.util.HashMap<>();
            while (!check(TOK_EOF)) {
                if (checkIdent("import")) {
                    skipImport();
                    continue;
                }

                Token declTok = peek();
                // export class ... / export default class ...
                if (checkIdent("export")) {
                    advance();
                    if (checkIdent("default")) {
                        advance();
                    }
                    if (!checkIdent("class")) {
                        skipStatement();
                        continue;
                    }
                }

                if (checkIdent("class")) {
                    int classPos = pos;
                    advance();
                    match(TOK_IDENT); // class name
                    String base = null;
                    if (matchIdent("extends") && check(TOK_IDENT)) {
                        base = peek().value;
                    }
                    // Skip the rest of the header and the balanced class body.
                    skipStatement();
                    if (base != null && VALID_BASE_CLASSES.contains(base)) {
                        classEnd.put(classPos, pos);
                        // The TS reference locates a declaration at its first
                        // token (`export` included).
                        if (!valid.isEmpty()) {
                            addError(LexDiag.at(fileName, declTok.line, declTok.col,
                                "Only one SmartContract subclass is allowed per file"));
                        }
                        valid.add(classPos);
                    }
                    continue;
                }

                skipStatement();
            }

            if (valid.isEmpty()) {
                throw new ParseException(LexDiag.at(fileName, 1, 0,
                    "No class extending SmartContract, StatefulSmartContract, or UnsafeSmartContract found"));
            }

            int last = valid.get(valid.size() - 1);
            pos = last;
            ContractNode contract = parseClass();
            // F-0193: the member loop must end at the class's own `}`. A member
            // it misread can close the class early and leave later members
            // unread; refuse that instead of compiling without them.
            if (pos != classEnd.get(last)) {
                Token t = peek();
                addError(LexDiag.at(fileName, t.line, t.col, "Declaration or statement expected, got '" + t.value + "'"));
            }
            return contract;
        }

        void skipImport() {
            advance(); // consume 'import'
            while (!check(TOK_EOF)) {
                Token t = peek();
                if (t.kind == TOK_SEMICOLON) {
                    advance();
                    return;
                }
                if (t.kind == TOK_IDENT
                    && (t.value.equals("import") || t.value.equals("export") || t.value.equals("class"))) {
                    return;
                }
                advance();
            }
        }

        void skipStatement() {
            int depth = 0;
            while (!check(TOK_EOF)) {
                Token t = peek();
                if (t.kind == TOK_LBRACE) {
                    depth++;
                    advance();
                } else if (t.kind == TOK_RBRACE) {
                    if (depth <= 0) {
                        // F-0037: a `}` that closes nothing. Every caller is
                        // the top-level loop, which calls again until the end
                        // of the file, so returning here without consuming it
                        // looped forever. Refuse it, as the TS tier does, and
                        // move on.
                        addError(String.format(
                            "line %d: Declaration or statement expected, got '}'", t.line));
                        advance();
                        return;
                    }
                    depth--;
                    advance();
                    if (depth == 0) {
                        return;
                    }
                } else if (t.kind == TOK_SEMICOLON && depth == 0) {
                    advance();
                    return;
                } else {
                    advance();
                }
            }
        }

        ContractNode parseClass() throws ParseException {
            expectIdent("class");

            Token nameTok = expect(TOK_IDENT);
            String contractName = nameTok.value;

            String parentClass = "SmartContract";
            if (matchIdent("extends")) {
                Token parentTok = expect(TOK_IDENT);
                parentClass = parentTok.value;
            }

            if (!VALID_BASE_CLASSES.contains(parentClass)) {
                throw new ParseException(
                    "No class extending SmartContract, StatefulSmartContract, or UnsafeSmartContract found"
                );
            }

            Token openBrace = expect(TOK_LBRACE);

            List<PropertyNode> properties = new ArrayList<>();
            MethodNode constructor = null;
            List<MethodNode> methods = new ArrayList<>();

            while (!check(TOK_RBRACE) && !check(TOK_EOF)) {
                skipSemicolons();
                if (check(TOK_RBRACE) || check(TOK_EOF)) {
                    break;
                }

                Object member = parseClassMember();
                if (member == null) {
                    continue;
                }
                if (member instanceof PropertyNode pn) {
                    properties.add(pn);
                } else if (member instanceof MethodNode mn) {
                    if (mn.name().equals("constructor")) {
                        if (constructor != null) {
                            addError("duplicate constructor");
                        }
                        constructor = mn;
                    } else {
                        methods.add(mn);
                    }
                }
            }

            // N-199 (R75): a directive in the class body that no member reads.
            reportLostDirectives(openBrace, peek());

            expect(TOK_RBRACE);

            if (constructor == null) {
                addError("contract must have a constructor");
                constructor = new MethodNode(
                    "constructor",
                    new ArrayList<>(),
                    new ArrayList<>(),
                    Visibility.PUBLIC,
                    new SourceLocation(fileName, 1, 0)
                );
            }

            ParentClass pc = ParentClass.fromCanonical(parentClass);
            return new ContractNode(contractName, pc, properties, constructor, methods, fileName);
        }

        // -- Class members --------------------------------------------

        Object parseClassMember() throws ParseException {
            SourceLocation location = loc();

            // Capture the leading-comment trivia for this member so we can
            // detect the .runar.ts comment directives (#109 @embedAlways on a
            // readonly field, #123 @sighash on a public method).
            int prevTokenLine = pos > 0 ? tokens.get(pos - 1).line : 0;
            List<CommentInfo> leadingInfos = leadingCommentInfos(prevTokenLine, location.line(), location.column());
            String leadingComments = collectLeadingComments(prevTokenLine, location.line(), location.column());

            String visibility = "private";
            boolean isReadonly = false;
            boolean isStatic = false;

            while (true) {
                if (!isStatic && checkIdent("static") && pos + 1 < tokens.size()
                        && tokens.get(pos + 1).kind == TOK_IDENT) {
                    // N-050: `static` used to be read as the member NAME, which
                    // skipped the member and refused the contract by accident.
                    isStatic = true;
                    advance();
                } else if (checkIdent("public")) {
                    visibility = "public";
                    advance();
                } else if (checkIdent("private")) {
                    visibility = "private";
                    advance();
                } else if (checkIdent("protected")) {
                    visibility = "private";
                    advance();
                } else if (checkIdent("readonly")) {
                    isReadonly = true;
                    advance();
                } else if ((checkIdent("async") || checkIdent("override")) && pos + 1 < tokens.size()
                        && (tokens.get(pos + 1).kind == TOK_IDENT || tokens.get(pos + 1).kind == TOK_STAR)
                        && tokens.get(pos + 1).line == peek().line) {
                    // F-0193: `async` / `override` do not change a method (the
                    // TS reference keeps it; on a line of their own TS reads them
                    // as a property name). Read as the member NAME, they sent
                    // the member to the skipper, which swallowed every later
                    // member.
                    advance();
                } else if (check(TOK_STAR) && pos + 1 < tokens.size() && tokens.get(pos + 1).kind == TOK_IDENT
                        && tokens.get(pos + 1).line == peek().line) {
                    // F-0193: the generator `*` does not change a method either.
                    advance();
                } else {
                    break;
                }
            }

            if (checkIdent("constructor")) {
                return parseConstructorMethod(location);
            }

            // F-0193 / F-0255: a get/set accessor is not a contract method (the
            // TS reference's getMethods() returns none). It is skipped exactly,
            // so it never ends the parse of the members after it. A `public`
            // one is refused: its author means a spending path, which would
            // silently not exist.
            if ((checkIdent("get") || checkIdent("set")) && pos + 1 < tokens.size()
                    && tokens.get(pos + 1).kind == TOK_IDENT) {
                advance();
                String accessorName = advance().value;
                if (visibility.equals("public")) {
                    addError(LexDiag.at(fileName, location.line(), location.column(),
                        LexDiag.publicAccessor(accessorName)));
                }
                int start = pos;
                skipAccessorRest(location, accessorName);
                if (!visibility.equals("public") && mayHoldCheck(start)) {
                    addError(LexDiag.at(fileName, location.line(), location.column(),
                        LexDiag.callInIgnoredMember("accessor '" + accessorName + "'")));
                }
                return null;
            }

            if (peek().kind != TOK_IDENT) {
                // F-0193: a member that does not start with a name (a string,
                // number or computed name, a stray token) is refused. Skipping
                // it silently one token at a time let its `}` end the class.
                Token t = advance();
                // F-0176: a quoted, numeric or computed name gets the shared
                // sentence (the TS and Go tiers used to accept such a property).
                String message = (t.kind == TOK_STRING || t.kind == TOK_NUMBER || t.kind == TOK_LBRACKET)
                    ? LexDiag.NON_IDENTIFIER_MEMBER_NAME
                    : LexDiag.unsupportedMember(t.value);
                addError(LexDiag.at(fileName, location.line(), location.column(), message));
                return null;
            }

            Token nameTok = advance();
            String memberName = nameTok.value;

            // Method: name(...)
            if (check(TOK_LPAREN)) {
                if (isStatic) {
                    // N-050: a static method is not a contract method.
                    addError(LexDiag.staticMethod(memberName));
                }
                methodComments.addAll(leadingInfos);
                return parseMethod(memberName, visibility, location, leadingComments);
            }

            // F-0193: `x?: T` and `x!: T` are the property `x: T`, as in TS.
            if ((check(TOK_QUESTION) || check(TOK_BANG)) && pos + 1 < tokens.size()
                    && tokens.get(pos + 1).kind == TOK_COLON) {
                advance();
            }

            // Property: name: Type
            if (!isStatic && (check(TOK_COLON) || check(TOK_SEMICOLON) || check(TOK_ASSIGN))) {
                propertyComments.addAll(leadingInfos);
            }
            if (check(TOK_COLON)) {
                advance();
                TypeNode typeNode = parseType();

                Expression initializer = null;
                int start = pos;
                if (check(TOK_ASSIGN)) {
                    advance();
                    initializer = parseExpression();
                }

                if (isStatic && mayHoldCheck(start)) {
                    addError(LexDiag.at(fileName, location.line(), location.column(),
                        LexDiag.callInIgnoredMember("static property '" + memberName + "'")));
                }
                skipSemicolons();
                if (isStatic) {
                    // Not a method: keep the pre-N-050 handling of a static
                    // member (dropped), but parsed exactly (F-0193).
                    return null;
                }
                // Issue #109: a `/** @embedAlways */` (or `// @embedAlways`)
                // directive immediately preceding the field opts it out of DCE.
                boolean embedAlways = EMBED_ALWAYS_RE.matcher(leadingComments).find();
                return new PropertyNode(
                    memberName,
                    typeNode,
                    isReadonly,
                    initializer,
                    location,
                    null,
                    embedAlways
                );
            }

            // Property without type annotation
            if (check(TOK_SEMICOLON)) {
                advance();
                addError(String.format("property '%s' must have an explicit type annotation", memberName));
                return new PropertyNode(
                    memberName,
                    new CustomType("unknown"),
                    isReadonly,
                    null,
                    location,
                    null
                );
            }

            // F-0193: property with no type annotation and an initializer
            // (`x = 1n`, with or without `;`). Refused, as in TS; parsed
            // exactly so a missing `;` does not take the next member with it.
            if (check(TOK_ASSIGN)) {
                advance();
                Expression initializer = parseExpression();
                skipSemicolons();
                addError(LexDiag.at(fileName, location.line(), location.column(),
                    String.format("property '%s' must have an explicit type annotation", memberName)));
                return new PropertyNode(
                    memberName,
                    new CustomType("unknown"),
                    isReadonly,
                    initializer,
                    location,
                    null
                );
            }

            // F-0193: any other member shape is refused, and the skip after it
            // stops at the end of that one member.
            addError(LexDiag.at(fileName, location.line(), location.column(),
                LexDiag.unsupportedMember(memberName)));
            skipToNextMember();
            return null;
        }

        /** Skip one bracket group; the current token is its opener. */
        void skipBalanced() {
            int depth = 0;
            while (!check(TOK_EOF)) {
                Token tok = peek();
                int kind = tok.kind;
                // F-0193: `public` / `private` / `protected` followed by a name
                // or `*` inside an accessor's brackets starts a class member
                // (class bodies are strict code, where those words are
                // reserved), so the accessor was not closed before it. Refused:
                // skipping it would drop the member.
                if (kind == TOK_IDENT
                        && (tok.value.equals("public") || tok.value.equals("private") || tok.value.equals("protected"))
                        && pos + 1 < tokens.size()
                        && (tokens.get(pos + 1).kind == TOK_IDENT || tokens.get(pos + 1).kind == TOK_STAR)) {
                    addError(LexDiag.at(fileName, tok.line, tok.col, LexDiag.memberInAccessor(tok.value)));
                }
                if (kind == TOK_LPAREN || kind == TOK_LBRACKET || kind == TOK_LBRACE) {
                    depth++;
                } else if (kind == TOK_RPAREN || kind == TOK_RBRACKET || kind == TOK_RBRACE) {
                    depth--;
                    if (depth <= 0) {
                        advance();
                        return;
                    }
                }
                advance();
            }
        }

        /** F-0193: words that can stand before a type (so a `{` after them opens an object type). */
        private static final java.util.Set<String> TYPE_PREFIX_WORDS = java.util.Set.of(
            "keyof", "typeof", "readonly", "unique", "infer", "asserts", "is", "extends", "new", "abstract");

        /** F-0193: can {@code t} be the last token of a TypeScript type? */
        private static boolean endsType(Token t) {
            if (t.kind == TOK_IDENT) {
                return !TYPE_PREFIX_WORDS.contains(t.value);
            }
            return t.kind == TOK_RPAREN || t.kind == TOK_RBRACKET || t.kind == TOK_GT || t.kind == TOK_RSHIFT
                || t.kind == TOK_RBRACE || t.kind == TOK_STRING || t.kind == TOK_NUMBER;
        }

        /**
         * F-0193: skip a get/set accessor after its name: the parameter list,
         * an optional return type, and one body, a {@code ;}, or nothing at a
         * line break (ASI) or before the class's {@code }}.
         *
         * <p>The return-type scan stops at the first token no type can take
         * after the one before it: a {@code {} after a token that can end a
         * type is the body; a token on a later line, or an identifier right
         * after a type, starts the next member. A {@code {} after anything
         * else ({@code :}, {@code |}, {@code &}, {@code =>}, {@code <},
         * {@code ,}, {@code ?}, {@code (}, {@code keyof}, {@code is},
         * {@code readonly}, ...) opens an object type. Whatever it cannot
         * place is refused, never skipped silently.
         */
        void skipAccessorRest(SourceLocation location, String name) {
            if (!check(TOK_LPAREN)) {
                addError(LexDiag.at(fileName, location.line(), location.column(), LexDiag.unsupportedMember(name)));
                skipToNextMember();
                return;
            }
            skipBalanced();
            Token prev = tokens.get(pos - 1);
            if (check(TOK_COLON)) {
                prev = advance();
                while (!check(TOK_EOF)) {
                    Token t = peek();
                    int kind = t.kind;
                    if (endsType(prev)
                            && ((t.line > prev.line && kind != TOK_PIPE && kind != TOK_AMP)
                                || (kind == TOK_IDENT && !t.value.equals("is") && !t.value.equals("extends")))) {
                        break;
                    }
                    if (kind == TOK_LPAREN || kind == TOK_LBRACKET) {
                        skipBalanced();
                        prev = tokens.get(pos - 1);
                    } else if (kind == TOK_LBRACE) {
                        if (endsType(prev)) {
                            break;
                        }
                        skipBalanced();
                        prev = tokens.get(pos - 1);
                    } else if (kind == TOK_SEMICOLON || kind == TOK_RBRACE) {
                        break;
                    } else {
                        prev = advance();
                    }
                }
            }
            Token t = peek();
            if (t.kind == TOK_LBRACE && endsType(prev)) {
                skipBalanced();
                if (check(TOK_LBRACE)) {
                    addError(LexDiag.at(fileName, location.line(), location.column(), LexDiag.unsupportedMember(name)));
                }
            } else if (t.kind == TOK_SEMICOLON) {
                advance();
            } else if (endsType(prev) && (t.line > prev.line || t.kind == TOK_RBRACE)) {
                // A body-less accessor ended by a line break or the class's `}`.
                return;
            } else {
                addError(LexDiag.at(fileName, location.line(), location.column(), LexDiag.unsupportedMember(name)));
                skipToNextMember();
            }
        }

        /** The tokens after which a {@code (} groups or belongs to a statement. */
        private static final Set<Integer> BEFORE_GROUPING = Set.of(
            TOK_LPAREN, TOK_LBRACE, TOK_LBRACKET, TOK_SEMICOLON, TOK_COMMA, TOK_COLON, TOK_QUESTION, TOK_ARROW,
            TOK_ASSIGN, TOK_PLUSEQ, TOK_MINUSEQ, TOK_STAREQ, TOK_PERCENTEQ,
            TOK_EQEQ, TOK_NOTEQ, TOK_EQEQEQ, TOK_NOTEQEQ, TOK_LT, TOK_LTEQ, TOK_GTEQ, TOK_LSHIFT, TOK_PLUS,
            TOK_MINUS, TOK_STAR, TOK_PERCENT, TOK_TILDE, TOK_AMP, TOK_PIPE, TOK_CARET, TOK_AMPAMP, TOK_PIPEPIPE);
        private static final Set<String> BEFORE_GROUPING_WORDS =
            Set.of("if", "for", "while", "switch", "catch", "return", "typeof", "void");

        /**
         * Whether the tokens from {@code start} to the current one are not provably
         * free of a call, {@code new} and {@code throw}: only a {@code (} after a
         * token no callee ends with passes. A template or a regular expression (any
         * {@code /}) can hide a call.
         */
        boolean mayHoldCheck(int start) {
            boolean grouping = true;
            boolean typeArgs = false;
            boolean afterDot = false;
            for (Token t : tokens.subList(start, Math.max(start, Math.min(pos, tokens.size())))) {
                String word = t.kind == TOK_IDENT && !afterDot ? t.value : "";
                if ((t.kind == TOK_LPAREN && !grouping) || t.kind == TOK_SLASH || t.kind == TOK_SLASHEQ
                        || word.equals("new") || word.equals("throw") || t.template) {
                    return true;
                }
                if (t.kind == TOK_GT || t.kind == TOK_RSHIFT) {
                    grouping = !typeArgs; // `f<T>(`
                } else if (t.kind != TOK_BANG) { // `f!(` calls, `= !(` does not
                    grouping = BEFORE_GROUPING.contains(t.kind) || BEFORE_GROUPING_WORDS.contains(word);
                }
                typeArgs |= t.kind == TOK_LT || t.kind == TOK_LSHIFT;
                afterDot = t.kind == TOK_DOT;
            }
            return false;
        }

        void skipToNextMember() {
            int depth = 0;
            while (!check(TOK_EOF)) {
                Token t = peek();
                if (t.kind == TOK_LBRACE) {
                    depth++;
                    advance();
                } else if (t.kind == TOK_RBRACE) {
                    if (depth <= 0) {
                        return;
                    }
                    depth--;
                    advance();
                    if (depth == 0) {
                        // F-0193: the `}` that ends this member's body ends the
                        // member. Running on to the next depth-0 `;` swallowed
                        // every later member.
                        return;
                    }
                } else if (t.kind == TOK_SEMICOLON && depth == 0) {
                    advance();
                    return;
                } else {
                    advance();
                }
            }
        }

        // -- Constructor ----------------------------------------------

        MethodNode parseConstructorMethod(SourceLocation location) throws ParseException {
            expectIdent("constructor");
            List<ParamNode> params = parseParams();

            if (check(TOK_COLON)) {
                advance();
                parseType();
            }

            List<Statement> body = parseBlock();
            return new MethodNode("constructor", params, body, Visibility.PUBLIC, location);
        }

        // -- Methods --------------------------------------------------

        MethodNode parseMethod(String name, String visibility, SourceLocation location,
                               String leadingComments) throws ParseException {
            List<ParamNode> params = parseParams();

            TypeNode declaredReturn = null;
            if (check(TOK_COLON)) {
                advance();
                // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
                TypeNode returnType = parseType();
                String unknownReturn = LexDiag.unknownReturnType(returnType, name, visibility.equals("public"));
                if (unknownReturn != null) addError(unknownReturn);
                declaredReturn = MethodNode.declaredReturnType(returnType);
            }

            List<Statement> body = parseBlock();

            Visibility vis = visibility.equals("public") ? Visibility.PUBLIC : Visibility.PRIVATE;
            Integer sighashType = parseSighashDirective(name, vis, leadingComments, location);
            // `/** @bindingVariant <lowS|all> */` -> per-method binding construction (ports #170).
            String bindingVariant = parseBindingVariantDirective(name, vis, leadingComments, location);
            return new MethodNode(name, params, body, vis, location, sighashType, bindingVariant, declaredReturn);
        }

        /**
         * Ports #170: detect + parse a {@code @bindingVariant} directive in a
         * method's leading trivia, with the same fail-closed rules as
         * {@link #parseSighashDirective}. {@code null} when no directive is
         * present. Mirrors the TS parseBindingVariantOnMethod.
         */
        String parseBindingVariantDirective(String name, Visibility vis, String leadingComments,
                                            SourceLocation location) {
            runar.compiler.passes.BindingVariantDirective.Result result =
                runar.compiler.passes.BindingVariantDirective.extract(leadingComments);
            if (result == null) return null;
            if (vis != Visibility.PUBLIC) {
                addError(LexDiag.at(fileName, location.line(), location.column(), String.format(
                    "@bindingVariant directive on non-public method '%s' has no effect "
                    + "— only public methods are spending entry points", name)));
                return null;
            }
            if (result.isError()) {
                addError(LexDiag.at(fileName, location.line(), location.column(),
                    String.format("Method '%s': %s", name, result.error())));
                return null;
            }
            return result.value();
        }

        /**
         * Issue #123: detect + parse a {@code /** @sighash <FLAGS> *&#47;} (or
         * {@code // @sighash ...}) directive in a method's leading trivia.
         * Returns the numeric sighash type, or {@code null} when no directive is
         * present. Pushes an error for a malformed flag list or a directive on a
         * non-public method (only public methods are spending entry points).
         */
        Integer parseSighashDirective(String name, Visibility vis, String leadingComments,
                                      SourceLocation location) {
            if (leadingComments == null || !SIGHASH_TOKEN_RE.matcher(leadingComments).find()) {
                return null;
            }
            // N-039 (R88a): located at the method declaration, like the TS reference.
            if (vis != Visibility.PUBLIC) {
                addError(LexDiag.at(fileName, location.line(), location.column(), String.format(
                    "@sighash directive on non-public method '%s' has no effect "
                    + "— only public methods are spending entry points", name)));
                return null;
            }
            // Non-null: the marker is present (checked above). A malformed or
            // duplicated directive comes back as an error, never as "no
            // directive" (F-039).
            SighashDirective.Result result = SighashDirective.extractSighashDirective(leadingComments);
            if (result == null) {
                addError(LexDiag.at(fileName, location.line(), location.column(),
                    String.format("Method '%s': %s", name, SighashDirective.SIGHASH_MALFORMED_ERROR)));
                return null;
            }
            if (result.isError()) {
                addError(LexDiag.at(fileName, location.line(), location.column(),
                    String.format("Method '%s': %s", name, result.error())));
                return null;
            }
            return result.value();
        }

        // -- Parameters -----------------------------------------------

        List<ParamNode> parseParams() throws ParseException {
            expect(TOK_LPAREN);
            List<ParamNode> params = new ArrayList<>();

            while (!check(TOK_RPAREN) && !check(TOK_EOF)) {
                // F-0108: constructor parameter properties (`public x: T`,
                // `readonly x: T`, ...) and optional `x?: T` used to be
                // accepted with the modifier / `?` silently dropped.
                // spec/grammar.md §7 allows only `Identifier ':' Type`.
                List<String> modifiers = new ArrayList<>();
                while (peek().kind == TOK_IDENT
                    && (peek().value.equals("public") || peek().value.equals("private")
                        || peek().value.equals("protected") || peek().value.equals("readonly"))) {
                    modifiers.add(advance().value);
                }

                Token nameTok = expect(TOK_IDENT);
                String paramName = nameTok.value;

                if (paramName.equals("this")) {
                    // F-0108: a TS `this: T` parameter is not a real argument;
                    // it used to become an ABI parameter named `this`.
                    addError(String.format(
                        "line %d: 'this' parameter is not supported in Rúnar contracts", nameTok.line));
                }

                if (!modifiers.isEmpty()) {
                    addError(String.format(
                        "line %d: parameter '%s': parameter modifiers (%s) are not supported in Rúnar contracts; "
                            + "declare the property and assign it in the constructor",
                        nameTok.line, paramName, String.join(" ", modifiers)));
                }

                if (match(TOK_QUESTION)) {
                    addError(String.format(
                        "line %d: parameter '%s': optional parameters ('?') are not supported in Rúnar contracts",
                        nameTok.line, paramName));
                }

                TypeNode typ = null;
                if (match(TOK_COLON)) {
                    typ = parseType();
                }
                if (typ == null) {
                    addError(String.format("parameter '%s' must have an explicit type annotation", paramName));
                    typ = new CustomType("unknown");
                }
                params.add(new ParamNode(paramName, typ));

                if (!match(TOK_COMMA)) {
                    break;
                }
            }

            expect(TOK_RPAREN);
            return params;
        }

        // -- Type parsing ---------------------------------------------

        TypeNode parseType() throws ParseException {
            Token tok = peek();

            if (tok.kind != TOK_IDENT) {
                addError(String.format("line %d: expected type name, got '%s'", tok.line, tok.value));
                advance();
                return new CustomType("unknown");
            }

            String name = tok.value;
            advance();

            if (name.equals("FixedArray")) {
                if (match(TOK_LT)) {
                    TypeNode elem = nest.nested(this::parseType);
                    expect(TOK_COMMA);
                    Token sizeTok = expect(TOK_NUMBER);
                    // N-120: the TS reference reads the size with
                    // parseInt(text, 10), which refuses a 0x/0o/0b spelling.
                    if (sizeTok.kind == TOK_NUMBER) {
                        int off = offsetOf(sizeTok.line, sizeTok.col);
                        String raw = source.substring(off, IntLiteral.scanEnd(source, off));
                        // N-307: so is a bigint suffix (`2n`) or a separator (`1_0`).
                        if (raw.matches("0[xXoObB].*") || raw.contains("_") || raw.endsWith("n")) {
                            addError(String.format(
                                "line %d: FixedArray size must be a positive integer literal, got '%s'",
                                sizeTok.line, raw));
                            expect(TOK_GT);
                            return new CustomType(name);
                        }
                    }
                    int size;
                    try {
                        size = Integer.parseInt(sizeTok.value);
                    } catch (NumberFormatException ex) {
                        size = 0;
                        addError(String.format(
                            "line %d: FixedArray size must be a non-negative integer literal",
                            sizeTok.line));
                    }
                    expect(TOK_GT);
                    return new FixedArrayType(elem, size);
                }
                return new CustomType(name);
            }

            // Generic types we don't support — skip type args. F-0037: a
            // TypeScript keyword type takes no type arguments, so the `<`
            // after one is the less-than operator (`a as bigint < b` is
            // `(a as bigint) < b`).
            // Nor does a `<` on a later line open type arguments
            // (TypeScript's rule).
            if (check(TOK_LT) && !TS_KEYWORD_TYPES.contains(name) && peek().line == tok.line) {
                skipTypeArgs();
            }

            // Array type T[]
            if (check(TOK_LBRACKET) && peekNextKind() == TOK_RBRACKET) {
                advance();
                advance();
                addError(String.format("use FixedArray<T, N> instead of %s[]", name));
            }

            // `number` is not a Rúnar type (R-301). parseTsTypeName maps it onto
            // BIGINT, which is the right lowering but the wrong silence: a
            // contract declaring `x: number` compiled to the same script as
            // `x: bigint` with nothing said. The go and rust tiers have always
            // refused it here. The mapping stays so the rest of the parse
            // continues on a sane node.
            if ("number".equals(name)) {
                addError("'number' type is not allowed in Runar contracts; use 'bigint' instead");
            }

            return parseTsTypeName(name);
        }

        /**
         * Skip a {@code <...>} type argument list.
         *
         * <p>F-0037: the skip is bounded by the shape of a type list. It used
         * to count only {@code <} and {@code >}, so
         * {@code a as Foo < b; assert(...); c > d} deleted every token up to
         * the next {@code >}, statements included. Now a token that cannot
         * continue a type list is an error and is not consumed:
         * <ul>
         *   <li>outside brackets, two operands may not be adjacent, and
         *       {@code (} or <code>{</code> may not follow an operand (no
         *       call, no next statement);</li>
         *   <li>{@code (...)} holds no nested {@code (}, and no bracket group
         *       holds a {@code (};</li>
         *   <li>{@code ;} is legal only directly inside <code>{...}</code>;
         *       brackets must balance;</li>
         *   <li>no operator, {@code =}, {@code >>} or {@code >=} anywhere.</li>
         * </ul>
         */
        void skipTypeArgs() {
            if (!match(TOK_LT)) {
                return;
            }
            int angle = 1;
            java.util.ArrayDeque<Integer> groups = new java.util.ArrayDeque<>();
            boolean operand = false;
            while (angle > 0) {
                Token tok = peek();
                int k = tok.kind;
                boolean ok;
                if (!groups.isEmpty()) {
                    int open = groups.peek();
                    if (k == TOK_LBRACKET || k == TOK_LBRACE) {
                        ok = true;
                        groups.push(k);
                    } else if (k == TOK_RPAREN || k == TOK_RBRACKET || k == TOK_RBRACE) {
                        ok = (open == TOK_LPAREN && k == TOK_RPAREN)
                            || (open == TOK_LBRACKET && k == TOK_RBRACKET)
                            || (open == TOK_LBRACE && k == TOK_RBRACE);
                        groups.pop();
                        operand = true;
                    } else if (k == TOK_SEMICOLON) {
                        ok = open == TOK_LBRACE;
                    } else {
                        ok = k == TOK_IDENT || k == TOK_NUMBER || k == TOK_STRING || k == TOK_COMMA
                            || k == TOK_DOT || k == TOK_PIPE || k == TOK_AMP || k == TOK_COLON
                            || k == TOK_QUESTION || k == TOK_ARROW || k == TOK_LT || k == TOK_GT;
                    }
                } else if (k == TOK_IDENT || k == TOK_NUMBER || k == TOK_STRING) {
                    ok = !operand;
                    operand = !(k == TOK_IDENT && TS_TYPE_PREFIX_OPERATORS.contains(tok.value));
                } else if (k == TOK_LPAREN || k == TOK_LBRACE) {
                    ok = !operand;
                    groups.push(k);
                } else if (k == TOK_LBRACKET) {
                    ok = true;
                    groups.push(k);
                } else if (k == TOK_LT) {
                    ok = operand;
                    angle++;
                    operand = false;
                } else if (k == TOK_GT) {
                    ok = operand;
                    angle--;
                } else if (k == TOK_COMMA || k == TOK_PIPE || k == TOK_AMP || k == TOK_DOT
                    || k == TOK_ARROW) {
                    ok = operand;
                    operand = false;
                } else {
                    ok = false;
                }
                if (!ok) {
                    addError(String.format(
                        "line %d: '>' expected to close the type argument list, got '%s'",
                        tok.line, tok.value));
                    return;
                }
                advance();
            }
        }

        // -- Block ----------------------------------------------------

        List<Statement> parseBlock() throws ParseException {
            expect(TOK_LBRACE);
            List<Statement> stmts = new ArrayList<>();

            while (!check(TOK_RBRACE) && !check(TOK_EOF)) {
                // F-064: a stray `;` is an EmptyStatement, refused by
                // parseStatement -- no longer swallowed here.
                Statement stmt = parseStatement();
                if (stmt != null) {
                    stmts.add(stmt);
                }
            }

            expect(TOK_RBRACE);
            return stmts;
        }

        // -- Statements -----------------------------------------------

        Statement parseStatement() throws ParseException {
            return nest.nested(this::parseStatementInner);
        }

        Statement parseStatementInner() throws ParseException {
            SourceLocation location = loc();
            Token tok = peek();

            // F-064: refuse every statement kind outside spec/grammar.md §9
            // with the TS reference's diagnostic instead of falling through to
            // the expression parser (or silently skipping a `;`).
            String unsupported = unsupportedStatementKind();
            if (unsupported != null) {
                addError("line " + location.line() + ": Unsupported statement kind: " + unsupported);
                skipUnsupportedStatement();
                return null;
            }

            // N-054: `var` is a mutable `let`.
            if (tok.kind == TOK_IDENT && (tok.value.equals("const") || tok.value.equals("let") || tok.value.equals("var"))) {
                return parseVariableDecl(location);
            }
            if (tok.kind == TOK_IDENT && tok.value.equals("if")) {
                return parseIf(location);
            }
            if (tok.kind == TOK_IDENT && tok.value.equals("for")) {
                return parseFor(location);
            }
            if (tok.kind == TOK_IDENT && tok.value.equals("return")) {
                return parseReturn(location);
            }
            return parseExpressionStatement(location);
        }

        /** The ts.SyntaxKind name of an unsupported statement starting here, or null. */
        String unsupportedStatementKind() {
            Token tok = peek();
            if (tok.kind == TOK_SEMICOLON) return "EmptyStatement";
            if (tok.kind == TOK_LBRACE) return "Block";
            if (tok.kind != TOK_IDENT) return null;
            String kw = UNSUPPORTED_STATEMENT_KEYWORDS.get(tok.value);
            if (kw != null) return kw;
            if (peekNextKind() == TOK_COLON) return "LabeledStatement";
            if (tok.value.equals("for") && pos + 4 < tokens.size()) {
                // for (const|let <name> in|of ...)
                Token lp = tokens.get(pos + 1);
                Token decl = tokens.get(pos + 2);
                Token name = tokens.get(pos + 3);
                Token op = tokens.get(pos + 4);
                boolean isDecl = decl.kind == TOK_IDENT
                    && (decl.value.equals("const") || decl.value.equals("let") || decl.value.equals("var"));
                if (lp.kind == TOK_LPAREN && isDecl && name.kind == TOK_IDENT && op.kind == TOK_IDENT) {
                    if (op.value.equals("in")) return "ForInStatement";
                    if (op.value.equals("of")) return "ForOfStatement";
                }
            }
            return null;
        }

        /**
         * Consume a refused statement: tokens up to a `;` or a closing brace at
         * nesting depth 0, stopping before a `}` that closes the enclosing block.
         */
        void skipUnsupportedStatement() {
            int depth = 0;
            while (!check(TOK_EOF)) {
                Token tok = peek();
                if (tok.kind == TOK_LBRACE || tok.kind == TOK_LPAREN || tok.kind == TOK_LBRACKET) {
                    depth++;
                } else if (tok.kind == TOK_RBRACE || tok.kind == TOK_RPAREN || tok.kind == TOK_RBRACKET) {
                    if (depth == 0) return;
                    depth--;
                    advance();
                    if (depth == 0 && tok.kind == TOK_RBRACE) return;
                    continue;
                } else if (tok.kind == TOK_SEMICOLON && depth == 0) {
                    advance();
                    return;
                }
                advance();
            }
        }

        Statement parseVariableDecl(SourceLocation locArg) throws ParseException {
            Token keyword = advance();
            // The Java AST's VariableDeclStatement carries no mutable flag, so
            // `const` is remembered by identity in constDecls (N-342).

            Token nameTok = expect(TOK_IDENT);
            String varName = nameTok.value;

            TypeNode typeNode = null;
            if (match(TOK_COLON)) {
                typeNode = parseType();
            }

            Expression init = null;
            if (match(TOK_ASSIGN)) {
                init = parseExpression();
            }
            if (init == null) {
                // F-0260: refused, as the TS reference does; the zero
                // placeholder only keeps the AST well-formed after the error.
                addError(LexDiag.missingInitializer(locArg, varName));
                init = new BigIntLiteral(BigInteger.ZERO);
            }

            match(TOK_SEMICOLON); // F-064: one terminator; a second `;` is an EmptyStatement
            VariableDeclStatement decl = new VariableDeclStatement(varName, typeNode, init, locArg);
            if (keyword.value.equals("const")) constDecls.add(decl);
            return decl;
        }

        Statement parseIf(SourceLocation locArg) throws ParseException {
            expectIdent("if");
            expect(TOK_LPAREN);
            Expression condition = parseExpression();
            expect(TOK_RPAREN);

            List<Statement> thenBlock = parseBlockOrStatement();

            List<Statement> elseBlock = null;
            if (matchIdent("else")) {
                if (checkIdent("if")) {
                    SourceLocation elifLoc = loc();
                    // F-213 A1: an else-if is a statement of the else branch.
                    Statement elifStmt = nest.nested(() -> parseIf(elifLoc));
                    elseBlock = new ArrayList<>();
                    elseBlock.add(elifStmt);
                } else {
                    elseBlock = parseBlockOrStatement();
                }
            }

            return new IfStatement(condition, thenBlock, elseBlock, locArg);
        }

        List<Statement> parseBlockOrStatement() throws ParseException {
            if (check(TOK_LBRACE)) {
                return parseBlock();
            }
            Statement stmt = parseStatement();
            List<Statement> out = new ArrayList<>();
            if (stmt != null) {
                out.add(stmt);
            }
            return out;
        }

        Statement parseFor(SourceLocation locArg) throws ParseException {
            expectIdent("for");
            expect(TOK_LPAREN);

            SourceLocation initLoc = loc();
            VariableDeclStatement initStmt;
            if (checkIdent("let") || checkIdent("const") || checkIdent("var")) {
                Statement stmt = parseVariableDecl(initLoc);
                if (stmt instanceof VariableDeclStatement vds) {
                    initStmt = vds;
                } else {
                    initStmt = new VariableDeclStatement(
                        "_i", null, new BigIntLiteral(BigInteger.ZERO), initLoc);
                }
            } else {
                // N-306: the TS reference's parseForStatement refuses a
                // non-declaration for-initializer with this diagnostic. This
                // branch used to silently substitute a synthetic `_i = 0`
                // for the real initializer expression, discarding it with
                // no error.
                addError(LexDiag.at(fileName, locArg.line(), locArg.column(),
                    "For loop must have a variable declaration initializer"));
                initStmt = new VariableDeclStatement(
                    "_i", null, new BigIntLiteral(BigInteger.ZERO), initLoc);
                while (!check(TOK_SEMICOLON) && !check(TOK_EOF)) {
                    advance();
                }
                // N-135: only this branch stops ON the `;`; the variable decl
                // above already consumed its own, so matching again there
                // swallowed an empty condition slot's `;`.
                match(TOK_SEMICOLON);
            }

            Expression condition;
            if (check(TOK_SEMICOLON)) {
                // N-135: the TS reference refuses an empty condition slot; the
                // placeholder below only keeps the AST well-formed.
                addError(LexDiag.at(fileName, locArg.line(), locArg.column(),
                    "For loop must have a condition"));
                condition = new BoolLiteral(false);
            } else {
                condition = parseExpression();
            }
            expect(TOK_SEMICOLON);

            SourceLocation updateLoc = loc();
            Statement update;
            if (check(TOK_RPAREN)) {
                // N-132: the TS reference refuses an empty update slot; the
                // placeholder below only keeps the AST well-formed.
                addError(LexDiag.at(fileName, locArg.line(), locArg.column(),
                    "For loop must have an update expression"));
                update = new ExpressionStatement(new BigIntLiteral(BigInteger.ZERO), updateLoc);
            } else {
                Expression updateExpr = parseExpression();
                update = new ExpressionStatement(updateExpr, updateLoc);
            }

            expect(TOK_RPAREN);

            List<Statement> body = parseBlockOrStatement();
            return new ForStatement(initStmt, condition, update, body, locArg);
        }

        Statement parseReturn(SourceLocation locArg) throws ParseException {
            expectIdent("return");

            Expression value = null;
            if (!check(TOK_SEMICOLON) && !check(TOK_RBRACE) && !check(TOK_EOF) && !onNewLine()) {
                value = parseExpression();
            }
            match(TOK_SEMICOLON); // F-064: one terminator; a second `;` is an EmptyStatement
            return new ReturnStatement(value, locArg);
        }

        Statement parseExpressionStatement(SourceLocation locArg) throws ParseException {
            Expression expr = parseExpression();

            if (match(TOK_ASSIGN)) {
                Expression value = parseExpression();
                match(TOK_SEMICOLON); // F-064: one terminator; a second `;` is an EmptyStatement
                return new AssignmentStatement(expr, value, locArg);
            }

            // Compound assignments
            int[] compoundKinds = {
                TOK_PLUSEQ, TOK_MINUSEQ, TOK_STAREQ, TOK_SLASHEQ, TOK_PERCENTEQ
            };
            String[] compoundOps = {"+", "-", "*", "/", "%"};
            for (int idx = 0; idx < compoundKinds.length; idx++) {
                if (match(compoundKinds[idx])) {
                    Expression right = parseExpression();
                    match(TOK_SEMICOLON); // F-064: one terminator; a second `;` is an EmptyStatement
                    Expression.BinaryOp op = Expression.BinaryOp.fromCanonical(compoundOps[idx]);
                    Expression value = new BinaryExpr(op, expr, right);
                    return new AssignmentStatement(expr, value, locArg);
                }
            }

            match(TOK_SEMICOLON); // F-064: one terminator; a second `;` is an EmptyStatement
            return new ExpressionStatement(expr, locArg);
        }

        // -- Expressions ----------------------------------------------

        Expression parseExpression() throws ParseException {
            return nest.nested(this::parseTernary);
        }

        Expression parseTernary() throws ParseException {
            Expression expr = parseOr();
            if (match(TOK_QUESTION)) {
                // F-213 A4: ternary arms recurse outside parseExpression.
                Expression consequent = nest.nested(this::parseTernary);
                expect(TOK_COLON);
                Expression alternate = nest.nested(this::parseTernary);
                return new TernaryExpr(expr, consequent, alternate);
            }
            return expr;
        }

        Expression parseOr() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseAnd();
            while (match(TOK_PIPEPIPE)) {
                Expression right = parseAnd();
                left = new BinaryExpr(Expression.BinaryOp.OR, left, right, start);
            }
            return left;
        }

        Expression parseAnd() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseBitwiseOr();
            while (match(TOK_AMPAMP)) {
                Expression right = parseBitwiseOr();
                left = new BinaryExpr(Expression.BinaryOp.AND, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseOr() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseBitwiseXor();
            while (match(TOK_PIPE)) {
                Expression right = parseBitwiseXor();
                left = new BinaryExpr(Expression.BinaryOp.BIT_OR, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseXor() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseBitwiseAnd();
            while (match(TOK_CARET)) {
                Expression right = parseBitwiseAnd();
                left = new BinaryExpr(Expression.BinaryOp.BIT_XOR, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseAnd() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseEquality();
            while (match(TOK_AMP)) {
                Expression right = parseEquality();
                left = new BinaryExpr(Expression.BinaryOp.BIT_AND, left, right, start);
            }
            return left;
        }

        Expression parseEquality() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseComparison();
            while (true) {
                if (match(TOK_EQEQEQ) || match(TOK_EQEQ)) {
                    Expression right = parseComparison();
                    left = new BinaryExpr(Expression.BinaryOp.EQ, left, right, start);
                } else if (match(TOK_NOTEQEQ) || match(TOK_NOTEQ)) {
                    Expression right = parseComparison();
                    left = new BinaryExpr(Expression.BinaryOp.NEQ, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseComparison() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseShift();
            while (true) {
                if (match(TOK_LT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LT, left, right, start);
                } else if (match(TOK_LTEQ)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LE, left, right, start);
                } else if (match(TOK_GT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.GT, left, right, start);
                } else if (match(TOK_GTEQ)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.GE, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseShift() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseAdditive();
            while (true) {
                if (match(TOK_LSHIFT)) {
                    Expression right = parseAdditive();
                    left = new BinaryExpr(Expression.BinaryOp.SHL, left, right, start);
                } else if (match(TOK_RSHIFT)) {
                    Expression right = parseAdditive();
                    left = new BinaryExpr(Expression.BinaryOp.SHR, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseAdditive() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseMultiplicative();
            while (true) {
                if (match(TOK_PLUS)) {
                    Expression right = parseMultiplicative();
                    left = new BinaryExpr(Expression.BinaryOp.ADD, left, right, start);
                } else if (match(TOK_MINUS)) {
                    Expression right = parseMultiplicative();
                    left = new BinaryExpr(Expression.BinaryOp.SUB, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseMultiplicative() throws ParseException {
            SourceLocation start = loc();
            Expression left = parseUnary();
            while (true) {
                if (match(TOK_STAR)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.MUL, left, right, start);
                } else if (match(TOK_SLASH)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.DIV, left, right, start);
                } else if (match(TOK_PERCENT)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.MOD, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseUnary() throws ParseException {
            SourceLocation opLoc = loc();
            if (match(TOK_BANG)) {
                Expression operand = nest.nested(this::parseUnary);
                return new UnaryExpr(Expression.UnaryOp.NOT, operand, opLoc);
            }
            if (match(TOK_MINUS)) {
                Expression operand = nest.nested(this::parseUnary);
                return new UnaryExpr(Expression.UnaryOp.NEG, operand, opLoc);
            }
            if (match(TOK_TILDE)) {
                Expression operand = nest.nested(this::parseUnary);
                return new UnaryExpr(Expression.UnaryOp.BIT_NOT, operand, opLoc);
            }
            if (match(TOK_PLUSPLUS)) {
                Expression operand = nest.nested(this::parseUnary);
                return new IncrementExpr(operand, true);
            }
            if (match(TOK_MINUSMINUS)) {
                Expression operand = nest.nested(this::parseUnary);
                return new DecrementExpr(operand, true);
            }
            return parsePostfix();
        }

        Expression parsePostfix() throws ParseException {
            Expression expr = parsePrimary();
            while (true) {
                if (match(TOK_DOT)) {
                    Token propTok = expect(TOK_IDENT);
                    String propName = propTok.value;

                    if (check(TOK_LPAREN)) {
                        List<Expression> args = parseCallArgs();
                        if (expr instanceof Identifier id && id.name().equals("this")) {
                            expr = new CallExpr(
                                new MemberExpr(new Identifier("this", id.sourceLocation()), propName),
                                args
                            );
                        } else {
                            expr = new CallExpr(
                                new MemberExpr(expr, propName),
                                args
                            );
                        }
                    } else {
                        if (expr instanceof Identifier id && id.name().equals("this")) {
                            expr = new PropertyAccessExpr(propName, id.sourceLocation());
                        } else {
                            expr = new MemberExpr(expr, propName);
                        }
                    }
                } else if (match(TOK_LBRACKET)) {
                    Expression index = parseExpression();
                    expect(TOK_RBRACKET);
                    expr = new IndexAccessExpr(expr, index);
                } else if (check(TOK_LPAREN) && isCallable(expr)) {
                    List<Expression> args = parseCallArgs();
                    expr = new CallExpr(expr, args);
                } else if (!onNewLine() && match(TOK_PLUSPLUS)) {
                    expr = new IncrementExpr(expr, false);
                } else if (!onNewLine() && match(TOK_MINUSMINUS)) {
                    expr = new DecrementExpr(expr, false);
                } else if (checkIdent("as")) {
                    advance();
                    parseType();
                } else {
                    break;
                }
            }
            return expr;
        }

        boolean isCallable(Expression expr) {
            return expr instanceof Identifier;
        }

        List<Expression> parseCallArgs() throws ParseException {
            expect(TOK_LPAREN);
            List<Expression> args = new ArrayList<>();
            while (!check(TOK_RPAREN) && !check(TOK_EOF)) {
                Expression arg = parseExpression();
                args.add(arg);
                if (!match(TOK_COMMA)) {
                    break;
                }
            }
            expect(TOK_RPAREN);
            return args;
        }

        Expression parsePrimary() throws ParseException {
            Token tok = peek();

            if (tok.kind == TOK_NUMBER) {
                advance();
                return parseNumberLiteral(tok.value);
            }

            if (tok.kind == TOK_STRING) {
                SourceLocation litLoc = loc();
                advance();
                return new ByteStringLiteral(tok.value, litLoc);
            }

            if (tok.kind == TOK_IDENT) {
                SourceLocation identLoc = loc();
                advance();
                String name = tok.value;
                if (name.equals("true")) {
                    return new BoolLiteral(true);
                }
                if (name.equals("false")) {
                    return new BoolLiteral(false);
                }
                if (name.equals("this")) {
                    return new Identifier("this", identLoc);
                }
                if (name.equals("super")) {
                    return new Identifier("super", identLoc);
                }
                // asm({...}) / asm<T>({...}) compiler intrinsic — must be
                // recognised before the generic LT lookahead in
                // parseRelational to avoid ambiguity with comparison.
                if ("asm".equals(name) && (check(TOK_LPAREN) || check(TOK_LT))) {
                    return parseAsmCall();
                }
                if (check(TOK_LPAREN)) {
                    List<Expression> args = parseCallArgs();
                    return new CallExpr(new Identifier(name, identLoc), args);
                }
                return new Identifier(name, identLoc);
            }

            if (tok.kind == TOK_LPAREN) {
                advance();
                Expression expr = parseExpression();
                expect(TOK_RPAREN);
                return expr;
            }

            if (tok.kind == TOK_LBRACKET) {
                return parseArrayLiteral();
            }

            addError(String.format("line %d: unexpected token '%s'", tok.line, tok.value));
            advance();
            return new BigIntLiteral(BigInteger.ZERO);
        }

        Expression parseArrayLiteral() throws ParseException {
            expect(TOK_LBRACKET);
            List<Expression> elements = new ArrayList<>();
            while (!check(TOK_RBRACKET) && !check(TOK_EOF)) {
                Expression elem = parseExpression();
                elements.add(elem);
                if (!match(TOK_COMMA)) {
                    break;
                }
            }
            expect(TOK_RBRACKET);
            return new ArrayLiteralExpr(elements);
        }

        // -- asm() compiler intrinsic ------------------------------------

        /**
         * Decode {@code asm({ body, in_arity?, out_arity? })} (and
         * {@code asm<T>({...})}) into a {@link CallExpr} with three
         * positional args
         * {@code [ByteStringLiteral(body), BigIntLiteral(in_arity),
         * BigIntLiteral(out_arity)]}.
         */
        Expression parseAsmCall() throws ParseException {
            Identifier callee = new Identifier("asm");

            // asm<T>(...) — capture the generic type argument BEFORE
            // diagnosing arg shape errors so the expression form still
            // records its return type even when other args are malformed.
            String asmReturnType = null;
            if (match(TOK_LT)) {
                if (check(TOK_IDENT)) {
                    Token typeTok = advance();
                    String text = typeTok.value;
                    if ("bigint".equals(text) || "boolean".equals(text) || "ByteString".equals(text)) {
                        asmReturnType = text;
                    } else {
                        addError("asm<T>() return type must be 'bigint', 'boolean', or 'ByteString'; got '"
                            + text + "'");
                    }
                }
                if (!match(TOK_GT)) {
                    addError("expected '>' to close asm<T>()");
                }
            }

            if (!check(TOK_LPAREN)) {
                addError("expected '(' after asm");
                return new CallExpr(callee, List.of(), asmReturnType);
            }
            expect(TOK_LPAREN);

            // Exactly one argument: an object literal { body, in_arity?, out_arity? }.
            if (!check(TOK_LBRACE)) {
                addError("asm() argument must be an object literal { body: '<hex>', in_arity?: <int>, out_arity?: <int> }");
                while (!check(TOK_RPAREN) && !check(TOK_EOF)) advance();
                match(TOK_RPAREN);
                return new CallExpr(callee, List.of(), asmReturnType);
            }
            expect(TOK_LBRACE);

            Expression bodyExpr = null;
            Expression inArityExpr = null;
            Expression outArityExpr = null;

            while (!check(TOK_RBRACE) && !check(TOK_EOF)) {
                if (!check(TOK_IDENT)) {
                    addError("asm() object key must be an identifier");
                    advance();
                    continue;
                }
                Token keyTok = advance();
                String key = keyTok.value;
                if (!match(TOK_COLON)) {
                    addError("expected ':' after asm() object key '" + key + "'");
                }
                switch (key) {
                    case "body" -> bodyExpr = parseAsmBody();
                    case "in_arity" -> inArityExpr = parseAsmArityLiteral("in_arity");
                    case "out_arity" -> outArityExpr = parseAsmArityLiteral("out_arity");
                    default -> {
                        addError("asm() does not accept the '" + key
                            + "' field; valid fields are 'body', 'in_arity', 'out_arity'.");
                        skipAsmPropertyValue();
                    }
                }
                if (!match(TOK_COMMA)) break;
            }
            expect(TOK_RBRACE);
            expect(TOK_RPAREN);

            if (bodyExpr == null) {
                addError("asm() requires a 'body' field with a hex string literal value");
                bodyExpr = new ByteStringLiteral("");
            }
            // Defaults: in_arity=0, out_arity=1.
            if (inArityExpr == null) inArityExpr = new BigIntLiteral(BigInteger.ZERO);
            if (outArityExpr == null) outArityExpr = new BigIntLiteral(BigInteger.ONE);

            return new CallExpr(callee, List.of(bodyExpr, inArityExpr, outArityExpr), asmReturnType);
        }

        /** Parse the asm() body — either a hex string literal or an array of opcodes / push() calls. */
        Expression parseAsmBody() throws ParseException {
            Token t = peek();
            if (t.kind == TOK_STRING) {
                advance();
                return new ByteStringLiteral(t.value);
            }
            if (t.kind == TOK_LBRACKET) {
                String hex = encodeAsmArrayBody();
                return new ByteStringLiteral(hex);
            }
            addError("asm() body must be a hex string literal or an array of opcode names / push() calls; got '"
                + t.value + "'");
            return new ByteStringLiteral("");
        }

        /**
         * Encode an {@code asm({ body: [OP_DUP, push(0x42), ...] })} array
         * literal to its hex byte representation. Uses the same
         * push-encoding helpers as the emit pass so the resulting bytes
         * are byte-identical to what the emitter would produce for the
         * equivalent literal.
         */
        String encodeAsmArrayBody() throws ParseException {
            expect(TOK_LBRACKET);
            StringBuilder hex = new StringBuilder();
            while (!check(TOK_RBRACKET) && !check(TOK_EOF)) {
                if (check(TOK_IDENT)) {
                    Token nameTok = advance();
                    if (check(TOK_LPAREN)) {
                        // push(<literal>)
                        if (!"push".equals(nameTok.value)) {
                            addError("asm() body array call must be 'push(<literal>)', got '"
                                + nameTok.value + "(...)'");
                            // skip arg list
                            expect(TOK_LPAREN);
                            int depth = 1;
                            while (depth > 0 && !check(TOK_EOF)) {
                                if (check(TOK_LPAREN)) depth++;
                                else if (check(TOK_RPAREN)) depth--;
                                if (depth > 0) advance();
                            }
                            match(TOK_RPAREN);
                        } else {
                            expect(TOK_LPAREN);
                            String pushed = encodeAsmPushLiteral();
                            hex.append(pushed);
                            expect(TOK_RPAREN);
                        }
                    } else {
                        int b = runar.compiler.passes.Emit.opcodeByte(nameTok.value);
                        if (b < 0) {
                            addError("Unknown opcode '" + nameTok.value + "' in asm() body array. "
                                + "Expected an OP_* identifier (e.g. OP_DUP, OP_HASH160) or a push(...) call.");
                        } else {
                            hex.append(String.format("%02x", b));
                        }
                    }
                } else {
                    addError("asm() body array element must be an opcode identifier (e.g. OP_DUP) "
                        + "or a push(<literal>) call; got '" + t().value + "'");
                    advance();
                }
                if (!match(TOK_COMMA)) break;
            }
            expect(TOK_RBRACKET);
            return hex.toString();
        }

        /** Encode a literal argument passed to push(...) inside an asm() body array. */
        String encodeAsmPushLiteral() throws ParseException {
            Token t = peek();
            boolean negative = false;
            if (t.kind == TOK_MINUS) {
                advance();
                negative = true;
                t = peek();
            }
            if (t.kind == TOK_NUMBER) {
                advance();
                BigInteger bi;
                String s = t.value;
                try {
                    if (s.startsWith("0x") || s.startsWith("0X")) {
                        bi = new BigInteger(s.substring(2), 16);
                    } else if (s.startsWith("0o") || s.startsWith("0O")) {
                        bi = new BigInteger(s.substring(2), 8);
                    } else if (s.startsWith("0b") || s.startsWith("0B")) {
                        bi = new BigInteger(s.substring(2), 2);
                    } else {
                        bi = new BigInteger(s);
                    }
                } catch (NumberFormatException ex) {
                    addError("push() argument is not a valid integer literal: '" + s + "'");
                    return "";
                }
                if (negative) bi = bi.negate();
                return runar.compiler.passes.Emit.encodePushBigIntHex(bi);
            }
            if (t.kind == TOK_IDENT) {
                if ("true".equals(t.value)) {
                    advance();
                    return "51"; // OP_TRUE
                }
                if ("false".equals(t.value)) {
                    advance();
                    return "00"; // OP_FALSE (alias of OP_0)
                }
            }
            if (t.kind == TOK_STRING) {
                advance();
                String raw = t.value == null ? "" : t.value;
                if ((raw.length() & 1) != 0 || !isHexChars(raw)) {
                    addError("push() ByteString argument must be even-length hex (got '" + raw + "')");
                    return "";
                }
                byte[] data = new byte[raw.length() / 2];
                for (int i = 0; i < data.length; i++) {
                    int hi = Character.digit(raw.charAt(i * 2), 16);
                    int lo = Character.digit(raw.charAt(i * 2 + 1), 16);
                    data[i] = (byte) ((hi << 4) | lo);
                }
                return runar.compiler.passes.Emit.encodePushBytesHex(data);
            }
            addError("push() argument must be a literal value (bigint, number, boolean, or hex string), got '"
                + t.value + "'");
            advance();
            return "";
        }

        Expression parseAsmArityLiteral(String fieldName) throws ParseException {
            Token t = peek();
            if (t.kind == TOK_MINUS) {
                addError("asm() " + fieldName + " must be a non-negative integer literal");
                advance(); // consume -
                if (check(TOK_NUMBER)) advance();
                return new BigIntLiteral(BigInteger.ZERO);
            }
            if (t.kind != TOK_NUMBER) {
                addError("asm() " + fieldName + " must be a non-negative integer literal, got '"
                    + t.value + "'");
                advance();
                return new BigIntLiteral(BigInteger.ZERO);
            }
            advance();
            BigInteger bi;
            String s = t.value;
            try {
                if (s.startsWith("0x") || s.startsWith("0X")) {
                    bi = new BigInteger(s.substring(2), 16);
                } else if (s.startsWith("0o") || s.startsWith("0O")) {
                    bi = new BigInteger(s.substring(2), 8);
                } else if (s.startsWith("0b") || s.startsWith("0B")) {
                    bi = new BigInteger(s.substring(2), 2);
                } else {
                    bi = new BigInteger(s);
                }
            } catch (NumberFormatException ex) {
                addError("asm() " + fieldName + " must be a non-negative integer literal, got '" + s + "'");
                return new BigIntLiteral(BigInteger.ZERO);
            }
            if (bi.signum() < 0) {
                addError("asm() " + fieldName + " must be a non-negative integer literal");
                return new BigIntLiteral(BigInteger.ZERO);
            }
            return new BigIntLiteral(bi);
        }

        /** Skip one property value when an unknown asm() key is encountered. */
        void skipAsmPropertyValue() throws ParseException {
            int parenDepth = 0;
            int bracketDepth = 0;
            int braceDepth = 0;
            while (!check(TOK_EOF)) {
                if (parenDepth == 0 && bracketDepth == 0 && braceDepth == 0) {
                    if (check(TOK_COMMA) || check(TOK_RBRACE)) return;
                }
                Token tk = peek();
                if (tk.kind == TOK_LPAREN) parenDepth++;
                else if (tk.kind == TOK_RPAREN) parenDepth = Math.max(0, parenDepth - 1);
                else if (tk.kind == TOK_LBRACKET) bracketDepth++;
                else if (tk.kind == TOK_RBRACKET) bracketDepth = Math.max(0, bracketDepth - 1);
                else if (tk.kind == TOK_LBRACE) braceDepth++;
                else if (tk.kind == TOK_RBRACE) braceDepth = Math.max(0, braceDepth - 1);
                advance();
            }
        }

        private Token t() { return peek(); }

        private static boolean isHexChars(String s) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                    return false;
                }
            }
            return true;
        }
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    private static Expression parseNumberLiteral(String s) {
        BigInteger val;
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) {
                val = new BigInteger(s.substring(2), 16);
            } else if (s.startsWith("0o") || s.startsWith("0O")) {
                val = new BigInteger(s.substring(2), 8);
            } else if (s.startsWith("0b") || s.startsWith("0B")) {
                val = new BigInteger(s.substring(2), 2);
            } else {
                val = new BigInteger(s);
            }
        } catch (NumberFormatException ex) {
            val = BigInteger.ZERO;
        }
        // BigIntLiteral now carries arbitrary precision (see BUG-001 / the
        // 256-bit `EC_N` constant used by examples/ts/schnorr-zkp). Earlier
        // revisions clamped to int64 and silently emitted OP_0 for oversize
        // literals — that's why this tier was previously allowlisted out of
        // schnorr-zkp byte parity. The IR JSON serializer encodes oversize
        // values as quoted decimal strings with the JS BigInt `n` suffix,
        // and codegen pushes them via {@link Emit#encodePushBigIntHex}.
        return new BigIntLiteral(val);
    }
}
