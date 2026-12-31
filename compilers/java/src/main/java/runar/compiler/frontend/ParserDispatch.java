package runar.compiler.frontend;

import java.util.regex.Pattern;
import runar.compiler.ir.ast.ContractNode;

/**
 * Routes a Rúnar source file to the correct front-end parser based on its
 * {@code .runar.<lang>} file extension. Mirrors the dispatch logic found in
 * the other six compilers (TypeScript {@code 01-parse.ts}, Go {@code
 * frontend.ParseSource}, Rust {@code parser::parse_source}, Python {@code
 * parse_source}, Zig {@code parseSource}, Ruby {@code parse_source}).
 *
 * <p>All Rúnar surface formats produce identical {@link ContractNode} ASTs for
 * the same logical contract, so once dispatch lands the rest of the Java
 * pipeline is format-agnostic.
 */
public final class ParserDispatch {
    private ParserDispatch() {}

    // The author-facing comment directives {@code @sighash <FLAGS>} (#123,
    // per-method sighash type) and {@code @embedAlways} (#109, readonly-field
    // DCE opt-out) are read from COMMENTS only on the TypeScript surface. The
    // eight non-TS surfaces spell both directives natively instead (N-093, user
    // decision R38: a modifier mirroring each surface's readonly idiom — see
    // NON_TS_SURFACES), and their parsers drop comments, so a COMMENT directive
    // in one of those sources would be silently ignored and change signing /
    // DCE semantics. Fail closed on those formats rather than miscompile, and
    // name the native spelling to use. None of the native spellings contains
    // either marker, so this guard never trips on them.
    // {@code @embedAlways} is word-boundary anchored (\b) so an identifier like
    // {@code sighashType} does not trip the guard; {@code @sighash} is not
    // (N-244): N-039 made every occurrence of the marker a directive, so a glued
    // {@code @sighashSINGLE|FORKID} is refused too, with the message every tier
    // shares.
    private static final Pattern SIGHASH_DIRECTIVE = Pattern.compile("@sighash");

    /**
     * Non-TS suffix -> surface name, format doc, and the native spelling of
     * each directive on that surface (N-093), for the shared comment-guard
     * diagnostic. Mirrors NON_TS_SURFACES in the TS reference (01-parse.ts).
     */
    private static final String[][] NON_TS_SURFACES = {
        {".runar.sol", "Solidity", "solidity", "the function modifier sighash(<FLAGS>)", "the property modifier embedAlways"},
        {".runar.move", "Move", "move", "the attribute #[sighash(<FLAGS>)]", "the attribute #[embed_always]"},
        {".runar.py", "Python", "python", "@public(sighash=\"<FLAGS>\")", "the wrapper type EmbedAlways[T]"},
        {".runar.go", "Go DSL", "go", "the directive //runar:sighash <FLAGS>", "the struct tag option runar:\"readonly,embedAlways\""},
        {".runar.rs", "Rust", "rust", "the attribute #[sighash(<FLAGS>)]", "the attribute #[embed_always]"},
        {".runar.rb", "Ruby", "ruby", "runar_sighash '<FLAGS>'", "the prop option embed_always: true"},
        {".runar.zig", "Zig", "zig", "the return type runar.Sighash(\"<FLAGS>\")", "the type function runar.EmbedAlways(T)"},
        {".runar.java", "Java", "java", "the annotation @Sighash(\"<FLAGS>\")", "the annotation @EmbedAlways"},
    };

    private static String[] nonTsSurface(String lower) {
        for (String[] s : NON_TS_SURFACES) {
            if (lower.endsWith(s[0])) return s;
        }
        return null;
    }
    private static final Pattern EMBED_ALWAYS_DIRECTIVE = Pattern.compile("@embedAlways\\b");

    /**
     * Parse {@code source} into a {@link ContractNode}, dispatching by the
     * format suffix in {@code filename}. Recognised suffixes:
     * {@code .runar.{ts,sol,move,py,go,rs,zig,rb,java}}.
     */
    public static ContractNode parse(String source, String filename) throws ParseException {
        // N-115: `10 > i` is `i < 10`; every later pass sees the canonical form.
        ContractNode contract = LoopCondition.normalizeContract(parseDispatch(source, filename));
        // F-0284: later passes drop a method named `constructor` by name.
        if (contract != null) {
            for (runar.compiler.ir.ast.MethodNode m : contract.methods()) {
                if (m.name().equals("constructor")) {
                    runar.compiler.ir.ast.SourceLocation l = m.sourceLocation();
                    throw new ParseException(l.file() + ":" + l.line() + ":" + l.column() + ": " + LexDiag.METHOD_NAMED_CONSTRUCTOR);
                }
            }
        }
        return contract;
    }

    private static ContractNode parseDispatch(String source, String filename) throws ParseException {
        // DoS-bound size guard. Reject oversized source BEFORE any
        // format-specific parser touches the input. Raises
        // InputLimits.SourceSizeExceededException (a ParseException
        // subclass) on rejection. BUG-008 follow-up.
        InputLimits.assertSourceBytesUnderLimit(source);

        // GK-GAP-005: no file name (null or "") means the TypeScript surface;
        // the nine suffixes match ignoring ASCII case (Locale.ROOT, so a
        // Turkish default locale cannot fold "I" to a dotless i); any other
        // suffix is refused.
        if (filename == null || filename.isEmpty()) filename = "contract.runar.ts";
        String lower = filename.toLowerCase(java.util.Locale.ROOT);

        // X-0007: a lone CR is refused before any tokenizer sees it (see
        // loneCarriageReturnMessage). Not on .runar.py (X-0006 reads it as a
        // line break).
        // X-0008: the separators VT, FF, NEL, U+2028 and U+2029 are refused on
        // every surface, .runar.py included (same scan, same position rule; the
        // lone-CR part stays off there).
        if (source != null) {
            boolean loneCrAllowed = false;
            boolean guarded = false;
            for (String ext : LONE_CR_EXEMPT_SURFACES) {
                if (lower.endsWith(ext)) loneCrAllowed = guarded = true;
            }
            for (String ext : LONE_CR_SURFACES) {
                if (lower.endsWith(ext)) guarded = true;
            }
            if (guarded) {
                String lone = lineBreakGuardMessage(source, loneCrAllowed);
                if (lone != null) throw new ParseException(lone);
            }
        }

        // Fail-closed guard on the 8 non-TypeScript surface formats: a
        // {@code @sighash} (#123) / {@code @embedAlways} (#109) COMMENT
        // directive would be silently dropped by those parsers (they ignore
        // comments), so refuse it and name the surface's native spelling
        // (N-093). The {@code .runar.ts} surface reads the comment form.
        if (source != null && !lower.endsWith(".runar.ts")) {
            String[] surface = nonTsSurface(lower);
            if (surface != null && SIGHASH_DIRECTIVE.matcher(source).find()) {
                throw new ParseException(
                    "@sighash directive (issue #123) is not supported as a comment by the " + surface[1]
                    + " surface parser; write it as " + surface[3] + " (see docs/formats/" + surface[2] + ".md)");
            }
            if (surface != null && EMBED_ALWAYS_DIRECTIVE.matcher(source).find()) {
                throw new ParseException(
                    "@embedAlways directive (issue #109) is not supported as a comment by the " + surface[1]
                    + " surface parser; write it as " + surface[4] + " (see docs/formats/" + surface[2] + ".md)");
            }
            // `@bindingVariant` (ports #170) has no native spelling on any
            // non-TS surface: every occurrence of the marker is refused.
            if (surface != null && source.contains(runar.compiler.passes.BindingVariantDirective.MARKER)) {
                throw new ParseException(runar.compiler.passes.BindingVariantDirective.unsupportedMessage(surface[1]));
            }
        }

        try {
            if (lower.endsWith(".runar.java")) {
                return JavaParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.ts")) {
                return TsParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.sol")) {
                return SolParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.move")) {
                return MoveParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.py")) {
                return PyParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.go")) {
                return GoParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.rs")) {
                return RustParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.zig")) {
                return ZigParser.parse(source, filename);
            }
            if (lower.endsWith(".runar.rb")) {
                return RbParser.parse(source, filename);
            }
        } catch (JavaParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (TsParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (SolParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (MoveParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (PyParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (GoParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (RustParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (ZigParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (RbParser.ParseException e) {
            throw new ParseException(e.getMessage(), e);
        } catch (RuntimeException e) {
            throw new ParseException(e.getMessage(), e);
        }
        throw new ParseException(unsupportedExtensionMessage(filename));
    }

    /**
     * X-0007: the surfaces on which a lone carriage return ({@code \r} not
     * followed by {@code \n}) is refused. Most of their tokenizers ended a
     * {@code //} / {@code #} comment at {@code \n} only, so a lone CR after a
     * comment hid the next statement (a checkSig assert vanished from the
     * script) while an editor showed it on its own line; the seven tiers
     * disagreed per format. On {@code .runar.go} three tiers compiled the text
     * behind the comment, a public method included; a lone CR inside a backtick
     * raw literal, which Go discards, is refused there too (F-0263, user
     * decision). {@code .runar.py} is absent (X-0006: a line break there). Same
     * list and message in all seven tiers (TS reference: 01-parse.ts
     * LONE_CR_SURFACES).
     */
    private static final String[] LONE_CR_SURFACES = {
        ".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java", ".runar.go",
    };

    /** X-0008: a lone CR is allowed on this surface, the separators are not. */
    private static final String[] LONE_CR_EXEMPT_SURFACES = {".runar.py"};

    /**
     * The shared diagnostic for the first lone CR (X-0007) or line separator
     * (X-0008) in {@code source}, or null (see {@link #lineBreakGuardMessage}).
     */
    public static String loneCarriageReturnMessage(String source) {
        return lineBreakGuardMessage(source, false);
    }

    /**
     * One scan for the first refused character in {@code source}: a lone CR
     * ({@code \r} not followed by {@code \n}; skipped when
     * {@code loneCrAllowed}, i.e. on .runar.py) or one of VT, FF,
     * NEL, U+2028, U+2029 (X-0008). An editor may render these as line breaks
     * while the surface tokenizers do not, which hid a statement after a
     * comment. Line is 1 + the number of {@code \n} before it; column is 1 +
     * the UTF-8 bytes between the last {@code \n} and it. Null when there is
     * none.
     */
    public static String lineBreakGuardMessage(String source, boolean loneCrAllowed) {
        int n = source.length();
        int i = 0;
        boolean lone = false;
        for (; i < n; i++) {
            char c = source.charAt(i);
            if (c == '\r' && !loneCrAllowed && (i + 1 >= n || source.charAt(i + 1) != '\n')) {
                lone = true;
                break;
            }
            if (c == 0x0b || c == 0x0c || c == 0x85 || c == 0x2028 || c == 0x2029) break;
        }
        if (i >= n) return null;
        int line = 1;
        for (int j = source.indexOf('\n'); j >= 0 && j < i; j = source.indexOf('\n', j + 1)) line++;
        int lineStart = source.lastIndexOf('\n', i) + 1;
        int col = source.substring(lineStart, i).getBytes(java.nio.charset.StandardCharsets.UTF_8).length + 1;
        if (lone) {
            return "lone carriage return (\\r not followed by \\n) at line " + line + ", column " + col
                + " is not allowed in a source file; use \\n or \\r\\n line endings";
        }
        return String.format(java.util.Locale.ROOT,
            "line separator U+%04X at line %d, column %d is not allowed in a source file", (int) source.charAt(i), line, col);
    }

    /** GK-GAP-005: the diagnostic every tier gives an unrecognised suffix. */
    public static String unsupportedExtensionMessage(String filename) {
        return "unsupported file extension: " + filename + " (expected .runar.ts, .runar.sol, .runar.move, "
            + ".runar.go, .runar.rs, .runar.py, .runar.rb, .runar.zig, or .runar.java)";
    }

    /** Unified parse-error type that adapts the per-parser exceptions.
     *  Non-final so {@link InputLimits.SourceSizeExceededException} can
     *  extend it for typed DoS-bound rejection (BUG-008 follow-up). */
    public static class ParseException extends Exception {
        public ParseException(String message) {
            super(message);
        }
        public ParseException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
