package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * X-0008 — VT, FF, NEL (U+0085), U+2028 and U+2029 are refused anywhere in a
 * source of every format (.runar.py and .runar.go included), by
 * {@link ParserDispatch#parse} and by every per-format parser's {@code parse},
 * before any tokenizer runs, with the diagnostic every tier shares:
 *
 * <pre>line separator U+XXXX at line N, column M is not allowed in a source file</pre>
 *
 * Line = 1 + the LFs before it; column = 1 + the UTF-8 bytes since the last LF.
 * Before the fix, P2PKH with {@code <hash160 assert>  // c<SEP><checkSig assert>}
 * compiled to {@code a9008777} (no signature check) in this tier for every
 * format and separator.
 *
 * <p>What this proves: for the nine P2PKH examples x five separators x {after a
 * comment, after a statement, at EOF, as first char}, the dispatcher refuses
 * with the shared diagnostic at the right position; each direct entry refuses
 * the comment shape; the first offending character wins (a lone CR first keeps
 * its X-0007 message; .go/.py still allow a lone CR); the LF copies still parse.
 * What it does NOT prove: end-to-end compiles or the other tiers (see
 * conformance/negatives/x0008-line-separator-parity.test.ts).
 */
class X0008LineSeparatorTest {

    private static final int[] SEPS = {0x2028, 0x2029, 0x85, 0x0b, 0x0c};

    private static String msg(int cp, int line, int col) {
        return String.format("line separator U+%04X at line %d, column %d is not allowed in a source file", cp, line, col);
    }

    @FunctionalInterface
    private interface Entry {
        runar.compiler.ir.ast.ContractNode parse(String source, String file) throws Exception;
    }

    private record Direct(String rel, String cm, Entry entry) {}

    private static final List<Direct> ENTRIES = List.of(
        new Direct("ts/p2pkh/P2PKH.runar.ts", "//", TsParser::parse),
        new Direct("sol/p2pkh/P2PKH.runar.sol", "//", SolParser::parse),
        new Direct("move/p2pkh/P2PKH.runar.move", "//", MoveParser::parse),
        new Direct("rust/p2pkh/P2PKH.runar.rs", "//", RustParser::parse),
        new Direct("zig/p2pkh/P2PKH.runar.zig", "//", ZigParser::parse),
        new Direct("ruby/p2pkh/P2PKH.runar.rb", "#", RbParser::parse),
        new Direct("java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", JavaParser::parse),
        new Direct("go/p2pkh/P2PKH.runar.go", "//", GoParser::parse),
        new Direct("python/p2pkh/P2PKH.runar.py", "#", PyParser::parse));

    private record Shape(String name, String src, int line, int col) {}

    private static List<Shape> shapes(String raw, String cm, String sep) {
        String[] lines = raw.split("\n", -1);
        int hi = -1;
        int ci = -1;
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i].toLowerCase(Locale.ROOT);
            if (hi < 0 && l.contains("hash160(") && (l.contains("assert") || l.contains("require"))) hi = i;
            else if (hi >= 0 && ci < 0 && (l.contains("checksig(") || l.contains("check_sig("))) ci = i;
        }
        if (hi < 0 || ci < 0 || !raw.endsWith("\n")) throw new IllegalStateException("example layout changed");
        String head = String.join("\n", Arrays.copyOfRange(lines, 0, hi + 1));
        String tail = String.join("\n", Arrays.copyOfRange(lines, ci, lines.length));
        int hb = lines[hi].getBytes(StandardCharsets.UTF_8).length;
        return List.of(
            new Shape("after a comment", head + "  " + cm + " c" + sep + tail, hi + 1, hb + ("  " + cm + " c").length() + 1),
            new Shape("after a statement", head + sep + tail, hi + 1, hb + 1),
            new Shape("at EOF", raw + sep, lines.length, 1),
            new Shape("as first char", sep + raw, 1, 1));
    }

    private static String read(String rel) throws Exception {
        return Files.readString(Path.of("..", "..", "examples").resolve(rel), StandardCharsets.UTF_8);
    }

    @Test
    void separatorRefusedByDispatcher() throws Exception {
        for (Direct d : ENTRIES) {
            String raw = read(d.rel());
            String file = Path.of(d.rel()).getFileName().toString();
            for (int cp : SEPS) {
                for (Shape s : shapes(raw, d.cm(), new String(Character.toChars(cp)))) {
                    String label = file + " U+" + Integer.toHexString(cp) + " " + s.name();
                    ParserDispatch.ParseException e = assertThrows(ParserDispatch.ParseException.class,
                        () -> ParserDispatch.parse(s.src(), file), label);
                    assertEquals(msg(cp, s.line(), s.col()), e.getMessage(), label);
                }
            }
            assertNotNull(ParserDispatch.parse(raw, file), file + ": LF copy");
        }
    }

    @Test
    void position() {
        String cr = "lone carriage return (\\r not followed by \\n) at line 1, column 2 is not allowed in a source file; "
            + "use \\n or \\r\\n line endings";
        String[][] cases = {
            {"X.runar.sol", "// é\u2028", msg(0x2028, 1, 6)},
            {"X.runar.py", "a\nb😀\u000c", msg(0x0c, 2, 6)},
            {"X.runar.move", "a\rb\u0085", cr},
            {"X.runar.move", "a\u0085b\r", msg(0x85, 1, 2)},
            {"X.runar.go", "a\rb\u2029", msg(0x2029, 1, 4)},
            {"X.runar.py", "a\rb\u000b", msg(0x0b, 1, 4)},
            {null, "// c\u2028class X {}", msg(0x2028, 1, 5)},
            {"X.RUNAR.GO", "\u000b", msg(0x0b, 1, 1)},
        };
        for (String[] c : cases) {
            ParserDispatch.ParseException e = assertThrows(ParserDispatch.ParseException.class,
                () -> ParserDispatch.parse(c[1], c[0]), c[0] + " " + c[1]);
            assertEquals(c[2], e.getMessage(), c[0] + " " + c[1]);
        }
    }

    @Test
    void directEntriesRefuse() throws Exception {
        for (Direct d : ENTRIES) {
            String raw = read(d.rel());
            String file = Path.of(d.rel()).getFileName().toString();
            for (int cp : SEPS) {
                Shape s = shapes(raw, d.cm(), new String(Character.toChars(cp))).get(0);
                Exception e = assertThrows(Exception.class, () -> d.entry().parse(s.src(), file),
                    file + " U+" + Integer.toHexString(cp) + ": returned a contract");
                assertEquals(msg(cp, s.line(), s.col()), e.getMessage(), file);
            }
            assertNotNull(d.entry().parse(raw, file), file + ": LF copy");
        }
    }
}
