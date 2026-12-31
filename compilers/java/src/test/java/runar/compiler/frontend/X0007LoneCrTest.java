package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * X-0007 — a lone carriage return ({@code \r} not followed by {@code \n}) is
 * refused on the .runar.ts/.sol/.move/.rs/.zig/.rb/.java/.go surfaces by
 * {@link ParserDispatch#parse}, before any tokenizer runs (.runar.go since F-0263), with the diagnostic
 * every tier shares. Line = 1 + the LFs before the CR; column = 1 + the UTF-8
 * bytes since the last LF.
 *
 * <p>What this proves: the guard fires for each of those eight surfaces (and
 * for no file name, which means .runar.ts), reports the first lone CR at the
 * right position, and stays silent on CRLF, on .runar.py (X-0006: a line
 * break there) and on an unknown extension.
 * <p>The per-format entries ({@code TsParser}, {@code SolParser},
 * {@code MoveParser}, {@code RustParser}, {@code ZigParser}, {@code RbParser},
 * {@code JavaParser}, {@code GoParser} {@code .parse}) carry the same guard, as they carry the
 * size guard (N-136): called directly on each format's comment-CR P2PKH they
 * throw the shared diagnostic instead of returning a contract.
 * What it does NOT prove: end-to-end compiles or the other tiers (see
 * conformance/negatives/x0007-lone-cr-parity.test.ts).
 */
class X0007LoneCrTest {

    private static final String[] EXTS = {
        ".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java", ".runar.go",
    };

    private static String msg(int line, int col) {
        return "lone carriage return (\\r not followed by \\n) at line " + line + ", column " + col
            + " is not allowed in a source file; use \\n or \\r\\n line endings";
    }

    private record Refused(String file, String src, int line, int col) {}

    @Test
    void loneCrRefused() {
        List<Refused> cases = new ArrayList<>(List.of(
            new Refused("X.runar.sol", "a\r\nbb\rc", 2, 3),
            new Refused("X.runar.move", "// é\r", 1, 6),
            new Refused("X.runar.java", "x\r\r\ny\r", 1, 2),
            new Refused(null, "// c\rclass X {}", 1, 5),
            new Refused("", "// c\rclass X {}", 1, 5),
            // F-0263: inside a backtick string too, where Go discards the CR.
            new Refused("X.runar.go", "package p\nvar x = `a\rb`", 2, 11)));
        for (String ext : EXTS) {
            cases.add(new Refused("X" + ext, "\r", 1, 1));
            cases.add(new Refused("X" + ext, "a // c\rb", 1, 7));
            cases.add(new Refused("X" + ext.toUpperCase(Locale.ROOT), "a\rb", 1, 2));
        }
        for (Refused c : cases) {
            ParserDispatch.ParseException e = assertThrows(ParserDispatch.ParseException.class,
                () -> ParserDispatch.parse(c.src(), c.file()), c.file() + " " + c.src());
            assertEquals(msg(c.line(), c.col()), e.getMessage(), c.file() + " " + c.src());
        }
    }

    @Test
    void guardSilent() {
        List<String[]> cases = new ArrayList<>(List.of(
            new String[] {"X.runar.py", "a  # c\rb"},
            new String[] {"X.txt", "\r"}));
        for (String ext : EXTS) cases.add(new String[] {"X" + ext, "a\r\nb\r\n"});
        for (String[] c : cases) {
            String err;
            try {
                ParserDispatch.parse(c[1], c[0]);
                err = "";
            } catch (ParserDispatch.ParseException e) {
                err = String.valueOf(e.getMessage());
            }
            assertFalse(err.contains("lone carriage return"), c[0] + ": guard fired: " + err);
        }
    }

    @FunctionalInterface
    private interface Entry {
        runar.compiler.ir.ast.ContractNode parse(String source, String file) throws Exception;
    }

    private record Direct(String rel, String cm, Entry entry) {}

    @Test
    void directEntriesRefuse() throws Exception {
        List<Direct> entries = List.of(
            new Direct("ts/p2pkh/P2PKH.runar.ts", "//", TsParser::parse),
            new Direct("sol/p2pkh/P2PKH.runar.sol", "//", SolParser::parse),
            new Direct("move/p2pkh/P2PKH.runar.move", "//", MoveParser::parse),
            new Direct("rust/p2pkh/P2PKH.runar.rs", "//", RustParser::parse),
            new Direct("zig/p2pkh/P2PKH.runar.zig", "//", ZigParser::parse),
            new Direct("ruby/p2pkh/P2PKH.runar.rb", "#", RbParser::parse),
            new Direct("java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", JavaParser::parse),
            new Direct("go/p2pkh/P2PKH.runar.go", "//", GoParser::parse));
        Path examples = Path.of("..", "..", "examples");
        for (Direct d : entries) {
            String raw = Files.readString(examples.resolve(d.rel()), StandardCharsets.UTF_8);
            String[] lines = raw.split("\n", -1);
            int hi = -1;
            int ci = -1;
            for (int i = 0; i < lines.length; i++) {
                String l = lines[i].toLowerCase(Locale.ROOT);
                if (hi < 0 && l.contains("hash160(") && (l.contains("assert") || l.contains("require"))) hi = i;
                else if (hi >= 0 && ci < 0 && (l.contains("checksig(") || l.contains("check_sig("))) ci = i;
            }
            String src = String.join("\n", java.util.Arrays.copyOfRange(lines, 0, hi + 1))
                + "  " + d.cm() + " c\r" + String.join("\n", java.util.Arrays.copyOfRange(lines, ci, lines.length));
            String want = msg(hi + 1, lines[hi].getBytes(StandardCharsets.UTF_8).length + ("  " + d.cm() + " c").length() + 1);
            String file = Path.of(d.rel()).getFileName().toString();
            Exception e = assertThrows(Exception.class, () -> d.entry().parse(src, file), file + ": returned a contract");
            assertEquals(want, e.getMessage(), file);
            assertNotNull(d.entry().parse(raw, file), file + ": LF copy");
        }
    }
}
