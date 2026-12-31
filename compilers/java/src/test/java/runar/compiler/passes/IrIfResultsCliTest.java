package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import runar.compiler.Cli;
import runar.compiler.canonical.Jcs;

/**
 * Rule S5 of {@code IrRefScope}: {@code Cli --ir} refuses an {@code if} whose
 * results do not list a property one of its arms writes. Every tier dropped that
 * write and compiled a script that accepted the old value.
 *
 * <p>Proves: each case of {@code conformance/negatives/ir-if-results-cases.json} is
 * refused with the shared diagnostic under --hex and --emit-ir, and the unedited
 * programs compile. Does not prove cross-tier agreement
 * (conformance/negatives/ir-if-results.test.ts does).
 */
class IrIfResultsCliTest {

    @TempDir Path dir;

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> group(String key) throws Exception {
        Path p = Path.of("..", "..", "conformance", "negatives", "ir-if-results-cases.json");
        var corpus = (Map<String, Object>) AnfLoader.parseJsonTree(Files.readString(p));
        var programs = (List<Map<String, Object>>) corpus.get(key);
        assertTrue(programs.size() >= 10);
        return programs;
    }

    private record Run(int exit, String err) {}

    private Run run(Object ir, String mode) throws Exception {
        Path file = dir.resolve("p.ir.json");
        Files.writeString(file, Jcs.stringify(ir));
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit = new Cli(new PrintStream(new ByteArrayOutputStream()), new PrintStream(err, true, StandardCharsets.UTF_8))
            .run(new String[] {"--ir", file.toString(), mode});
        return new Run(exit, err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void uneditedProgramsCompile() throws Exception {
        for (var a : group("accept")) {
            for (String mode : List.of("--hex", "--emit-ir")) {
                Run r = run(a.get("ir"), mode);
                assertEquals(0, r.exit(), a.get("name") + " " + mode + ": " + r.err());
            }
        }
    }

    @Test
    void aPropertyWriteMissingFromResultsIsRefused() throws Exception {
        for (var c : group("cases")) {
            for (String mode : List.of("--hex", "--emit-ir")) {
                Run r = run(c.get("ir"), mode);
                assertNotEquals(0, r.exit(), c.get("name") + " " + mode + " accepted");
                assertTrue(r.err().contains((String) c.get("error")), c.get("name") + " " + mode + ": " + r.err());
            }
        }
    }
}
