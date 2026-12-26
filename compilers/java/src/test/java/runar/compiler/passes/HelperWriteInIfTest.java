package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import runar.compiler.Cli;
import runar.compiler.frontend.ParserDispatch;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.Loop;

/**
 * An {@code if} whose arms write properties through a private method they call. The
 * frontend left those properties out of the node's results, so stack lowering dropped
 * the write and the script accepted a continuation with the old value.
 *
 * <p>Proves: every case of {@code conformance/negatives/helper-write-in-if-cases.json}
 * compiles from source, and its {@code if} nodes have the hand-written results lists.
 * Does not prove what the scripts accept (packages/runar-testing/src/__tests__/
 * helper-write-in-if.test.ts spends them) or cross-tier agreement
 * (conformance/negatives/helper-write-in-if.test.ts does).
 */
class HelperWriteInIfTest {

    @TempDir Path dir;

    private static void listsIn(List<AnfBinding> bindings, List<List<String>> out) {
        for (AnfBinding b : bindings) {
            if (b.value() instanceof Loop l) {
                listsIn(l.body(), out);
            } else if (b.value() instanceof If iv) {
                if (iv.results() != null && !iv.results().isEmpty()) out.add(iv.results());
                listsIn(iv.thenBranch(), out);
                listsIn(iv.elseBranch(), out);
            }
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void aWriteInACalledMethodIsAResult() throws Exception {
        Path p = Path.of("..", "..", "conformance", "negatives", "helper-write-in-if-cases.json");
        var corpus = (Map<String, Object>) AnfLoader.parseJsonTree(Files.readString(p));
        var cases = (List<Map<String, Object>>) corpus.get("cases");
        assertTrue(cases.size() >= 33);
        for (var c : cases) {
            String name = (String) c.get("name");
            String source = (String) c.get("source");
            var contract = ParserDispatch.parse(source, "Two.runar.ts");
            Validate.run(contract);
            Typecheck.run(contract);
            List<List<String>> got = new ArrayList<>();
            for (AnfMethod m : AnfLower.run(contract).methods()) listsIn(m.body(), got);
            assertEquals(c.get("results"), got, name);

            Path file = dir.resolve("Two.runar.ts");
            Files.writeString(file, source);
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            int exit = new Cli(new PrintStream(new ByteArrayOutputStream()), new PrintStream(err, true, StandardCharsets.UTF_8))
                .run(new String[] {"--source", file.toString(), "--hex"});
            assertEquals(0, exit, name + ": " + err.toString(StandardCharsets.UTF_8));
        }
    }
}
