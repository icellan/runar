package runar.compiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * F-0591 at the CLI: an IR whose contractName carries an unpaired surrogate
 * used to leave {@code --emit-ir} as {@code "...?..."} with exit 0. It is now
 * refused with a diagnostic and no stack trace. Proves the CLI surface only;
 * the serialiser rule itself is pinned in JcsTest. {@code --hex} does not go
 * through canonical JSON and is unchanged.
 */
class F0591JcsSurrogateCliTest {

    private static final String SRC = """
        import { SmartContract, assert } from 'runar-lang';

        export class Probe extends SmartContract {
          readonly limit: bigint;

          constructor(limit: bigint) {
            super(limit);
            this.limit = limit;
          }

          public unlock(x: bigint): void {
            assert(x < this.limit);
          }
        }
        """;

    private record Result(int exit, String stdout, String stderr) {}

    private static Result run(String... args) {
        ByteArrayOutputStream so = new ByteArrayOutputStream();
        ByteArrayOutputStream se = new ByteArrayOutputStream();
        PrintStream o = new PrintStream(so, true, StandardCharsets.UTF_8);
        PrintStream e = new PrintStream(se, true, StandardCharsets.UTF_8);
        int exit = new Cli(o, e).run(args);
        o.flush();
        e.flush();
        return new Result(exit, so.toString(StandardCharsets.UTF_8), se.toString(StandardCharsets.UTF_8));
    }

    @Test
    void emitIrRefusesALoneSurrogateInTheContractName() throws Exception {
        Path dir = Files.createTempDirectory("f0591-");
        try {
            Path src = dir.resolve("Probe.runar.ts");
            Files.writeString(src, SRC);
            Result ir = run("--source", src.toString(), "--emit-ir");
            assertEquals(0, ir.exit, ir.stderr);
            assertTrue(ir.stdout.contains("\"contractName\":\"Probe\""), ir.stdout);
            // "\\ud800" is the JSON escape (6 chars), which the loader decodes to a lone surrogate.
            Path bad = dir.resolve("sur.ir.json");
            Files.writeString(bad, ir.stdout.replace("\"contractName\":\"Probe\"", "\"contractName\":\"P\\ud800x\""));

            Result r = run("--ir", bad.toString(), "--emit-ir");
            assertEquals(65, r.exit, "stdout: " + r.stdout);
            assertTrue(r.stderr.contains("canonical JSON: lone high surrogate U+D800 in string"), r.stderr);
            assertFalse(r.stderr.contains("\tat "), "no stack trace: " + r.stderr);
            assertEquals("", r.stdout);
        } finally {
            try (var s = Files.list(dir)) {
                for (Path p : (Iterable<Path>) s::iterator) Files.deleteIfExists(p);
            }
            Files.deleteIfExists(dir);
        }
    }
}
