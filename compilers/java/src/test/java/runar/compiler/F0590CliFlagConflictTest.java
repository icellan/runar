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
 * F-0590: the CLI silently ignored flags it could not honour. Proves the three
 * probed cases: {@code --ir --parse-only} printed IR and exited 0,
 * {@code --ir --emit-ir-to} dropped the file, and
 * {@code --source --emit-artifact --emit-ir-to} returned before writing the IR.
 * The refusals use the sentences the Go, Rust, Python and Ruby CLIs use for the
 * same flags ("--parse-only requires --source", "--emit-ir-to requires
 * --source"). Does not cover {@code --emit-ir --hex}: IR wins there in every
 * tier and F0164RefScopeCliTest pins it.
 */
class F0590CliFlagConflictTest {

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

    private static Path write(Path dir, String name, String body) throws Exception {
        Path p = dir.resolve(name);
        Files.writeString(p, body);
        return p;
    }

    @Test
    void irWithParseOnlyIsRefused() throws Exception {
        Path dir = Files.createTempDirectory("f0590-");
        try {
            Path src = write(dir, "Probe.runar.ts", SRC);
            Result ir = run("--source", src.toString(), "--emit-ir");
            assertEquals(0, ir.exit, ir.stderr);
            Path irFile = write(dir, "probe.ir.json", ir.stdout);

            Result r = run("--ir", irFile.toString(), "--parse-only");
            assertEquals(2, r.exit, "stdout: " + r.stdout);
            assertTrue(r.stderr.contains("--parse-only requires --source"), r.stderr);
            assertEquals("", r.stdout, "must not print IR or 'parser ok'");
        } finally {
            deleteAll(dir);
        }
    }

    @Test
    void irWithEmitIrToIsRefusedInsteadOfDroppingTheFile() throws Exception {
        Path dir = Files.createTempDirectory("f0590-");
        try {
            Path src = write(dir, "Probe.runar.ts", SRC);
            Result ir = run("--source", src.toString(), "--emit-ir");
            Path irFile = write(dir, "probe.ir.json", ir.stdout);
            Path target = dir.resolve("o2.ir");

            Result r = run("--ir", irFile.toString(), "--emit-ir-to", target.toString(), "--hex");
            assertEquals(2, r.exit, "stdout: " + r.stdout);
            assertTrue(r.stderr.contains("--emit-ir-to requires --source"), r.stderr);
            assertFalse(Files.exists(target));
        } finally {
            deleteAll(dir);
        }
    }

    @Test
    void emitArtifactStillWritesTheEmitIrToFile() throws Exception {
        Path dir = Files.createTempDirectory("f0590-");
        try {
            Path src = write(dir, "Probe.runar.ts", SRC);
            Path art = dir.resolve("o.art");
            Path irOut = dir.resolve("o.ir");

            Result r = run("--source", src.toString(), "--emit-artifact", art.toString(),
                "--emit-ir-to", irOut.toString());
            assertEquals(0, r.exit, r.stderr);
            assertTrue(Files.exists(art), "artifact written");
            assertTrue(Files.exists(irOut), "--emit-ir-to file was dropped");
            Result ir = run("--source", src.toString(), "--emit-ir");
            assertEquals(ir.stdout, Files.readString(irOut), "same bytes --emit-ir prints");
        } finally {
            deleteAll(dir);
        }
    }

    private static void deleteAll(Path dir) throws Exception {
        try (var s = Files.list(dir)) {
            for (Path p : (Iterable<Path>) s::iterator) Files.deleteIfExists(p);
        }
        Files.deleteIfExists(dir);
    }
}
