package runar.compiler;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * F-0251: An arm that emits three outputs joins them with two cat bindings, named
 * after the counter was already synced back to the method. The temporaries after
 * the `if` then reused one of those names (t33 in both), and the IR rule that
 * the injected scaffolding is bound exactly once refused the program. Only some
 * source routes run that rule, so the routes disagreed about this contract.
 *
 * <p>Proves: this tier's {@code --emit-ir} output for the contract compiles
 * through {@code --ir} to the script {@code --source} emits. Does not prove:
 * the other tiers (their own F-0251 tests and the f0251 test in
 * conformance/negatives).
 */
class F0251BranchOutputTempNamesTest {

    private static final String MIX = """
        import { StatefulSmartContract, ByteString } from 'runar-lang';
        export class Mix extends StatefulSmartContract {
          n: bigint;
          constructor(n: bigint) { super(n); this.n = n; }
          public go(c: boolean, d: ByteString) {
            if (c) {
              this.addOutput(1000n, this.n + 2n);
              this.addDataOutput(0n, d);
            } else {
              this.addOutput(2000n, this.n + 5n);
              this.addOutput(3000n, this.n + 6n);
              this.addDataOutput(1n, d);
            }
          }
        }
        """;

    @TempDir
    Path dir;

    @Test
    void irRouteCompilesTheSourceRouteScript() throws IOException {
        Path src = Files.writeString(dir.resolve("Mix.runar.ts"), MIX);
        Path ir = Files.writeString(dir.resolve("Mix.ir.json"),
            run("--source", src.toString(), "--emit-ir", "--disable-constant-folding"));
        assertEquals(
            run("--source", src.toString(), "--hex", "--disable-constant-folding"),
            run("--ir", ir.toString(), "--hex"));
    }

    private static String run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit = new Cli(new PrintStream(out, true, StandardCharsets.UTF_8),
            new PrintStream(err, true, StandardCharsets.UTF_8)).run(args);
        assertEquals(0, exit, err.toString(StandardCharsets.UTF_8));
        return out.toString(StandardCharsets.UTF_8);
    }
}
