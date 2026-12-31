package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import runar.compiler.Cli;

/**
 * N-264: call depth x nesting must not overflow the host stack.
 *
 * <p>Private methods are inlined at every call site, so F-213's per-method
 * nesting bound (128) and N-180's call-depth bound (128) compose
 * multiplicatively: a chain of D helpers that each call the next under K nested
 * ifs is D*K nested ifs after inlining. This tier threw an uncaught
 * {@code StackOverflowError} at D=16 x 120 (stack lowering recursed once per
 * nested if). User decision R106: lower iteratively, with an explicit work stack.
 *
 * <p>The source is remediation-logs/N-180/compgen.py's shape. The pinned digests
 * are sha256 of the script hex Go printed for the same
 * source (at c23deb24d, after the X-0004/X-0005 re-pin): goroutine stacks grow, so Go
 * compiled every depth, and its D=8 output was byte-identical to all six other
 * tiers'.
 *
 * <p>Proves: the CLI compiles D=32 x 120 (3,840 nested ifs) and the deepest
 * admissible chain D=127 x 120 on the default thread stack, byte-identical to
 * Go. Does not prove: the other tiers
 * (conformance/negatives/n264-composite-nesting-parity.test.ts drives all seven
 * CLIs), nor that Go's deep output is right beyond agreeing at D=8.
 */
class N264CompositeNestingTest {

    /** remediation-logs/N-180/compgen.py, verbatim. */
    private static String comp(int d, int k) {
        StringBuilder b = new StringBuilder();
        b.append("import { SmartContract, assert } from 'runar-lang';\nclass P extends SmartContract {\n readonly t: bigint;\n constructor(t: bigint) { super(t); this.t = t; }\n");
        for (int i = 0; i < d; i++) {
            b.append(" private m").append(i).append("(x: bigint): bigint {\n");
            b.append("  let r: bigint = x;\n");
            for (int j = 0; j < k; j++) b.append("  if (x > ").append(j).append("n) {\n");
            b.append("  r = this.m").append(i + 1).append("(x);\n");
            for (int j = 0; j < k; j++) b.append("  }\n");
            b.append("  return r;\n }\n");
        }
        b.append(" private m").append(d).append("(x: bigint): bigint { return x; }\n public verify(a: bigint) { assert(this.m0(a) == this.t); }\n}\n");
        return b.toString();
    }

    private static String compileHex(Path dir, int d) throws Exception {
        Path src = dir.resolve("comp" + d + "k120.runar.ts");
        Files.writeString(src, comp(d, 120));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int rc = new Cli(new PrintStream(out, true, StandardCharsets.UTF_8),
            new PrintStream(err, true, StandardCharsets.UTF_8))
            .run(new String[] {"--source", src.toString(), "--hex"});
        assertEquals(0, rc, () -> err.toString(StandardCharsets.UTF_8));
        return out.toString(StandardCharsets.UTF_8).trim();
    }

    private static String sha256(String s) throws Exception {
        return HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void compilesD32x120ByteIdenticalToGo(@TempDir Path dir) throws Exception {
        // N-216 (2026-10-21): re-pinned to the post-fix Go output (D=32: 30586 -> 30525 B, D=127: 121406 -> 121155 B); the opcode diff vs the 5b75534ec pin is only the branch-reconcile `<k> OP_ROLL` -> OP_SWAP / OP_ROT folds.
        // X-0004/X-0005 (c23deb24d) re-pin: inlined helpers no longer share the caller's stack namespace (x, r, tN collide); D=8 7629 -> 7615 B, D=32 30525 -> 30463 B, D=127 121155 -> 120903 B; the opcode diff is residue-cleanup placement only (ROT/DROP/NIP/DUP); Go, Rust and TS moved identically, and old and new scripts execute as the source on @bsv/sdk Spend. Regenerate: build compilers/go, then `runar-go --source compDk120.runar.ts --hex | tr -d '\n' | shasum -a 256`, with comp(D, 120) as the n264 tests generate it.
        // Restoring the caller's own bindings after an inlined call re-pins it: D=8 7615 -> 7592 B, D=32 30463 -> 30368 B, D=127 120903 -> 120523 B; the new scripts execute as the source on @bsv/sdk Spend.
        assertEquals("87e116949a48159665604885703cae31d96429dac4ba6870a20f2f9f3edfff6a",
            sha256(compileHex(dir, 32)));
    }

    @Test
    void compilesD127x120ByteIdenticalToGo(@TempDir Path dir) throws Exception {
        assertEquals("47f47568d2ce2d7968d9c8feafb76d25a6cd6771f8fec1b9b697201197c7f827",
            sha256(compileHex(dir, 127)));
    }

    /** {@code --hex} skips the artifact, whose bindingVariant scan (F-0901) follows helpers too. */
    @Test
    void writesTheArtifactAtD127x120(@TempDir Path dir) throws Exception {
        Path src = dir.resolve("comp127k120.runar.ts");
        Files.writeString(src, comp(127, 120));
        Path artifact = dir.resolve("out.json");
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int rc = new Cli(new PrintStream(new ByteArrayOutputStream()),
            new PrintStream(err, true, StandardCharsets.UTF_8))
            .run(new String[] {"--source", src.toString(), "--emit-artifact", artifact.toString()});
        assertEquals(0, rc, () -> err.toString(StandardCharsets.UTF_8));
        assertTrue(Files.readString(artifact).contains("\"abi\""));
    }
}
