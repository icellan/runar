package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Issue #260: a merged local rebound before an {@code if} read its DEAD older
 * value after the {@code if}, pinned to the fixed TS reference compiler's script.
 *
 * Mirrors packages/runar-testing/src/__tests__/i260-shadowed-merged-local-vm.test.ts.
 *
 * {@code let s = '30'; ...; s = num2bin(...)} leaves the dead '30' slot on the
 * parent stack beneath the live {@code s}. After OP_ENDIF the declared-results
 * reconcile drops the live pre-{@code if} {@code s}, and the #149 sink then
 * lifted every crossed slot over the result block — including the dead
 * same-named {@code s}, which shadowed the result: {@code assert(s === expected)}
 * compared against '30'. Silent, fold on and off.
 *
 *   oneIf   s declared before m
 *   mFirst  m declared before s
 *
 *   p1, i280, i281  (#280/#281) a local rebound only inside a nested
 *                   {@code if} arm or loop body must be merged by the outer
 *                   {@code if} too
 *
 * Fix: the reconcile always restores the pre-{@code if} layout with each stale
 * slot replaced in place by its result, and asserts each result is the
 * shallowest slot of its name; ANF lowering merges nested-arm rebinds.
 */
class I260ShadowedMergedLocalTest {

    private static final String ONE_IF = """
        import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

        class I260_oneIf extends SmartContract {
          readonly k: bigint;
          constructor(k: bigint) { super(k); this.k = k; }
          public v(n: bigint, expected: ByteString) {
            let s: ByteString = '30';
            let m: bigint = n / 10n;
            s = num2bin(48n + (n % 10n), 1n);
            if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
            assert(s === expected);
          }
        }""";

    private static final String M_FIRST = """
        import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

        class I260_mFirst extends SmartContract {
          readonly k: bigint;
          constructor(k: bigint) { super(k); this.k = k; }
          public v(n: bigint, expected: ByteString) {
            let m: bigint = n / 10n;
            let s: ByteString = '30';
            s = num2bin(48n + (n % 10n), 1n);
            if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
            assert(s === expected);
          }
        }""";

    private static final String P1 = """
        import { SmartContract, assert } from 'runar-lang';

        class I260_p1 extends SmartContract {
          readonly k: bigint;
          constructor(k: bigint) { super(k); this.k = k; }
          public v(n: bigint, e0: bigint, e1: bigint) {
            let v0: bigint = 4n; let v1: bigint = 1n;
            if (n > 7n) {
              if (n > 8n) { v0 = 1n; v0 = 2n; }
              if (n > 9n) { } else { v1 = 1n; v0 = 1n; }
            } else { v1 = 5n; }
            assert(v0 === e0); assert(v1 === e1);
          }
        }""";

    private static final String I280 = """
        import { SmartContract, assert } from 'runar-lang';

        class I260_i280 extends SmartContract {
          readonly k: bigint;
          constructor(k: bigint) { super(k); this.k = k; }
          public v(n: bigint, e0: bigint, e1: bigint) {
            let v0: bigint = 3n; let v1: bigint = 4n;
            if (v0 > 4n) { } else { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }
            assert(v0 === e0); assert(v1 === e1);
          }
        }""";

    private static final String I281 = """
        import { SmartContract, assert } from 'runar-lang';

        class I260_i281 extends SmartContract {
          readonly k: bigint;
          constructor(k: bigint) { super(k); this.k = k; }
          public v(n: bigint, e0: bigint, e1: bigint) {
            let v0: bigint = 3n; let v1: bigint = 4n;
            if (n > 0n) { } else { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }
            assert(v0 === e0); assert(v1 === e1);
          }
        }""";

    private record Case(String label, String fileName, String source, String want) {}

    // The fixed TS compiler's output; identical fold on and off.
    private static final List<Case> CASES = List.of(
        new Case("oneIf", "I260_oneIf.runar.ts", ONE_IF,
            "013052795a960130547a5a979351800052797ca06301305a53797c97935180787e5a53797c966e7b757b756776527968537a757b757c537a877777"),
        new Case("mFirst", "I260_mFirst.runar.ts", M_FIRST,
            "785a9601300130547a5a979351800053797ca06301305a54797c97935180787e5a54797c966e7b757b756776537968547a757b757b7b537a877777"));

    @Test
    void shadowedMergedLocalMatchesTs() throws Exception {
        for (Case tc : CASES) {
            for (boolean disable : new boolean[] {false, true}) {
                String got = PipelineTestSupport.hex(tc.source(), tc.fileName(), disable);
                assertEquals(tc.want(), got,
                    tc.label() + " (fold " + (disable ? "off" : "on") + "): script hex diverged from the TS reference");
            }
        }
    }

    private record ModeCase(String label, String fileName, String source, String foldOff, String foldOn) {}

    // #280/#281: locals rebound only inside a nested `if` arm or loop body.
    // The fixed TS compiler's output, fold off and fold on.
    private static final List<ModeCase> NESTED_CASES = List.of(
        new ModeCase("p1", "I260_p1.runar.ts", P1,
            "5451547957a063547958a063515267787668537a75557a59a0635279786751516e7b757b75687b75537a757c7b7b527978547a537a537a537a7b756755765379577a757b7568537a757b757c537a7b7c9d7c9c",
            "5451547957a063547958a063515267787668537a75557a59a0635279786751516e7b757b75687b75537a757c7b7b527978547a537a537a537a7b756755765379577a757b7568537a757b757c537a7b7c9d7c9c"),
        new ModeCase("i280", "I260_i280.runar.ts", I280,
            "53545452797ca06378670052777677687b757c537a7b7c9d7c9c77",
            "5354006378670052777677687b757c537a7b7c9d7c9c77"),
        new ModeCase("i281", "I260_i281.runar.ts", I281,
            "5354547a00a063786751787ca063517652799367787668537a7576537a7b7b77687b757c537a7b7c9d7c9c",
            "5354547a00a06378675163515567787668537a7576537a7b7b77687b757c537a7b7c9d7c9c"));

    @Test
    void nestedArmRebindsMatchTs() throws Exception {
        for (ModeCase tc : NESTED_CASES) {
            assertEquals(tc.foldOff(), PipelineTestSupport.hex(tc.source(), tc.fileName(), true),
                tc.label() + " (fold off): script hex diverged from the TS reference");
            assertEquals(tc.foldOn(), PipelineTestSupport.hex(tc.source(), tc.fileName(), false),
                tc.label() + " (fold on): script hex diverged from the TS reference");
        }
    }
}
