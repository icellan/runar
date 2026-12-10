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
 * Fix: when a result's name is held in >= 2 parent slots, the reconcile
 * restores the pre-{@code if} layout with each stale slot replaced in place by
 * its result, and always asserts each result is the shallowest slot of its name.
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
}
