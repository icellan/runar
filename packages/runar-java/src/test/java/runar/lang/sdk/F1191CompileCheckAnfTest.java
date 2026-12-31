package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-1191: ANF lowering refuses contracts that parse, validate and typecheck.
 * CompileCheck stopped before it, so it passed a contract that does not compile.
 */
class F1191CompileCheckAnfTest {
    private static final String LOOP = """
        import { SmartContract, assert } from "runar-lang";
        export class L extends SmartContract {
          readonly n: bigint;
          constructor(n: bigint) { super(n); this.n = n; }
          public m(x: bigint) {
            let s: bigint = 0n;
            for (let i: bigint = 0n; i > 5n; i++) { s = s + i; }
            assert(s + x === this.n);
          }
        }
        """;

    @Test
    void refusesWhatLoweringRefuses() {
        CompileException e = assertThrows(CompileException.class, () -> CompileCheck.check(LOOP, "L.runar.ts"));
        assertTrue(String.valueOf(e.errors()).contains("For loop counting up"), e.toString());
        CompileCheck.check(LOOP.replace("i > 5n", "i < 5n"), "L.runar.ts");
    }
}
