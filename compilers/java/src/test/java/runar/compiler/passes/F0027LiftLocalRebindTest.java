package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import runar.compiler.frontend.ParserDispatch;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.UpdateProp;

/**
 * F-0027 — the branch lift must not drop a LOCAL reassigned inside a lifted arm.
 *
 * <p>{@code liftBranchUpdateProps} flattens an if/else chain whose arms each end
 * in a property write, copying every arm's prefix bindings under FRESH temp
 * names. A local reassigned inside an arm ({@code k = p + 5n}) is a prefix
 * binding named {@code k}; once renamed it no longer rebinds {@code k}, and the
 * {@code if} the lift replaces declared no results, so code after the chain read
 * the pre-branch value on every path (a guard bypass in {@code step}, an
 * unspendable {@code step2}).
 *
 * <p>The fix refuses to lift an arm whose prefix binds anything but a compiler
 * temp, so the {@code if} survives and merges the local like any other.
 *
 * <p>What this proves: in this tier's ANF, each method below still carries a
 * binding NAMED after its reassigned local inside an arm of a surviving
 * {@code if} (before the fix there was none: the rebind had become an anonymous
 * temp), and a chain with no such rebind is still lifted.
 *
 * <p>What it does NOT prove: that the script executes correctly. That is
 * packages/runar-testing/src/__tests__/f0027-lift-drops-local-rebind-vm.test.ts
 * for the TS tier, with cross-tier byte identity carrying it here.
 */
class F0027LiftLocalRebindTest {

    private static final String LIFT3 = """
        class Lift3 extends StatefulSmartContract {
          a: bigint;
          constructor(a: bigint) { super(a); this.a = a; }

          public step(c: bigint, p: bigint, want: bigint) {
            let k = p;
            if (c === 0n) {
              k = p + 5n;
              this.a = 1n;
            } else {
              this.a = 2n;
            }
            assert(k === want);
          }

          public step2(c: bigint) {
            let ok = false;
            if (c === 0n) {
              ok = true;
              this.a = 1n;
            } else {
              ok = true;
              this.a = 2n;
            }
            assert(ok);
          }

          public step3(c: bigint, p: bigint, want: bigint) {
            let k = p;
            if (c === 0n) {
              this.a = 1n;
            } else {
              k = p + 7n;
              if (c === 1n) {
                this.a = 2n;
              } else {
                this.a = 3n;
              }
            }
            assert(k === want);
          }

          public step4(c: bigint, p: bigint, want: bigint) {
            let k = p;
            if (c === 0n) {
              this.a = 1n;
            } else if (c === 1n) {
              k = p + 7n;
              this.a = 2n;
            } else {
              this.a = 3n;
            }
            assert(k === want);
          }

          public pure(c: bigint) {
            if (c === 0n) {
              this.a = 1n;
            } else {
              this.a = 2n;
            }
          }
        }
        """;

    private static List<AnfBinding> body(String methodName) throws Exception {
        AnfProgram prog = AnfLower.run(ParserDispatch.parse(LIFT3, "Lift3.runar.ts"));
        for (AnfMethod m : prog.methods()) {
            if (m.name().equals(methodName)) return m.body();
        }
        throw new AssertionError("method " + methodName + " not found");
    }

    /** Whether any {@code if} arm in {@code bindings} (at any depth) holds a binding called {@code name}. */
    private static boolean armBinds(List<AnfBinding> bindings, String name, boolean inArm) {
        for (AnfBinding b : bindings) {
            if (inArm && b.name().equals(name)) return true;
            if (b.value() instanceof If iff
                && (armBinds(iff.thenBranch(), name, true) || armBinds(iff.elseBranch(), name, true))) {
                return true;
            }
        }
        return false;
    }

    @Test
    void liftKeepsLocalReassignedInArm() throws Exception {
        String[][] cases = {{"step", "k"}, {"step2", "ok"}, {"step3", "k"}, {"step4", "k"}};
        for (String[] c : cases) {
            assertTrue(armBinds(body(c[0]), c[1], false),
                c[0] + ": no `if` arm rebinds local '" + c[1] + "' — the branch lift renamed the "
                + "reassignment to a temp, so code after the chain reads the stale value");
        }
    }

    /** Control: a chain whose arms bind only temps is still flattened. */
    @Test
    void liftStillFiresWithoutALocalRebind() throws Exception {
        List<AnfBinding> pure = body("pure");
        Map<String, AnfValue> byName = new HashMap<>();
        for (AnfBinding b : pure) byName.put(b.name(), b.value());
        boolean lifted = false;
        for (AnfBinding b : pure) {
            if (b.value() instanceof UpdateProp up && byName.get(up.value()) instanceof If) lifted = true;
        }
        assertTrue(lifted, "pure: the chain was not lifted (no top-level update_prop fed by an `if`)");
    }
}
