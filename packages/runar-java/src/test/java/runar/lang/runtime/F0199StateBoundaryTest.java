package runar.lang.runtime;

import java.math.BigInteger;

import org.junit.jupiter.api.Test;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.sdk.AnfInterpreter;
import runar.lang.types.Bigint;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * F-0199 (review R1): a non-minimal result written to state is a minimal number
 * again in the next spend. The script verdicts are proved with two chained
 * transactions by
 * packages/runar-sdk/src/__tests__/f0199-state-boundary-two-spends.test.ts.
 *
 * <p>Does not prove: a contract method called directly, without
 * {@link ContractSimulator}. Java gives the runtime no way to see such a call
 * end, so there the field keeps the raw bytes.
 */
class F0199StateBoundaryTest {

    public static class Counter extends StatefulSmartContract {
        public Bigint count;
        public Bigint[] cells;

        public Counter(Bigint count) {
            super(count);
            this.count = count;
            this.cells = new Bigint[] {count, count};
        }

        @Public public void halve() { count = count.shr(Bigint.ONE); }
        @Public public void restore() { count = count.or(Bigint.of(5)); }
        @Public public void orZero() { count = count.or(Bigint.ZERO); }
        @Public public void both() { count = count.shr(Bigint.ONE).or(Bigint.of(5)); }
        @Public public void outer() { halve(); count = count.or(Bigint.of(5)); }
        @Public public void halveCell() { cells[0] = cells[0].shr(Bigint.ONE); }
        @Public public void emit() { addOutput(Bigint.ONE.shr(Bigint.ONE), count.shr(Bigint.ONE)); }
    }

    private final Counter c = new Counter(Bigint.ONE);
    private final ContractSimulator sim = ContractSimulator.stateful(c);

    @Test
    void theNextSpendReadsAMinimalNumber() {
        sim.call("halve");
        assertEquals(Bigint.ZERO, c.count);
        assertThrows(AnfInterpreter.InterpreterException.class, () -> sim.call("restore"));
        assertEquals(Bigint.ZERO, c.count);
        sim.call("orZero");
        assertEquals(Bigint.ZERO, c.count);
    }

    @Test
    void rawBytesLiveUntilTheOutermostMethodEnds() {
        sim.call("both");
        assertEquals(Bigint.of(5), c.count);
        c.count = Bigint.ONE;
        sim.call("outer");
        assertEquals(Bigint.of(5), c.count);
    }

    @Test
    void arraysAndOutputsAreNormalisedToo() {
        sim.call("halveCell");
        assertArrayEquals(new Bigint[] {Bigint.ZERO, Bigint.ONE}, c.cells);
        sim.call("emit");
        ContractSimulator.Output out = sim.outputs().get(0);
        assertEquals(BigInteger.ZERO, out.satoshis);
        assertArrayEquals(new Object[] {Bigint.ZERO}, out.values);
    }
}
