package runar.examples.stateful;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.types.Bigint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class StatefulTest {

    @Test
    void contractInstantiates() {
        Stateful c = new Stateful(Bigint.ZERO, Bigint.of(100));
        assertNotNull(c);
        assertEquals(Bigint.ZERO, c.count);
        assertEquals(Bigint.of(100), c.maxCount);
    }

    /**
     * F-1147: both public methods run. The ceiling is inclusive (reaching
     * maxCount is accepted, one past it is refused) and reset returns to zero.
     *
     * <p>This drives the Java mirror natively through ContractSimulator, which
     * has no transaction rollback: Stateful writes the tentative count before
     * its assertion, so after a refused call the mirror holds the tentative
     * value. The test therefore does not assert the count after the refusal.
     */
    @Test
    void incrementCeilingIsInclusiveAndResetClears() {
        Stateful c = new Stateful(Bigint.ZERO, Bigint.of(10));
        ContractSimulator sim = ContractSimulator.stateful(c);

        sim.call("increment", Bigint.of(10));
        assertEquals(Bigint.of(10), c.count);

        assertThrows(AssertionError.class, () -> sim.call("increment", Bigint.of(1)));

        sim.call("reset");
        assertEquals(Bigint.ZERO, c.count);
    }

    @Test
    void incrementAccumulatesBelowTheCeiling() {
        Stateful c = new Stateful(Bigint.ZERO, Bigint.of(10));
        ContractSimulator sim = ContractSimulator.stateful(c);
        sim.call("increment", Bigint.of(3));
        sim.call("increment", Bigint.of(4));
        assertEquals(Bigint.of(7), c.count);
    }
}
