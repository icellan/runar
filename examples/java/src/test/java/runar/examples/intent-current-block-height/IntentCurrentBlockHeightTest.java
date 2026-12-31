package runar.examples.intentcurrentblockheight;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.Preimage;
import runar.lang.types.Bigint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IntentCurrentBlockHeightTest {

    private static final Path SOURCE = Path.of("src", "main", "java", "runar", "examples",
        "intent-current-block-height", "IntentCurrentBlockHeight.runar.java");

    private static void spend(IntentCurrentBlockHeight c, long locktime, long sequence) {
        ContractSimulator sim = ContractSimulator.stateful(c, SOURCE);
        Preimage template = Preimage.builder().sighashType(0x43).locktime(locktime).sequence(sequence).build();
        sim.callStateful("spend", sim.preimageFor("spend", template));
    }

    private static void refused(long deadline, long locktime, long sequence) {
        IntentCurrentBlockHeight c = new IntentCurrentBlockHeight(Bigint.of(deadline), Bigint.ZERO);
        AssertionError e = assertThrows(AssertionError.class, () -> spend(c, locktime, sequence));
        assertFalse(String.valueOf(e.getMessage()).startsWith("checkPreimage"), "refused by the contract's own rule");
        assertEquals(Bigint.ZERO, c.count);
    }

    @Test
    void spendsFromTheDeadlineOn() {
        IntentCurrentBlockHeight c = new IntentCurrentBlockHeight(Bigint.of(800_000), Bigint.ZERO);
        spend(c, 800_000, 0xfffffffeL);
        assertEquals(Bigint.ONE, c.count);
    }

    @Test
    void refusesAnEarlyFinalOrTimestampSpend() {
        refused(800_000, 799_999, 0xfffffffeL);
        refused(800_000, 800_000, 0xffffffffL);
        refused(800_000, 500_000_000, 0xfffffffeL);
    }
}
