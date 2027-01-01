package runar.examples.intentoutputp2pkh;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.MockCrypto;
import runar.lang.runtime.Preimage;
import runar.lang.runtime.SimulatorContext;
import runar.lang.types.Bigint;
import runar.lang.types.ByteString;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IntentOutputP2PKHTest {

    private static final Path SOURCE = Path.of("src", "main", "java", "runar", "examples",
        "intent-output-p2pkh", "IntentOutputP2PKH.runar.java");
    private static final String PKH = "11".repeat(20);
    private static final String PAID_5000 = "8813000000000000" + "1976a914" + PKH + "88ac";

    /** Pays the bond in a transaction whose outputs are {@code committed}, showing the script {@code witness}. */
    private static void payBond(String witness, String committed) {
        IntentOutputP2PKH c = new IntentOutputP2PKH(ByteString.fromHex(PKH), Bigint.of(5000), Bigint.ZERO);
        ContractSimulator sim = ContractSimulator.stateful(c, SOURCE);
        ByteString previous = SimulatorContext.setMockSerialisedOutputs(ByteString.fromHex(witness));
        try {
            Preimage template = Preimage.builder()
                .hashOutputs(MockCrypto.hash256(ByteString.fromHex(committed).toByteArray())).build();
            sim.callStateful("payBond", sim.preimageFor("payBond", template));
        } finally {
            SimulatorContext.setMockSerialisedOutputs(previous);
        }
    }

    private static void refused(String witness, String committed) {
        AssertionError e = assertThrows(AssertionError.class, () -> payBond(witness, committed));
        assertFalse(String.valueOf(e.getMessage()).startsWith("checkPreimage"), "refused by requireOutputP2PKH");
    }

    @Test
    void acceptsTheBondOutputWithOrWithoutMoreOutputs() {
        payBond(PAID_5000, PAID_5000);
        payBond(PAID_5000 + "00", PAID_5000 + "00");
    }

    @Test
    void refusesAnyOtherOutput() {
        String short1 = PAID_5000.replace("8813", "8713");
        String otherKey = PAID_5000.replace(PKH, "22".repeat(20));
        for (String outputs : new String[] {"", short1, otherKey}) refused(outputs, outputs);
        // The right bytes, but not the outputs the transaction commits to.
        refused(PAID_5000, short1);
    }
}
