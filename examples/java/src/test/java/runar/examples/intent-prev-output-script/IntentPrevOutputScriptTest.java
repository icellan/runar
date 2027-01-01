package runar.examples.intentprevoutputscript;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.MockCrypto;
import runar.lang.runtime.SimulatorContext;
import runar.lang.types.Bigint;
import runar.lang.types.ByteString;

import static org.junit.jupiter.api.Assertions.assertEquals;

class IntentPrevOutputScriptTest {

    private static final ByteString SCRIPT = ByteString.fromHex("76a988ac");

    private static ContractSimulator simulator(ByteString hashed) {
        return ContractSimulator.stateful(new IntentPrevOutputScript(
            new ByteString(MockCrypto.hash256(hashed.toByteArray())), Bigint.ZERO));
    }

    @Test
    void bindsTheScriptThatHashesToTheExpectedValue() {
        ContractSimulator sim = simulator(SCRIPT);
        sim.expectFailure("bind"); // no witness
        ByteString previous = SimulatorContext.setMockPrevOutputScript(0, SCRIPT);
        try {
            sim.call("bind");
            assertEquals(Bigint.ONE, ((IntentPrevOutputScript) sim.contract()).count);
            SimulatorContext.setMockPrevOutputScript(0, ByteString.fromHex("76a988ad"));
            sim.expectFailure("bind");
        } finally {
            SimulatorContext.setMockPrevOutputScript(0, previous);
        }
        // An empty witness hashes to the expected value, and the contract's own assert refuses it.
        simulator(new ByteString(new byte[0])).expectFailure("bind");
    }
}
