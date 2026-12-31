package runar.lang.runtime;

import java.util.List;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import runar.lang.Builtins;
import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.ByteString;
import runar.lang.types.SigHashPreimage;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0977: a preimage extractor with no spending transaction behind it returned a
 * made-up field, so a guard on nLockTime, nSequence or the amount passed under
 * {@code ContractSimulator.call}. It throws now, as extractOutputHash does.
 */
class F0977PreimageStubsTest {

    static class Reader extends StatefulSmartContract {
        Function<SigHashPreimage, Object> read;

        @Public
        void tick() {
            read.apply(this.txPreimage);
        }
    }

    private static final List<Function<SigHashPreimage, Object>> READS = List.of(
        Builtins::extractVersion, Builtins::extractHashPrevouts, Builtins::extractOutpoint,
        Builtins::extractScriptCode, Builtins::extractLocktime, Builtins::extractSequence,
        Builtins::extractOutputHash, Builtins::extractAmount, Builtins::extractSigHashType,
        p -> Builtins.currentBlockHeight());

    @Test
    void everyPreimageReadThrowsWithoutASpendingTransaction() {
        Reader c = new Reader();
        ContractSimulator sim = ContractSimulator.stateful(c);
        for (int i = 0; i < READS.size(); i++) {
            c.read = READS.get(i);
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> sim.call("tick"), "read " + i);
            assertTrue(e.getMessage().contains("callStateful"), e.getMessage());
            // Control: the same read answers when a preimage is active.
            SimulatorContext.setCurrentPreimage(Preimage.builder().build());
            try {
                sim.call("tick");
            } finally {
                SimulatorContext.clearCurrentPreimage();
            }
        }
    }

    @Test
    void theIntentBuiltinsAreRefusedOutsideTheSimulator() {
        ByteString hash = new ByteString(new byte[32]);
        assertThrows(UnsupportedOperationException.class, () -> Builtins.extractPrevOutputScript(0L, hash));
        assertThrows(UnsupportedOperationException.class, () -> Builtins.requireOutputP2PKH(0L, hash, 1L));
        assertThrows(UnsupportedOperationException.class, Builtins::currentBlockHeight);
    }

    @Test
    void thePrefixFormHashesOnlyThePrefix() {
        ByteString script = new ByteString(new byte[] {1, 2, 3, 4});
        ByteString prefixHash = new ByteString(MockCrypto.hash256(new byte[] {1, 2, 3}));
        Reader c = new Reader();
        ContractSimulator sim = ContractSimulator.stateful(c);
        ByteString previous = SimulatorContext.setMockPrevOutputScript(2, script);
        try {
            c.read = p -> {
                Builtins.assertThat(Builtins.extractPrevOutputScript(2L, prefixHash, 3L).equals(script));
                return null;
            };
            sim.call("tick");
            c.read = p -> Builtins.extractPrevOutputScript(2L, prefixHash, 4L);
            sim.expectFailure("tick");
            c.read = p -> Builtins.extractPrevOutputScript(2L, prefixHash, 5L);
            sim.expectFailure("tick");
            c.read = p -> Builtins.extractPrevOutputScript(1L, prefixHash, 3L);
            sim.expectFailure("tick");
        } finally {
            SimulatorContext.setMockPrevOutputScript(2, previous);
        }
    }
}
