package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0321 (CL-BUG-238, AG-BUG-079): {@link OpPushTx#preimage} already refused a
 * negative or past-the-end inputIndex, but a negative satoshis value was written
 * as an unsigned 64-bit amount near 2^64, and a sighash type without the FORKID
 * bit (0x01) or above one byte (0x141) was committed to the preimage as-is.
 *
 * <p>Proves: each hostile value is refused with IllegalArgumentException, the
 * existing index refusal still holds, and the FORKID types the SDK uses still
 * build. Does not prove: anything about the code-separator offset (F-0322).
 */
class F0321OpPushTxInputValidationTest {

    private static RawTx tx() {
        RawTx tx = new RawTx();
        tx.version = 1;
        tx.locktime = 0;
        tx.addInput("11".repeat(32), 0, "");
        tx.addInput("22".repeat(32), 1, "");
        tx.addOutput(1_000L, "51");
        return tx;
    }

    private static final byte[] SUB = {0x51};

    @Test
    void hostileArgumentsAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> OpPushTx.preimage(tx(), -1, SUB, 1000, 0x41));
        IllegalArgumentException sats = assertThrows(IllegalArgumentException.class,
            () -> OpPushTx.preimage(tx(), 0, SUB, -1, 0x41));
        assertTrue(sats.getMessage().contains("satoshis"), sats.getMessage());
        for (int st : new int[] {0x01, 0x141, -1, 0}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> OpPushTx.preimage(tx(), 0, SUB, 1000, st), "sighash 0x" + Integer.toHexString(st));
            assertTrue(e.getMessage().toLowerCase().contains("sighash"), e.getMessage());
        }
    }

    @Test
    void forkIdTypesStillBuild() {
        for (int st : new int[] {0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3}) {
            assertTrue(OpPushTx.preimage(tx(), 1, SUB, 1000, st).length > 0);
        }
    }
}
