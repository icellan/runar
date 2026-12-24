package runar.lang.runtime;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0324 (CL-BUG-242, AG-BUG-083): {@code SlhDsa.keygen} already refused a seed
 * that is not 3n bytes, but {@code SlhDsa.sign} sliced the secret key with
 * {@code Arrays.copyOfRange}, which ZERO-PADS past the end: a short sk signed
 * silently with zero bytes in place of the missing key material, and an
 * over-long sk signed with its first 4n bytes.
 *
 * <p>Proves: sign refuses an sk that is not exactly 4n bytes, and keygen still
 * refuses a wrong-length seed; exact lengths still sign and verify.
 */
class F0324SlhDsaLengthsTest {

    @Test
    void wrongLengthsAreRefused() {
        SlhDsa.Params p = SlhDsa.SHA2_128f; // n = 16: seed 48, sk 64
        for (int l : new int[] {47, 49, 0}) {
            assertThrows(IllegalArgumentException.class, () -> SlhDsa.keygen(p, new byte[l]), "seed " + l);
        }
        SlhDsa.KeyPair kp = SlhDsa.keygen(p, new byte[48]);
        byte[] msg = {1};
        for (byte[] sk : new byte[][] {java.util.Arrays.copyOf(kp.sk, 63), java.util.Arrays.copyOf(kp.sk, 65), new byte[0]}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> SlhDsa.sign(p, msg, sk), "sk " + sk.length);
            assertTrue(e.getMessage().contains("sk must be 64 bytes"), e.getMessage());
        }
        assertTrue(SlhDsa.verify(p, msg, SlhDsa.sign(p, msg, kp.sk), kp.pk));
    }
}
