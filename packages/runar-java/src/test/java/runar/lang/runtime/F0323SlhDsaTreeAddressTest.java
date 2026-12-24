package runar.lang.runtime;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0323 (CL-BUG-241 / sdk-b-155, AG-BUG-083): {@code SlhDsa.setTreeAddress}
 * writes the 12-byte tree address (ADRS bytes 4..15) from a 64-bit long with
 * {@code tree >>> (8 * i)} for i = 0..11. Java masks a long shift count mod 64,
 * so i = 8..11 shifted by 0, 8, 16 and 24 and wrote tree bytes 0..3 into ADRS
 * bytes 7..4, which must be zero for any 64-bit tree index (FIPS 205: the top
 * 32 bits of the 96-bit tree address).
 *
 * <p>Proves: bytes 4..7 are zero and bytes 8..15 are the big-endian tree index,
 * for a tree index above 2^32 and for the all-ones index.
 * Does not prove: any change in SHA-2 signatures. compressAdrs never reads
 * bytes 4..7, so SHA-2 outputs (the only family this SDK implements) are
 * unchanged; only a future full-ADRS (SHAKE) use would have been affected.
 */
class F0323SlhDsaTreeAddressTest {

    @Test
    void upperTreeAddressBytesAreZero() {
        byte[] adrs = new byte[32];
        SlhDsa.setTreeAddress(adrs, 0x0102030405060708L);
        assertArrayEquals(new byte[] {0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8},
            java.util.Arrays.copyOfRange(adrs, 4, 16));

        byte[] all = new byte[32];
        SlhDsa.setTreeAddress(all, -1L);
        for (int i = 4; i < 8; i++) assertEquals(0, all[i], "ADRS byte " + i);
        for (int i = 8; i < 16; i++) assertEquals((byte) 0xff, all[i], "ADRS byte " + i);
    }
}
