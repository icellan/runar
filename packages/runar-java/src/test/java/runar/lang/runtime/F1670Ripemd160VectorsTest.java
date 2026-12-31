package runar.lang.runtime;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-1670: {@link Ripemd160} was tested on "" and "abc" only, so nothing covered
 * a padding boundary or a second block.
 *
 * <p>Proves: {@link Ripemd160#digest} gives the published vectors, one million
 * 'a' included, and equals BouncyCastle for every length 0..200. It calls the
 * class itself, because {@code MockCrypto.ripemd160} uses a JCA provider's
 * RIPEMD160 when one is registered.
 */
class F1670Ripemd160VectorsTest {

    private static String hex(byte[] input) {
        return HexFormat.of().formatHex(Ripemd160.digest(input));
    }

    @Test
    void publishedVectors() {
        String[][] vectors = {
            {"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
            {"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"},
            {"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
            {"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"},
            {"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"},
            {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"},
            {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "b0e20b6e3116640286ed3a87a5713079b21f5189"},
            {"1234567890".repeat(8), "9b752e45573d4b39f4dbd3323cab82bf63326bfb"},
            {"a".repeat(1_000_000), "52783243c1697bdbe16d37f97f68f08325dc1528"},
        };
        for (String[] v : vectors) {
            assertEquals(v[1], hex(v[0].getBytes(StandardCharsets.US_ASCII)), "length " + v[0].length());
        }
    }

    @Test
    void equalsBouncyCastleForEveryLengthUpTo200() {
        for (int n = 0; n <= 200; n++) {
            byte[] in = new byte[n];
            for (int i = 0; i < n; i++) in[i] = (byte) (i * 7 + n);
            RIPEMD160Digest bc = new RIPEMD160Digest();
            bc.update(in, 0, n);
            byte[] want = new byte[20];
            bc.doFinal(want, 0);
            assertTrue(Arrays.equals(want, Ripemd160.digest(in)), "length " + n);
        }
    }
}
