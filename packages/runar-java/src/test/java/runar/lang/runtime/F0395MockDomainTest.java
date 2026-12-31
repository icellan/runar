package runar.lang.runtime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import org.junit.jupiter.api.Test;

/** F-0395: curve mocks that disagreed with the compiled script. */
class F0395MockDomainTest {
    private static byte[] fixed(BigInteger v, int size) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[size];
        int n = Math.min(raw.length, size);
        System.arraycopy(raw, raw.length - n, out, size - n, n);
        return out;
    }

    private static byte[] cat(byte[] a, byte[] b) {
        byte[] out = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /**
     * The script requires x &lt; p of a NIST public key; the mock reduced x + p to
     * x. Such a key exists only for a very small x, whose private key is unknown,
     * so the signature is built for a chosen digest: R = a*G + b*Q, r = R.x mod n,
     * s = r / b, digest = a * s. It must verify under the canonical key.
     */
    @Test
    void aNistKeyWithXAtOrAbovePIsRefused() {
        for (MockCrypto.NistCurve c : new MockCrypto.NistCurve[] {MockCrypto.P256_PARAMS, MockCrypto.P384_PARAMS}) {
            BigInteger x = BigInteger.ZERO;
            BigInteger y;
            while (true) {
                BigInteger y2 = x.pow(3).add(c.a.multiply(x)).add(c.b).mod(c.p);
                y = y2.modPow(c.p.add(BigInteger.ONE).shiftRight(2), c.p);
                if (y.pow(2).mod(c.p).equals(y2)) break;
                x = x.add(BigInteger.ONE);
            }
            BigInteger a = BigInteger.valueOf(12345);
            BigInteger b = BigInteger.valueOf(67890);
            BigInteger[] ag = MockCrypto.nistMul(c.gx, c.gy, a, c);
            BigInteger[] bq = MockCrypto.nistMul(x, y, b, c);
            BigInteger r = MockCrypto.nistAdd(ag[0], ag[1], bq[0], bq[1], c)[0].mod(c.n);
            BigInteger s = r.multiply(b.modInverse(c.n)).mod(c.n);
            BigInteger z = a.multiply(s).mod(c.n);

            byte[] sig = cat(fixed(r, c.byteLen), fixed(s, c.byteLen));
            byte[] prefix = {(byte) (y.testBit(0) ? 3 : 2)};
            assertTrue(MockCrypto.verifyNistDigest(z, sig, cat(prefix, fixed(x, c.byteLen)), c));
            assertFalse(MockCrypto.verifyNistDigest(z, sig, cat(prefix, fixed(x.add(c.p), c.byteLen)), c));
        }
    }

    /** The script reads 64 zero bytes as the point at infinity however it was made. */
    @Test
    void thePointZeroZeroIsTheIdentity() {
        MockCrypto.Point zero = MockCrypto.ecMakePoint(BigInteger.ZERO, BigInteger.ZERO);
        assertEquals(MockCrypto.Point.INFINITY, zero);
        assertEquals(MockCrypto.EC_G, MockCrypto.ecAdd(zero, MockCrypto.EC_G));
        assertEquals(MockCrypto.EC_G, MockCrypto.ecAdd(MockCrypto.EC_G, zero));
        assertEquals(MockCrypto.Point.INFINITY, MockCrypto.ecMul(zero, BigInteger.TEN));
        assertFalse(MockCrypto.ecOnCurve(zero));
        assertEquals("00".repeat(64), zero.toHex());
        assertEquals(BigInteger.ZERO, MockCrypto.ecPointX(zero));
    }
}
