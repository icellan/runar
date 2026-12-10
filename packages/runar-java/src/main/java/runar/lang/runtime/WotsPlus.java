package runar.lang.runtime;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * RFC 8391 WOTS+ (WOTSP-SHA2_256: n = 32, w = 16, len = 67) with the XMSS
 * L-tree: the native-Java counterpart of the {@code verifyWOTSPlus} builtin.
 * Port of {@code packages/runar-testing/src/crypto/wots-plus.ts}, checked
 * byte for byte against the RFC reference implementation
 * ({@code tests/vectors/wots-rfc8391/}).
 *
 * <pre>
 * PRF(SEED, ADRS) = SHA-256(toByte(3,32) || SEED || ADRS)
 * F(KEY, M)       = SHA-256(toByte(0,32) || KEY || M)
 * H(KEY, M)       = SHA-256(toByte(1,32) || KEY || M)
 * </pre>
 *
 * <p>Public key (104 bytes): pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32),
 * an address being ADRS words 0..4 (big-endian). Secret-key expansion follows
 * xmss-reference / NIST SP 800-208 (only relevant for reproducing vectors).
 */
public final class WotsPlus {

    private WotsPlus() {}

    public static final int N = 32;
    public static final int W = 16;
    public static final int LEN = 67;
    public static final int ADDRESS_BYTES = 20;
    public static final int PUBKEY_BYTES = N + 2 * ADDRESS_BYTES + N; // 104
    public static final int SIG_BYTES = LEN * N; // 2144

    private static byte[] toByte(int x) {
        byte[] b = new byte[32];
        b[31] = (byte) x;
        return b;
    }

    private static byte[] sha(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) md.update(p);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] adrs(byte[] prefix, int w5, int w6, int w7) {
        return ByteBuffer.allocate(32).put(prefix, 0, 20).putInt(w5).putInt(w6).putInt(w7).array();
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) out[i] = (byte) (a[i] ^ b[i]);
        return out;
    }

    private static byte[] prf(byte[] seed, byte[] a) {
        return sha(toByte(3), seed, a);
    }

    static byte[] chain(byte[] x, int start, int steps, byte[] pubSeed, byte[] ots, int chainIndex) {
        byte[] tmp = x;
        for (int k = start; k < start + steps; k++) {
            byte[] key = prf(pubSeed, adrs(ots, chainIndex, k, 0));
            byte[] bm = prf(pubSeed, adrs(ots, chainIndex, k, 1));
            tmp = sha(toByte(0), key, xor(tmp, bm));
        }
        return tmp;
    }

    static int[] digits(byte[] msg) {
        int[] d = new int[LEN];
        int csum = 0;
        for (int i = 0; i < N; i++) {
            d[2 * i] = (msg[i] & 0xff) >> 4;
            d[2 * i + 1] = msg[i] & 15;
            csum += (W - 1 - d[2 * i]) + (W - 1 - d[2 * i + 1]);
        }
        csum <<= 4;
        d[64] = (csum >> 12) & 15;
        d[65] = (csum >> 8) & 15;
        d[66] = (csum >> 4) & 15;
        return d;
    }

    /** The L-tree leaf of a 2144-byte WOTS+ public key. */
    public static byte[] ltree(byte[] wotsPk, byte[] pubSeed, byte[] ltreeAddress) {
        byte[][] nodes = new byte[LEN][];
        for (int i = 0; i < LEN; i++) nodes[i] = Arrays.copyOfRange(wotsPk, i * N, (i + 1) * N);
        int count = LEN;
        for (int height = 0; count > 1; height++) {
            for (int i = 0; i + 1 < count; i += 2) {
                int idx = i / 2;
                byte[] key = prf(pubSeed, adrs(ltreeAddress, height, idx, 0));
                byte[] bm1 = prf(pubSeed, adrs(ltreeAddress, height, idx, 1));
                byte[] bm2 = prf(pubSeed, adrs(ltreeAddress, height, idx, 2));
                nodes[idx] = sha(toByte(1), key, xor(nodes[i], bm1), xor(nodes[i + 1], bm2));
            }
            if (count % 2 == 1) nodes[count / 2] = nodes[count - 1];
            count = (count + 1) / 2;
        }
        return nodes[0];
    }

    private static byte[] secret(byte[] skSeed, byte[] pubSeed, byte[] ots, int i) {
        return sha(toByte(4), skSeed, pubSeed, adrs(ots, i, 0, 0));
    }

    /** The full 2144-byte WOTS+ public key (all 67 chain ends). */
    public static byte[] pkGen(byte[] skSeed, byte[] pubSeed, byte[] otsAddress) {
        ByteBuffer out = ByteBuffer.allocate(SIG_BYTES);
        for (int i = 0; i < LEN; i++) {
            out.put(chain(secret(skSeed, pubSeed, otsAddress, i), 0, W - 1, pubSeed, otsAddress, i));
        }
        return out.array();
    }

    /** The 104-byte verifyWOTSPlus public key for 32-byte seeds and 20-byte addresses. */
    public static byte[] keygen(byte[] skSeed, byte[] pubSeed, byte[] otsAddress, byte[] ltreeAddress) {
        if (skSeed.length != N || pubSeed.length != N) {
            throw new IllegalArgumentException("WotsPlus.keygen: seeds must be 32 bytes");
        }
        if (otsAddress.length != ADDRESS_BYTES || ltreeAddress.length != ADDRESS_BYTES) {
            throw new IllegalArgumentException("WotsPlus.keygen: addresses must be 20 bytes");
        }
        byte[] leaf = ltree(pkGen(skSeed, pubSeed, otsAddress), pubSeed, ltreeAddress);
        return ByteBuffer.allocate(PUBKEY_BYTES).put(pubSeed).put(otsAddress).put(ltreeAddress).put(leaf).array();
    }

    /** Sign a 32-byte digest. One-time: never sign twice with one key. */
    public static byte[] sign(byte[] msg, byte[] skSeed, byte[] pubSeed, byte[] otsAddress) {
        if (msg.length != N) throw new IllegalArgumentException("WotsPlus.sign: msg must be a 32-byte digest");
        int[] d = digits(msg);
        ByteBuffer out = ByteBuffer.allocate(SIG_BYTES);
        for (int i = 0; i < LEN; i++) {
            out.put(chain(secret(skSeed, pubSeed, otsAddress, i), 0, d[i], pubSeed, otsAddress, i));
        }
        return out.array();
    }

    /** Real RFC 8391 WOTS+ verification against the XMSS leaf in {@code pk}. */
    public static boolean verify(byte[] msg, byte[] sig, byte[] pk) {
        if (msg.length != N || sig.length != SIG_BYTES || pk.length != PUBKEY_BYTES) return false;
        byte[] pubSeed = Arrays.copyOfRange(pk, 0, 32);
        byte[] ots = Arrays.copyOfRange(pk, 32, 52);
        byte[] lt = Arrays.copyOfRange(pk, 52, 72);
        int[] d = digits(msg);
        ByteBuffer full = ByteBuffer.allocate(SIG_BYTES);
        for (int i = 0; i < LEN; i++) {
            full.put(chain(Arrays.copyOfRange(sig, i * N, (i + 1) * N), d[i], W - 1 - d[i], pubSeed, ots, i));
        }
        return MessageDigest.isEqual(ltree(full.array(), pubSeed, lt), Arrays.copyOfRange(pk, 72, 104));
    }
}
