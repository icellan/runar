package runar.lang.runtime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import org.junit.jupiter.api.Test;
import runar.lang.types.ByteString;

/**
 * F-0896: the Merkle root mocks took any depth, index and proof length. The
 * compiler refuses a depth outside 1..64, and the script aborts on an index
 * outside [0, 2^depth) and on a proof that is not 32 * depth bytes (executed in
 * packages/runar-testing/src/__tests__/r120-merkle-index-domain.test.ts).
 */
class F0896MerkleDomainTest {
    private interface Root {
        ByteString of(ByteString leaf, ByteString proof, BigInteger index, BigInteger depth);
    }

    private static final ByteString LEAF = ByteString.fromHex("11".repeat(32));

    private static ByteString call(Root root, int proofLen, BigInteger index, long depth) {
        return root.of(LEAF, ByteString.fromHex("22".repeat(proofLen)), index, BigInteger.valueOf(depth));
    }

    private static void refuses(String text, Root root, int proofLen, BigInteger index, long depth) {
        RuntimeException e = assertThrows(IllegalArgumentException.class, () -> call(root, proofLen, index, depth));
        assertTrue(e.getMessage().contains(text), e.getMessage());
    }

    @Test
    void merkleRootsRefuseWhatTheScriptRefuses() {
        for (Root root : new Root[] {MockCrypto::merkleRootSha256, MockCrypto::merkleRootHash256}) {
            assertEquals(32, call(root, 64, BigInteger.valueOf(3), 2).toByteArray().length);
            for (long index : new long[] {4, -1, 1L << 40}) {
                refuses("is outside [0, 2^2)", root, 64, BigInteger.valueOf(index), 2);
            }
            for (int len : new int[] {32, 63, 65}) {
                refuses("expected exactly 64 (32 * depth)", root, len, BigInteger.ZERO, 2);
            }
            for (long depth : new long[] {0, -1, 65}) {
                refuses("depth must be between 1 and 64", root, 0, BigInteger.ZERO, depth);
            }
            assertEquals(32, call(root, 64 * 32, BigInteger.valueOf(Long.MAX_VALUE), 64).toByteArray().length);
        }
    }

    /** The script does not check the leaf length: it hashes the whole leaf. */
    @Test
    void aLeafOfAnotherLengthIsHashedWhole() {
        ByteString leaf = ByteString.fromHex("11".repeat(33));
        ByteString sibling = ByteString.fromHex("22".repeat(32));
        assertEquals(
            MockCrypto.sha256(ByteString.fromHex("11".repeat(33) + "22".repeat(32))),
            MockCrypto.merkleRootSha256(leaf, sibling, BigInteger.ZERO, BigInteger.ONE));
    }
}
