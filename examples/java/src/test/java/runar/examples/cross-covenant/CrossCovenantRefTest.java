package runar.examples.crosscovenant;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.MockCrypto;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import runar.lang.types.ByteString;
import runar.lang.types.Sha256;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Surface + simulator tests for {@link CrossCovenantRef}.
 */
class CrossCovenantRefTest {

    /** The simulator's checkSig accepts any non-null signature, so these tests cannot show a wrong signer refused. */
    private static final PubKey OWNER = PubKey.fromHex("02" + "11".repeat(32));
    private static final Sig SIG = Sig.fromHex("30");

    @Test
    void contractInstantiates() {
        Sha256 hash = Sha256.fromHex("00".repeat(32));
        CrossCovenantRef c = new CrossCovenantRef(hash, OWNER);
        assertNotNull(c);
    }

    @Test
    void verifyAndExtractAcceptsMatchingDigest() {
        // Build a referenced output where bytes [10..42) hold an arbitrary 32-byte state root.
        byte[] referenced = new byte[80];
        byte[] stateRoot = new byte[32];
        for (int i = 0; i < 32; i++) stateRoot[i] = (byte) (i + 1);
        System.arraycopy(stateRoot, 0, referenced, 10, 32);

        byte[] hash = MockCrypto.hash256(referenced);
        CrossCovenantRef c = new CrossCovenantRef(new Sha256(hash), OWNER);
        ContractSimulator sim = ContractSimulator.stateless(c);

        sim.call(
            "verifyAndExtract",
            SIG,
            new ByteString(referenced),
            new ByteString(stateRoot),
            Bigint.of(10)
        );
    }

    /** The message {@code Builtins.assertThat} raises; any other AssertionError is not the contract's check. */
    private static final String CONTRACT_ASSERTION = "Rúnar contract assertion failed";

    // F-1252: each rejection test mismatches exactly ONE of the two conditions
    // verifyAndExtract checks (the hash256 digest, the extracted root) and keeps
    // the other valid. The preconditions are evaluated here from the bytes, not
    // through the contract, and a neighbouring call with the one condition
    // repaired must be accepted, so the rejection cannot come from the call shape.
    @Test
    void verifyAndExtractRejectsTamperedHash() {
        byte[] referenced = new byte[64];
        byte[] stateRoot = new byte[32];
        System.arraycopy(stateRoot, 0, referenced, 0, 32);

        // sourceScriptHash deliberately wrong (zero digest, while real hash is non-zero).
        byte[] realDigest = MockCrypto.hash256(referenced);
        Sha256 wrongHash = Sha256.fromHex("00".repeat(32));
        assertFalse(Arrays.equals(realDigest, new byte[32]), "fixture: the real digest must be non-zero");
        // The extracted root (bytes [0..32)) equals the expected root, so only the digest is wrong.
        assertArrayEquals(stateRoot, Arrays.copyOfRange(referenced, 0, 32));

        ContractSimulator sim = ContractSimulator.stateless(new CrossCovenantRef(wrongHash, OWNER));
        AssertionError err = assertThrows(
            AssertionError.class,
            () -> sim.call(
                "verifyAndExtract",
                SIG,
                new ByteString(referenced),
                new ByteString(stateRoot),
                Bigint.ZERO
            )
        );
        assertEquals(CONTRACT_ASSERTION, err.getMessage());

        // Control: the identical call under the matching digest is accepted.
        ContractSimulator ok = ContractSimulator.stateless(new CrossCovenantRef(new Sha256(realDigest), OWNER));
        assertDoesNotThrow(() -> ok.call(
            "verifyAndExtract",
            SIG,
            new ByteString(referenced),
            new ByteString(stateRoot),
            Bigint.ZERO
        ));
    }

    @Test
    void verifyAndExtractRejectsWrongRootWithMatchingDigest() {
        byte[] referenced = new byte[80];
        byte[] stateRoot = new byte[32];
        for (int i = 0; i < 32; i++) stateRoot[i] = (byte) (i + 1);
        System.arraycopy(stateRoot, 0, referenced, 10, 32);
        byte[] wrongRoot = new byte[32]; // all zero: differs from the real root at offset 10

        // The digest matches the argument, so only the root comparison can fire.
        byte[] digest = MockCrypto.hash256(referenced);
        assertFalse(Arrays.equals(wrongRoot, Arrays.copyOfRange(referenced, 10, 42)), "fixture: wrong root must differ");

        ContractSimulator sim = ContractSimulator.stateless(new CrossCovenantRef(new Sha256(digest), OWNER));
        AssertionError err = assertThrows(
            AssertionError.class,
            () -> sim.call(
                "verifyAndExtract",
                SIG,
                new ByteString(referenced),
                new ByteString(wrongRoot),
                Bigint.of(10)
            )
        );
        assertEquals(CONTRACT_ASSERTION, err.getMessage());

        // Control: the identical call with the real root is accepted.
        assertDoesNotThrow(() -> sim.call(
            "verifyAndExtract",
            SIG,
            new ByteString(referenced),
            new ByteString(stateRoot),
            Bigint.of(10)
        ));
    }
}
