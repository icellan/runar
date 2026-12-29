package runar.examples.statecovenant;

import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.sdk.CompileCheck;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import runar.lang.types.ByteString;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Surface-level instantiation + Rúnar frontend round-trip for
 * {@link StateCovenant}.
 *
 * <p>The contract is Rúnar-pure source: {@code advanceState} composes
 * Baby Bear field multiplication and SHA-256 Merkle root verification
 * via {@link runar.lang.Builtins} shims (Go-only crypto family) using
 * {@code Bigint}/{@code ByteString} throughout, so the Rúnar Java
 * frontend (parse → validate → typecheck) accepts it via
 * {@link CompileCheck#run(Path)}. Codegen-level conformance is exercised
 * through the other compiler tiers.
 */
class StateCovenantTest {

    /** The simulator's checkSig accepts any non-null signature, so these tests cannot show a wrong signer refused. */
    private static final PubKey OWNER = PubKey.fromHex("02" + "11".repeat(32));
    private static final Sig SIG = Sig.fromHex("30");

    @Test
    void contractInstantiates() {
        ByteString stateRoot = ByteString.fromHex("00".repeat(32));
        ByteString verifyingKeyHash = ByteString.fromHex("11".repeat(32));
        StateCovenant c = new StateCovenant(stateRoot, Bigint.ZERO, verifyingKeyHash, OWNER);
        assertNotNull(c);
    }

    // ------------------------------------------------------------------
    // Behavioural cases (F-1145). The Java compiler carries no codegen for
    // the Baby Bear / Merkle builtins, so these run the Java MIRROR natively
    // through ContractSimulator (the Builtins shims need an active simulator
    // context). They check the mirror's predicates and state assignments; they
    // do NOT prove anything about the compiled script. Fixtures are built with
    // java.security.MessageDigest, independently of the contract's builtins.
    // ------------------------------------------------------------------

    private static final int LEAF_INDEX = 3;

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static ByteString stateRootForBlock(int n) {
        return new ByteString(sha256(new byte[] {(byte) n}));
    }

    /** 16 leaves sha256(i); layers.get(0) = leaves, last layer = root. */
    private static List<List<byte[]>> merkleLayers() {
        List<byte[]> level = new ArrayList<>();
        for (int i = 0; i < 16; i++) level.add(sha256(new byte[] {(byte) i}));
        List<List<byte[]>> layers = new ArrayList<>();
        layers.add(level);
        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>();
            for (int i = 0; i < level.size(); i += 2) {
                next.add(sha256(concat(level.get(i), level.get(i + 1))));
            }
            layers.add(next);
            level = next;
        }
        return layers;
    }

    private static ByteString merkleRoot() {
        List<List<byte[]>> layers = merkleLayers();
        return new ByteString(layers.get(layers.size() - 1).get(0));
    }

    private static ByteString merkleProof() {
        List<List<byte[]>> layers = merkleLayers();
        byte[] proof = new byte[0];
        int idx = LEAF_INDEX;
        for (int d = 0; d < layers.size() - 1; d++) {
            proof = concat(proof, layers.get(d).get(idx ^ 1));
            idx >>= 1;
        }
        return new ByteString(proof);
    }

    private static Object[] advanceArgs(ByteString preStateRoot, int newBlockNumber) {
        ByteString newStateRoot = stateRootForBlock(newBlockNumber);
        ByteString batchDataHash = new ByteString(
            sha256(sha256(concat(preStateRoot.toByteArray(), newStateRoot.toByteArray()))));
        long a = 1_000_000L;
        long b = 2_000_000L;
        long c = (a * b) % 2_013_265_921L;
        return new Object[] {
            SIG,
            newStateRoot, Bigint.of(newBlockNumber), batchDataHash, preStateRoot,
            Bigint.of(a), Bigint.of(b), Bigint.of(c),
            new ByteString(merkleLayers().get(0).get(LEAF_INDEX)), merkleProof(), Bigint.of(LEAF_INDEX)
        };
    }

    @Test
    void advanceStateUpdatesRootAndBlockNumber() {
        ByteString genesis = ByteString.fromHex("00".repeat(32));
        StateCovenant c = new StateCovenant(genesis, Bigint.ZERO, merkleRoot(), OWNER);
        ContractSimulator sim = ContractSimulator.stateful(c);

        Object[] args = advanceArgs(genesis, 1);
        sim.call("advanceState", args);

        assertArrayEquals(((ByteString) args[1]).toByteArray(), c.stateRoot.toByteArray());
        assertEquals(Bigint.of(1), c.blockNumber);
    }

    @Test
    void advanceStateRejectsMismatchedPreStateRootWithConsistentDigest() {
        // The digest is built for the supplied root, so only the stored-root
        // equality can reject it. The accepted control runs the SAME arguments
        // against a covenant that holds that root.
        ByteString genesis = ByteString.fromHex("00".repeat(32));
        ByteString mismatched = ByteString.fromHex("ff".repeat(32));
        Object[] args = advanceArgs(mismatched, 1);

        StateCovenant control = new StateCovenant(mismatched, Bigint.ZERO, merkleRoot(), OWNER);
        ContractSimulator.stateful(control).call("advanceState", args);
        assertEquals(Bigint.of(1), control.blockNumber);

        StateCovenant c = new StateCovenant(genesis, Bigint.ZERO, merkleRoot(), OWNER);
        ContractSimulator sim = ContractSimulator.stateful(c);
        assertThrows(AssertionError.class, () -> sim.call("advanceState", args));
    }

    @Test
    void compileCheck() {
        Path source = Path.of(
            "src", "main", "java", "runar", "examples", "state-covenant",
            "StateCovenant.runar.java"
        );
        assertDoesNotThrow(() -> CompileCheck.run(source));
    }
}
