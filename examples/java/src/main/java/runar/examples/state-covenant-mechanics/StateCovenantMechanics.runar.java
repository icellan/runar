package runar.examples.statecovenantmechanics;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import runar.lang.types.ByteString;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.cat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.hash256;
import static runar.lang.Builtins.len;

/**
 * StateCovenantMechanics -- a stateful UTXO chain covenant that guards a state
 * root.
 *
 * <p>Ports {@code examples/python/state-covenant/StateCovenantMechanics.runar.py}
 * to Java.
 *
 * <p>Demonstrates a state-continuation covenant: each spend advances the state by providing a new state root, a block
 * number and a batch-data hash. It does NOT verify a proof. advanceState checks exactly five things: the owner's
 * signature verifies, the block number
 * strictly increases, the claimed pre-state root equals the current state root, the readonly verifyingKeyHash is 32
 * bytes long, and batchDataHash equals hash256(preStateRoot || newStateRoot).
 *
 * <p>The Baby Bear field arithmetic and SHA-256 Merkle proof checks of a full FRI verifier are not part of this fixture
 * (they were split out with the Go-only calls); the state continuation itself (updated stateRoot and blockNumber in the
 * next output) is enforced by the compiler-injected checkPreimage
 * and output construction.
 *
 * <p>Rúnar-pure source: every value flows as a {@link Bigint} or
 * {@link ByteString} through {@link runar.lang.Builtins} shims, so the
 * Rúnar Java frontend (parse → validate → typecheck) accepts it as a
 * round-trip {@link runar.lang.sdk.CompileCheck} fixture. The Baby Bear
 * and Merkle builtins are part of the Go-only crypto family — the Rúnar
 * Java compiler does not yet ship Stack-IR codegen for them, so end-to-
 * end conformance for this fixture is exercised through the other
 * compiler tiers via the shared conformance suite.
 *
 * <p>Only the owner can advance the state: advanceState needs a signature by the owner key. The other checks do
 * not show that the new state root is correct; the owner vouches for it.
 *
 * <p>THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, anyone who sees the spend can
 * put in another state root.
 */
class StateCovenantMechanics extends StatefulSmartContract {

    ByteString stateRoot;
    Bigint blockNumber;
    @Readonly ByteString verifyingKeyHash;
    @Readonly PubKey owner;

    StateCovenantMechanics(ByteString stateRoot, Bigint blockNumber, ByteString verifyingKeyHash, PubKey owner) {
        super(stateRoot, blockNumber, verifyingKeyHash, owner);
        this.stateRoot = stateRoot;
        this.blockNumber = blockNumber;
        this.verifyingKeyHash = verifyingKeyHash;
        this.owner = owner;
    }

    /**
     * Advance the covenant state. Runs the five checks below and updates state
     * root and block number.
     */
    @Public
    void advanceState(
        Sig sig,
        ByteString newStateRoot,
        Bigint newBlockNumber,
        ByteString batchDataHash,
        ByteString preStateRoot
    ) {
        // Only the owner can advance the state.
        assertThat(checkSig(sig, this.owner));

        // 1. Block number must strictly increase.
        assertThat(newBlockNumber.gt(this.blockNumber));

        // 2. Pre-state root must match current covenant state.
        assertThat(preStateRoot.equals(this.stateRoot));
        // R-192: keeps the readonly commitment LIVE. The Go-only merkle check was its
        // only reader, and an eliminated readonly field would make this fixture a
        // different contract from the one it was split out of.
        assertThat(len(this.verifyingKeyHash).eq(Bigint.of(32)));


        // 3. Not checked here: Baby Bear field multiplication (removed from this fixture; no proof is verified).

        // 4. Not checked here: Merkle commitment verification (the other removed call).
        //    The key hash is a length-checked commitment retained for this fixture, not a Merkle root.

        // 5. Batch data hash binding: verify the caller provided the correct
        //    hash256 of the state transition.
        ByteString expectedBatchHash = hash256(cat(preStateRoot, newStateRoot));
        assertThat(batchDataHash.equals(expectedBatchHash));

        // 6. Update state -- compiler auto-enforces output carries new state.
        this.stateRoot = newStateRoot;
        this.blockNumber = newBlockNumber;
    }
}
