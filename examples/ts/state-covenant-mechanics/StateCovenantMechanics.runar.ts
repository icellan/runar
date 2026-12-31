import {
  StatefulSmartContract, assert, checkSig, len, hash256, cat,
} from 'runar-lang';
import type { ByteString, PubKey, Sig } from 'runar-lang';

/**
 * StateCovenantMechanics — A stateful UTXO chain covenant that guards a state root.
 *
 * Demonstrates a state-continuation covenant: each spend advances the state by providing a new state root, a block
 * number and a batch-data hash. It does NOT verify a proof. advanceState checks exactly five things: the owner's
 * signature verifies, the block number
 * strictly increases, the claimed pre-state root equals the current state root, the readonly verifyingKeyHash is 32
 * bytes long, and batchDataHash equals hash256(preStateRoot || newStateRoot).
 *
 * The Baby Bear field arithmetic and SHA-256 Merkle proof checks of a full FRI verifier are not part of this fixture
 * (they were split out with the Go-only calls); the state continuation itself (updated stateRoot and blockNumber in the
 * next output) is enforced by the compiler-injected checkPreimage and output construction.
 *
 * State fields (persisted across UTXO spends via OP_PUSH_TX):
 * - stateRoot: 32-byte hash representing the current state
 * - blockNumber: monotonically increasing block counter
 *
 * Readonly property (baked into locking script at compile time):
 * - verifyingKeyHash: a commitment baked into the locking script; its only use here is the 32-byte length check in
 *   advanceState, which keeps the readonly property live (it is not a Merkle root in this fixture).
 *
 * Only the owner can advance the state: advanceState needs a signature by the owner key. The other checks do not
 * show that the new state root is correct; the owner vouches for it.
 *
 * THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, anyone who sees the spend can
 * put in another state root.
 */
class StateCovenantMechanics extends StatefulSmartContract {
  stateRoot: ByteString;
  blockNumber: bigint;
  readonly verifyingKeyHash: ByteString;
  /** The key that must sign every spend. */
  readonly owner: PubKey;

  constructor(stateRoot: ByteString, blockNumber: bigint, verifyingKeyHash: ByteString, owner: PubKey) {
    super(stateRoot, blockNumber, verifyingKeyHash, owner);
    this.stateRoot = stateRoot;
    this.blockNumber = blockNumber;
    this.verifyingKeyHash = verifyingKeyHash;
    this.owner = owner;
  }

  /**
   * Advance the covenant state. Runs the five checks below and updates state root
   * and block number.
   *
   * @param sig - The owner's signature over the spending transaction (ALL|FORKID)
   * @param newStateRoot - The new 32-byte state root after execution
   * @param newBlockNumber - The new block number (must be > current)
   * @param batchDataHash - hash256 of the batch data (binding check)
   * @param preStateRoot - Claimed pre-state root (must match current state)
   */
  public advanceState(
    sig: Sig,
    newStateRoot: ByteString,
    newBlockNumber: bigint,
    batchDataHash: ByteString,
    preStateRoot: ByteString
  ) {
    // Only the owner can advance the state.
    assert(checkSig(sig, this.owner));

    // 1. Block number must strictly increase
    assert(newBlockNumber > this.blockNumber);

    // 2. Pre-state root must match current covenant state
    assert(preStateRoot === this.stateRoot);

    // R-192: keeps the readonly commitment LIVE. The Go-only merkle check was
    // the only reader of it, and an eliminated readonly field would make this
    // fixture a different contract from the one it was split out of.
    assert(len(this.verifyingKeyHash) === 32n);

    // 3. Not checked here: Baby Bear field multiplication (removed from this fixture, so no proof is verified).
    //    The checks that run are the owner's signature, 1, 2, the key-length check above, and 5.
    //    Steps 3 and 4 are kept only so the numbering matches the full covenant.
    //    A proof-verifying covenant must add those checks; this fixture does not.

    // 4. Not checked here: Merkle commitment verification (the other removed call).
    //    The key hash is a length-checked commitment retained for this fixture, not a Merkle root.
    //    No polynomial or Merkle commitments are verified.
    //    A proof-verifying covenant must add those checks; this fixture does not.

    // 5. Batch data hash binding: verify the caller provided the correct
    //    hash256 of the state transition. In the full covenant this binds
    //    the STARK proof to the OP_RETURN data via native OP_HASH256.
    const expectedBatchHash = hash256(cat(preStateRoot, newStateRoot));
    assert(batchDataHash === expectedBatchHash);

    // 6. Update state — compiler auto-enforces output carries new state
    this.stateRoot = newStateRoot;
    this.blockNumber = newBlockNumber;
  }
}
