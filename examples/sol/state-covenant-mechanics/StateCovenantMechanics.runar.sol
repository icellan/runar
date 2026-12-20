pragma runar ^0.1.0;

/// @title StateCovenantMechanics
/// @notice A stateful UTXO chain covenant that guards a state root.
/// @dev Demonstrates a state-continuation covenant: each spend advances the state by providing a new state root, a block
/// number and a batch-data hash. It does NOT verify a proof. advanceState checks exactly four things: the block number
/// strictly increases, the claimed pre-state root equals the current state root, the readonly verifyingKeyHash is 32
/// bytes long, and batchDataHash equals hash256(preStateRoot || newStateRoot).
///
/// The Baby Bear field arithmetic and SHA-256 Merkle proof checks of a full FRI verifier are not part of this fixture
/// (they were split out with the Go-only calls); the state continuation itself (updated stateRoot and blockNumber in the
/// next output) is enforced by the compiler-injected checkPreimage and output construction.
///
/// State fields (persisted across UTXO spends via OP_PUSH_TX):
///   - stateRoot: 32-byte hash representing the current state
///   - blockNumber: monotonically increasing block counter
///
/// Readonly property (baked into locking script at compile time):
///   - verifyingKeyHash: a commitment baked into the locking script; its only use here is the 32-byte length check in
///     advanceState, which keeps the readonly property live (it is not a Merkle root in this fixture).
contract StateCovenantMechanics is StatefulSmartContract {
    bytes stateRoot;
    bigint blockNumber;
    bytes immutable verifyingKeyHash;

    constructor(bytes _stateRoot, bigint _blockNumber, bytes _verifyingKeyHash) {
        stateRoot = _stateRoot;
        blockNumber = _blockNumber;
        verifyingKeyHash = _verifyingKeyHash;
    }

    /// @notice Advance the covenant state. Runs the four checks below and updates
    /// state root and block number.
    /// @param newStateRoot The new 32-byte state root after execution
    /// @param newBlockNumber The new block number (must be > current)
    /// @param batchDataHash hash256 of the batch data (binding check)
    /// @param preStateRoot Claimed pre-state root (must match current state)
    function advanceState(
        bytes newStateRoot,
        bigint newBlockNumber,
        bytes batchDataHash,
        bytes preStateRoot
    ) public {
        // 1. Block number must strictly increase
        require(newBlockNumber > this.blockNumber);

        // 2. Pre-state root must match current covenant state
        require(preStateRoot == this.stateRoot);

        // R-192: keeps the readonly commitment LIVE. The Go-only merkle check was its only reader, and an eliminated readonly field would make this fixture a different contract from the one it was split out of.
        require(len(verifyingKeyHash) == 32);

        // 3. Not checked here: Baby Bear field multiplication (removed from this fixture; no proof is verified).

        // 4. Not checked here: Merkle commitment verification (the other removed call).
        //    The key hash is a length-checked commitment retained for this fixture, not a Merkle root.

        // 5. Batch data hash binding: verify the caller provided the correct
        //    hash256 of the state transition
        bytes expectedBatchHash = hash256(cat(preStateRoot, newStateRoot));
        require(batchDataHash == expectedBatchHash);

        // 6. Update state — compiler auto-enforces output carries new state
        this.stateRoot = newStateRoot;
        this.blockNumber = newBlockNumber;
    }
}
