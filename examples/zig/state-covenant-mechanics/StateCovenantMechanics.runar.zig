const runar = @import("runar");

pub const StateCovenantMechanics = struct {
    pub const Contract = runar.StatefulSmartContract;

    stateRoot: runar.ByteString = "",
    blockNumber: i64 = 0,
    verifyingKeyHash: runar.Readonly(runar.ByteString),

    pub fn init(stateRoot: runar.ByteString, blockNumber: i64, verifyingKeyHash: runar.ByteString) StateCovenantMechanics {
        return .{ .stateRoot = stateRoot, .blockNumber = blockNumber, .verifyingKeyHash = verifyingKeyHash };
    }

    pub fn advanceState(
        self: *StateCovenantMechanics,
        newStateRoot: runar.ByteString,
        newBlockNumber: i64,
        batchDataHash: runar.ByteString,
        preStateRoot: runar.ByteString
    ) void {
        // Block number must strictly increase
        runar.assert(newBlockNumber > self.blockNumber);

        // Pre-state root must match current covenant state
        runar.assert(preStateRoot == self.stateRoot);

        // R-192: keeps the readonly commitment LIVE. The Go-only merkle check was its only reader, and an eliminated readonly field would make this fixture a different contract from the one it was split out of.
        runar.assert(runar.len(self.verifyingKeyHash) == 32);

        // Not checked here: Baby Bear field multiplication (removed from this fixture; no proof is verified).

        // Not checked here: Merkle commitment verification (removed; the key hash is only length-checked).

        // Batch data hash binding
        const expectedBatchHash = runar.hash256(runar.cat(preStateRoot, newStateRoot));
        runar.assert(batchDataHash == expectedBatchHash);

        // Update state
        self.stateRoot = newStateRoot;
        self.blockNumber = newBlockNumber;
    }
};
// StateCovenantMechanics is a state-continuation example and does NOT verify a proof. advanceState checks exactly four things:
// the block number strictly increases, preStateRoot equals the current stateRoot, the readonly verifyingKeyHash is 32 bytes long,
// and batchDataHash equals hash256(preStateRoot || newStateRoot). Baby Bear and Merkle proof checks are not part of this fixture;
// verifyingKeyHash is a length-checked commitment retained for it. The state continuation is compiler-injected.
