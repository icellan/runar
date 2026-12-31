const runar = @import("runar");

// Only the owner can advance the state: advanceState needs a signature by the owner key. The proof elements and
// the Merkle path are not tied to the new state root, so they do not show that the root is correct; the owner
// vouches for it.
//
// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, anyone who sees the spend can
// put in another state root.
pub const StateCovenant = struct {
    pub const Contract = runar.StatefulSmartContract;

    stateRoot: runar.ByteString = "",
    blockNumber: i64 = 0,
    verifyingKeyHash: runar.Readonly(runar.ByteString),
    owner: runar.Readonly(runar.PubKey),

    pub fn init(stateRoot: runar.ByteString, blockNumber: i64, verifyingKeyHash: runar.ByteString, owner: runar.PubKey) StateCovenant {
        return .{ .stateRoot = stateRoot, .blockNumber = blockNumber, .verifyingKeyHash = verifyingKeyHash, .owner = owner };
    }

    pub fn advanceState(
        self: *StateCovenant,
        sig: runar.Sig,
        newStateRoot: runar.ByteString,
        newBlockNumber: i64,
        batchDataHash: runar.ByteString,
        preStateRoot: runar.ByteString,
        proofFieldA: i64,
        proofFieldB: i64,
        proofFieldC: i64,
        merkleLeaf: runar.ByteString,
        merkleProof: runar.ByteString,
        merkleIndex: i64,
    ) void {
        // Only the owner can advance the state.
        runar.assert(runar.checkSig(sig, self.owner));

        // Block number must strictly increase
        runar.assert(newBlockNumber > self.blockNumber);

        // Pre-state root must match current covenant state
        runar.assert(runar.bytesEq(preStateRoot, self.stateRoot));

        // Verify Baby Bear field multiplication (simplified proof check)
        runar.assert(runar.bbFieldMul(proofFieldA, proofFieldB) == proofFieldC);

        // Verify Merkle commitment
        const computedRoot = runar.merkleRootSha256(merkleLeaf, merkleProof, merkleIndex, 4);
        runar.assert(runar.bytesEq(computedRoot, self.verifyingKeyHash));

        // Batch data hash binding
        const expectedBatchHash = runar.hash256(runar.cat(preStateRoot, newStateRoot));
        runar.assert(runar.bytesEq(batchDataHash, expectedBatchHash));

        // Update state
        self.stateRoot = newStateRoot;
        self.blockNumber = newBlockNumber;
    }
};
