package contract

import runar "github.com/icellan/runar/packages/runar-go"

// StateCovenantMechanics — a stateful UTXO chain covenant that guards a state root.
//
// Demonstrates a state-continuation covenant: each spend advances the state by providing a new state root, a block
// number and a batch-data hash. It does NOT verify a proof. AdvanceState checks exactly five things: the owner's
// signature verifies, the block number
// strictly increases, the claimed pre-state root equals the current state root, the readonly VerifyingKeyHash is 32
// bytes long, and batchDataHash equals hash256(preStateRoot || newStateRoot).
//
// The Baby Bear field arithmetic and SHA-256 Merkle proof checks of a full FRI verifier are not part of this fixture
// (they were split out with the Go-only calls); the state continuation itself (updated stateRoot and blockNumber in the
// next output) is enforced by the compiler-injected checkPreimage and output construction.
//
// State fields (persisted across UTXO spends via OP_PUSH_TX):
//   - StateRoot: 32-byte hash representing the current state
//   - BlockNumber: monotonically increasing block counter
//
// Readonly property (baked into locking script at compile time):
//   - VerifyingKeyHash: a commitment baked into the locking script; its only use here is the 32-byte length check in
//     AdvanceState, which keeps the readonly property live (it is not a Merkle root in this fixture).
//
// Only the owner can advance the state: AdvanceState needs a signature by the owner key. The other checks do not
// show that the new state root is correct; the owner vouches for it.
//
// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, anyone who sees the spend can
// put in another state root.
type StateCovenantMechanics struct {
	runar.StatefulSmartContract
	StateRoot        runar.ByteString                // mutable state
	BlockNumber      runar.Bigint                    // mutable state
	VerifyingKeyHash runar.ByteString `runar:"readonly"` // compile-time constant
	Owner runar.PubKey `runar:"readonly"` // must sign every spend
}

// AdvanceState advances the covenant state. Runs the five checks below and updates
// state root and block number.
func (c *StateCovenantMechanics) AdvanceState(
	sig runar.Sig,
	newStateRoot runar.ByteString,
	newBlockNumber runar.Bigint,
	batchDataHash runar.ByteString,
	preStateRoot runar.ByteString,
) {
	// Only the owner can advance the state.
	runar.Assert(runar.CheckSig(sig, c.Owner))

	// 1. Block number must strictly increase
	runar.Assert(newBlockNumber > c.BlockNumber)

	// 2. Pre-state root must match current covenant state
	runar.Assert(preStateRoot == c.StateRoot)

	// R-192: keeps the readonly commitment live.
	runar.Assert(runar.Len(c.VerifyingKeyHash) == 32)

	// 3. Not checked here: Baby Bear field multiplication (removed from this fixture; no proof is verified).

	// 4. Not checked here: Merkle commitment verification (removed; the key hash is only length-checked).

	// 5. Batch data hash binding
	expectedBatchHash := runar.Hash256(runar.Cat(preStateRoot, newStateRoot))
	runar.Assert(batchDataHash == expectedBatchHash)

	// 6. Update state
	c.StateRoot = newStateRoot
	c.BlockNumber = newBlockNumber
}
