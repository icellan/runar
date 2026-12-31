"""StateCovenantMechanics -- A stateful UTXO chain covenant that guards a state root.

Demonstrates a state-continuation covenant: each spend advances the state by providing a new state root, a block
number and a batch-data hash. It does NOT verify a proof. advance_state checks exactly five things: the owner's
signature verifies, the block number
strictly increases, the claimed pre-state root equals the current state root, the readonly verifying_key_hash is 32
bytes long, and batch_data_hash equals hash256(pre_state_root || new_state_root).

The Baby Bear field arithmetic and SHA-256 Merkle proof checks of a full FRI verifier are not part of this fixture
(they were split out with the Go-only calls); the state continuation itself (updated stateRoot and blockNumber in the
next output) is enforced by the compiler-injected checkPreimage and output construction.

State fields (persisted across UTXO spends via OP_PUSH_TX):
  - state_root: 32-byte hash representing the current state
  - block_number: monotonically increasing block counter

Readonly property (baked into locking script at compile time):
  - verifying_key_hash: a commitment baked into the locking script; its only use here is the 32-byte length check in
    advance_state, which keeps the readonly property live (it is not a Merkle root in this fixture).

Only the owner can advance the state: advance_state needs a signature by the owner key. The other checks do
not show that the new state root is correct; the owner vouches for it.

THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, anyone who sees the spend can
put in another state root.
"""

from runar import (
    StatefulSmartContract, PubKey, Sig, check_sig, Bigint, ByteString, Readonly,
    public, assert_, len_, hash256, cat
)


class StateCovenantMechanics(StatefulSmartContract):
    """A stateful UTXO chain covenant that guards a state root."""

    state_root: ByteString
    block_number: Bigint
    verifying_key_hash: Readonly[ByteString]
    owner: Readonly[PubKey]

    def __init__(self, state_root: ByteString, block_number: Bigint,
                 verifying_key_hash: ByteString, owner: PubKey):
        super().__init__(state_root, block_number, verifying_key_hash, owner)
        self.state_root = state_root
        self.block_number = block_number
        self.verifying_key_hash = verifying_key_hash
        self.owner = owner

    @public
    def advance_state(
        self,
        sig: Sig,
        new_state_root: ByteString,
        new_block_number: Bigint,
        batch_data_hash: ByteString,
        pre_state_root: ByteString
    ):
        """Advance the covenant state. Runs the five checks below and updates state
        root and block number."""
        # Only the owner can advance the state.
        assert_(check_sig(sig, self.owner))

        # 1. Block number must strictly increase
        assert_(new_block_number > self.block_number)

        # 2. Pre-state root must match current covenant state
        assert_(pre_state_root == self.state_root)
        # R-192: keeps the readonly commitment LIVE. The Go-only merkle check was its
        # only reader, and an eliminated readonly field would make this fixture a
        # different contract from the one it was split out of.
        assert_(len_(self.verifying_key_hash) == 32)


        # 3. Not checked here: Baby Bear field multiplication (removed from this fixture; no proof is verified).

        # 4. Not checked here: Merkle commitment verification (the other removed call).
        #    The key hash is a length-checked commitment retained for this fixture, not a Merkle root.

        # 5. Batch data hash binding: verify the caller provided the correct
        #    hash256 of the state transition
        expected_batch_hash = hash256(cat(pre_state_root, new_state_root))
        assert_(batch_data_hash == expected_batch_hash)

        # 6. Update state -- compiler auto-enforces output carries new state
        self.state_root = new_state_root
        self.block_number = new_block_number
