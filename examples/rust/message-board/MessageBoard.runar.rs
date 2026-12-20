use runar::prelude::*;

/// MessageBoard -- a stateful smart contract with a ByteString mutable state field.
///
/// Demonstrates Runar's ByteString state management: a message that persists
/// and can be updated across spending transactions on the Bitcoin SV blockchain.
///
/// Because this struct uses `#[runar::contract]`, the compiler automatically
/// injects:
///   - `checkPreimage` at each public method entry -- verifies the spending
///     transaction matches the sighash preimage.
///   - State continuation at the exit of each non-terminal method (`post`) --
///     serializes updated state into the new output script. `burn` is terminal and gets no continuation.
///
/// **Script layout (on-chain):**
/// ```text
/// Locking: <contract logic, owner baked in> OP_RETURN <message>
/// ```
/// Only the state (`message`) is serialized as push data after `OP_RETURN`. The
/// `owner` is readonly: baked into the contract logic, not in the state.
///
/// **Authorization:** `post` has no access control -- anyone can update the
/// message. `burn` requires the owner's signature to permanently destroy
/// the contract (no continuation output).
#[runar::contract]
pub struct MessageBoard {
    /// The current message. Mutable -- updated via `post`.
    pub message: ByteString,
    /// The contract owner's public key. Readonly -- baked into the locking script.
    #[readonly]
    pub owner: PubKey,
}

impl MessageBoard {
    /// Post a new message, replacing the current one. Anyone can call.
    pub fn post(&mut self, new_message: ByteString) {
        self.message = new_message;
    }

    /// Burn the contract -- terminal spend with no continuation output.
    /// Only the owner can burn the contract (requires a valid signature).
    pub fn burn(&self, sig: &Sig) {
        assert!(check_sig(sig, &self.owner));
    }
}
