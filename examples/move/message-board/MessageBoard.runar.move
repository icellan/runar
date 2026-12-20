// MessageBoard -- a stateful smart contract with a ByteString mutable state field.
//
// Demonstrates Runar's ByteString state management: a message that persists
// and can be updated across spending transactions on the Bitcoin SV blockchain.
//
// Because MessageBoard is declared as a `resource struct`, the compiler
// automatically injects:
//   - checkPreimage at each public function entry -- verifies the spending
//     transaction matches the sighash preimage.
//   - State continuation at the exit of each non-terminal function (post) --
//     serializes updated state into the new output script. burn is terminal and gets no continuation.
//
// Script layout (on-chain):
//   Locking: <contract logic, owner baked in> OP_RETURN <message>
//
// Only the state (message) is serialized as push data after OP_RETURN. The
// owner is readonly: baked into the contract logic, not in the state.
//
// Authorization: post has no access control -- anyone can update the
// message. burn requires the owner's signature to permanently destroy
// the contract (no continuation output).
module MessageBoard {
    use runar::types::{PubKey, Sig, ByteString};
    use runar::crypto::{check_sig};

    resource struct MessageBoard {
        message: &mut ByteString,   // mutable (stateful, persists across transactions)
        owner: PubKey,              // readonly -- baked into the locking script
    }

    // Post a new message, replacing the current one. Anyone can call.
    public fun post(contract: &mut MessageBoard, new_message: ByteString) {
        contract.message = new_message;
    }

    // Burn the contract -- terminal spend with no continuation output.
    // Only the owner can burn the contract (requires a valid signature).
    public fun burn(contract: &MessageBoard, sig: Sig) {
        assert!(check_sig(sig, contract.owner), 0);
    }
}
