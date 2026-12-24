// Three-party escrow contract for marketplace payment protection.
//
// Holds funds in a UTXO until two parties jointly authorize a spend.
// The buyer deposits funds by sending to this contract's locking script.
// Two spending paths allow funds to move depending on the transaction outcome:
//
//   - release — seller + arbiter both sign to authorize a spend intended for the seller
//     (e.g., goods delivered successfully); the contract does not enforce the seller as payee.
//   - refund  — buyer + arbiter both sign to authorize a spend intended for the buyer
//     (e.g., dispute resolved in buyer's favor); the contract does not enforce the buyer as payee.
//
// The arbiter serves as the trust anchor: with three DISTINCT, independently controlled keys no single party can spend alone.
// The constructor does not check that buyer, seller and arbiter differ; if one party controls two roles' keys the dual-sig no longer holds.
// Verify distinctness and independent control of the three keys when deploying; nothing in the script or the compiler checks it.
//
// Script layout:
//   Unlocking: <methodIndex> <sig1> <sig2>
//   Locking:   OP_IF <seller checkSig> <arbiter checkSig>
//              OP_ELSE <buyer checkSig> <arbiter checkSig> OP_ENDIF
module Escrow {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    struct Escrow {
        // Buyer's compressed public key (33 bytes).
        buyer: PubKey,
        // Seller's compressed public key (33 bytes).
        seller: PubKey,
        // Arbiter's compressed public key (33 bytes).
        arbiter: PubKey,
    }

    // Authorize a spend intended for the seller (payee not enforced by the contract).
    // Requires both signatures; the signers build and verify the payout transaction.
    public fun release(contract: &Escrow, seller_sig: Sig, arbiter_sig: Sig) {
        assert!(check_sig(seller_sig, contract.seller), 0);
        assert!(check_sig(arbiter_sig, contract.arbiter), 0);
    }

    // Authorize a spend intended for the buyer (payee not enforced by the contract).
    // Requires both signatures; the signers build and verify the payout transaction.
    public fun refund(contract: &Escrow, buyer_sig: Sig, arbiter_sig: Sig) {
        assert!(check_sig(buyer_sig, contract.buyer), 0);
        assert!(check_sig(arbiter_sig, contract.arbiter), 0);
    }
}
