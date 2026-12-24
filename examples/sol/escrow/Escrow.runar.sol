pragma runar ^0.1.0;

/// @title Escrow
/// @notice Three-party escrow contract for marketplace payment protection.
/// @dev Holds funds in a UTXO until two parties jointly authorize a spend.
/// The buyer deposits funds by sending to this contract's locking script.
/// Two spending paths allow funds to move depending on the transaction outcome:
///
///   - release — seller + arbiter both sign to authorize a spend intended for the seller
///     (e.g., goods delivered successfully); the contract does not enforce the seller as payee.
///   - refund  — buyer + arbiter both sign to authorize a spend intended for the buyer
///     (e.g., dispute resolved in buyer's favor); the contract does not enforce the buyer as payee.
///
/// The arbiter serves as the trust anchor: with three DISTINCT, independently controlled keys no single party can spend alone.
/// The constructor does not check that buyer, seller and arbiter differ; if one party controls two roles' keys the dual-sig no longer holds.
/// Verify distinctness and independent control of the three keys when deploying; nothing in the script or the compiler checks it.
///
/// Script layout:
///   Unlocking: <methodIndex> <sig1> <sig2>
///   Locking:   OP_IF <seller checkSig> <arbiter checkSig>
///              OP_ELSE <buyer checkSig> <arbiter checkSig> OP_ENDIF
contract Escrow is SmartContract {
    /// @notice Buyer's compressed public key (33 bytes).
    PubKey immutable buyer;
    /// @notice Seller's compressed public key (33 bytes).
    PubKey immutable seller;
    /// @notice Arbiter's compressed public key (33 bytes).
    PubKey immutable arbiter;

    /// @param _buyer   Buyer's compressed public key (33 bytes)
    /// @param _seller  Seller's compressed public key (33 bytes)
    /// @param _arbiter Arbiter's compressed public key (33 bytes)
    constructor(PubKey _buyer, PubKey _seller, PubKey _arbiter) {
        buyer = _buyer;
        seller = _seller;
        arbiter = _arbiter;
    }

    /// @notice Authorize a spend intended for the seller; the contract does not enforce the payee, the signers build and verify the payout transaction.
    /// @param sellerSig Seller's signature
    /// @param arbiterSig Arbiter's signature
    function release(Sig sellerSig, Sig arbiterSig) public {
        require(checkSig(sellerSig, this.seller));
        require(checkSig(arbiterSig, this.arbiter));
    }

    /// @notice Authorize a spend intended for the buyer; the contract does not enforce the payee, the signers build and verify the payout transaction.
    /// @param buyerSig Buyer's signature
    /// @param arbiterSig Arbiter's signature
    function refund(Sig buyerSig, Sig arbiterSig) public {
        require(checkSig(buyerSig, this.buyer));
        require(checkSig(arbiterSig, this.arbiter));
    }
}
