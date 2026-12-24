from runar import SmartContract, PubKey, Sig, public, assert_, check_sig


class Escrow(SmartContract):
    """Three-party escrow contract for marketplace payment protection.

    Holds funds in a UTXO until two parties jointly authorize a spend. The buyer
    deposits funds by sending to this contract's locking script. Two spending
    paths allow funds to move depending on the transaction outcome:

    - release -- seller + arbiter both sign to authorize a spend intended for the seller
      (e.g., goods delivered successfully); the contract does not enforce the seller as payee.
    - refund  -- buyer + arbiter both sign to authorize a spend intended for the buyer
      (e.g., dispute resolved in buyer's favor); the contract does not enforce the buyer as payee.

    The arbiter serves as the trust anchor: with three DISTINCT, independently controlled keys no single party can spend alone.
    The constructor does not check that buyer, seller and arbiter differ; if one party controls two roles' keys the dual-sig no longer holds.
    Verify distinctness and independent control of the three keys when deploying; nothing in the script or the compiler checks it.

    Script layout::

        Unlocking: <methodIndex> <sig1> <sig2>
        Locking:   OP_IF <seller checkSig> <arbiter checkSig>
                   OP_ELSE <buyer checkSig> <arbiter checkSig> OP_ENDIF

    Args:
        buyer:   Buyer's compressed public key (33 bytes).
        seller:  Seller's compressed public key (33 bytes).
        arbiter: Arbiter's compressed public key (33 bytes).
    """

    buyer: PubKey
    seller: PubKey
    arbiter: PubKey

    def __init__(self, buyer: PubKey, seller: PubKey, arbiter: PubKey):
        super().__init__(buyer, seller, arbiter)
        self.buyer = buyer
        self.seller = seller
        self.arbiter = arbiter

    @public
    def release(self, seller_sig: Sig, arbiter_sig: Sig):
        """Authorize a spend intended for the seller (payee not enforced by the contract).

        Requires both signatures; the signers build and verify the payout transaction.

        Args:
            seller_sig: Seller's signature.
            arbiter_sig: Arbiter's signature.
        """
        assert_(check_sig(seller_sig, self.seller))
        assert_(check_sig(arbiter_sig, self.arbiter))

    @public
    def refund(self, buyer_sig: Sig, arbiter_sig: Sig):
        """Authorize a spend intended for the buyer (payee not enforced by the contract).

        Requires both signatures; the signers build and verify the payout transaction.

        Args:
            buyer_sig: Buyer's signature.
            arbiter_sig: Arbiter's signature.
        """
        assert_(check_sig(buyer_sig, self.buyer))
        assert_(check_sig(arbiter_sig, self.arbiter))
