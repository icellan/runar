require 'runar'

class Escrow < Runar::SmartContract
  prop :buyer, PubKey
  prop :seller, PubKey
  prop :arbiter, PubKey

  def initialize(buyer, seller, arbiter)
    super(buyer, seller, arbiter)
    @buyer = buyer
    @seller = seller
    @arbiter = arbiter
  end

  runar_public seller_sig: Sig, arbiter_sig: Sig
  def release(seller_sig, arbiter_sig)
    assert check_sig(seller_sig, @seller)
    assert check_sig(arbiter_sig, @arbiter)
  end

  runar_public buyer_sig: Sig, arbiter_sig: Sig
  def refund(buyer_sig, arbiter_sig)
    assert check_sig(buyer_sig, @buyer)
    assert check_sig(arbiter_sig, @arbiter)
  end
end
# release authorizes a spend intended for the seller and refund one intended for the buyer; each only checks two signatures.
# There is no output, amount or recipient predicate: the contract does not enforce the seller as payee, and the contract does not enforce the buyer as payee; the signers build and verify the payout transaction.
# The arbiter is the trust anchor: with three DISTINCT, independently controlled keys no single party can spend alone.
# The constructor does not check that buyer, seller and arbiter differ; if one party controls two roles' keys the dual-sig no longer holds.
# Verify distinctness and independent control of the three keys when deploying; nothing in the script or the compiler checks it.
