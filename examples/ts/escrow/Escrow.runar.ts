import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';

/**
 * Three-party escrow contract for marketplace payment protection.
 *
 * Holds funds in a UTXO until two parties jointly authorize a spend. The buyer
 * deposits funds by sending to this contract's locking script. Two spending
 * paths allow funds to move depending on the transaction outcome:
 *
 * - {@link release} — seller + arbiter both sign to authorize a spend intended for the seller
 *   (e.g., goods delivered successfully); the contract does not enforce the seller as payee.
 * - {@link refund}  — buyer + arbiter both sign to authorize a spend intended for the buyer
 *   (e.g., dispute resolved in buyer's favor); the contract does not enforce the buyer as payee.
 *
 * The arbiter serves as the trust anchor: with three DISTINCT, independently controlled keys no single party can spend alone.
 * The constructor does not check that buyer, seller and arbiter differ; if one party controls two roles' keys the dual-sig no longer holds.
 * Verify distinctness and independent control of the three keys when deploying; nothing in the script or the compiler checks it.
 *
 * Script layout:
 *   Unlocking: <methodIndex> <sig1> <sig2>
 *   Locking:   OP_IF <seller checkSig> <arbiter checkSig>
 *              OP_ELSE <buyer checkSig> <arbiter checkSig> OP_ENDIF
 *
 * This is a stateless contract (`SmartContract`). The three public keys are
 * `readonly` constructor parameters baked into the locking script at deploy time.
 *
 * @param buyer   — buyer's compressed public key (33 bytes)
 * @param seller  — seller's compressed public key (33 bytes)
 * @param arbiter — arbiter's compressed public key (33 bytes)
 */
class Escrow extends SmartContract {
  readonly buyer: PubKey;
  readonly seller: PubKey;
  readonly arbiter: PubKey;

  constructor(buyer: PubKey, seller: PubKey, arbiter: PubKey) {
    super(buyer, seller, arbiter);
    this.buyer = buyer;
    this.seller = seller;
    this.arbiter = arbiter;
  }

  /**
   * Authorize a spend intended for the seller (payee not enforced by the contract).
   * Requires both signatures; the signers build and verify the payout transaction.
   */
  public release(sellerSig: Sig, arbiterSig: Sig) {
    assert(checkSig(sellerSig, this.seller));
    assert(checkSig(arbiterSig, this.arbiter));
  }

  /**
   * Authorize a spend intended for the buyer (payee not enforced by the contract).
   * Requires both signatures; the signers build and verify the payout transaction.
   */
  public refund(buyerSig: Sig, arbiterSig: Sig) {
    assert(checkSig(buyerSig, this.buyer));
    assert(checkSig(arbiterSig, this.arbiter));
  }
}
