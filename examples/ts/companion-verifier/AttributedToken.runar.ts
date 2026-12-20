import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

/**
 * AttributedToken -- a token whose immutable ATTRIBUTES are baked into the
 * code part of its locking script, so a later covenant can verify them by
 * inspecting the token's parent transaction in Bitcoin Script.
 *
 * This is the token half of the "Verified Companion Inputs" example pair
 * (see CompanionVerifier.runar.ts for the verifier half): cross-contract
 * composition where one covenant input verifies attributes of ANOTHER input
 * in the same spending transaction -- no oracle, no indexer, no coordinator.
 *
 * Design rules that make the attributes verifiable:
 *
 *  - **Attributes travel in the code part.** `attestor` and `category` are
 *    readonly and baked at deploy; every child produced by a split inherits
 *    them byte-for-byte because the children reuse the same code part.
 *    (`batchId` is NOT one: no method reads it, so it is not on-chain.)
 *  - **An attribute only exists on-chain if the contract references it.**
 *    Unreferenced readonly props are eliminated by the compiler. `revoke`
 *    references `attestor` (checkSig) and `category` (enum floor assert)
 *    precisely so both become constructorSlots a downstream verifier can
 *    extract. This is the load-bearing rule of the whole pattern.
 *  - **Amount is divisible; attribution is not.** `split` conserves `amount`
 *    across children; the attribute slots are inherited unchanged.
 *
 * NOT AUTHENTICATED ISSUANCE: the attribute slots are whatever the deployer
 * passed to the constructor. Nothing requires the attestor's signature at
 * mint, so anyone can deploy this exact template naming any public key as
 * `attestor`, with any amount and status 1. The `attestor` slot is a
 * revocation key (it authorises `revoke`), not proof that the attestor issued
 * or approved the token. A verifier that allowlist-matches it (see
 * CompanionVerifier) learns which key is encoded, nothing more; binding
 * issuance to the attestor would need a genesis check this example lacks.
 *
 * ATTRIBUTE SLOT ENCODING (fixed-layout template requirement):
 *  - `attestor` is a 33-byte pubkey push -- a fixed-width 33-byte slot.
 *  - `category` must be 1..16 to bake as a SINGLE OP_N opcode byte (0x51..0x60).
 *    0 bakes as OP_0 (indistinguishable from an unbaked placeholder); 17+ bakes
 *    as a multi-byte push, shifting every offset after the slot. That range is
 *    a DEPLOYER PRECONDITION: nothing enforces it (see the note at end of file).
 *    Fixed-width slots keep the verifier's offsets compile-time constants.
 *
 * The verifier derives those offsets mechanically from the artifact's
 * verification descriptors (`resolveSlotLayout` / `computeTemplateHash` in
 * runar-sdk) -- see the test file for the derivation.
 *
 * State model (UTXO): mutable state (owner, amount, status) rides in an
 * OP_RETURN tail; spending with the same code part = transfer/split.
 * Status: 1 = Active, 3 = Retired (consumed), 4 = Revoked (attestor recall).
 */
class AttributedToken extends StatefulSmartContract {
  /** Current holder. Mutable -- updated on transfer/split. */
  owner: PubKey;
  /** Divisible quantity. Mutable -- divided on split, conserved across children. */
  amount: bigint;
  /** Lifecycle status: 1 = Active, 3 = Retired, 4 = Revoked. Mutable. */
  status: bigint;

  /** ATTRIBUTE SLOT #1: the attestor's revocation key, as chosen by the
   *  deployer (NOT evidence that this key minted or approved the token).
   *  Readonly, baked into the code part -- the field a downstream
   *  CompanionVerifier extracts and checks against its allowlist. */
  readonly attestor: PubKey;
  /** ATTRIBUTE SLOT #2: category enum (1..16 is a deployer precondition -- see above).
   *  Readonly, baked as a single OP_N opcode byte. */
  readonly category: bigint;
  /** Batch identity -- genesis-metadata hash. Constructor metadata only: unreferenced, so eliminated (NOT on-chain). */
  readonly batchId: ByteString;

  constructor(
    owner: PubKey,
    amount: bigint,
    status: bigint,
    attestor: PubKey,
    category: bigint,
    batchId: ByteString,
  ) {
    super(owner, amount, status, attestor, category, batchId);
    this.owner = owner;
    this.amount = amount;
    this.status = status;
    this.attestor = attestor;
    this.category = category;
    this.batchId = batchId;
  }

  /** Full transfer: 1 UTXO -> 1 UTXO. Whole amount to a new owner. */
  public transfer(sig: Sig, to: PubKey, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    assert(this.status === 1n);
    assert(outputSatoshis >= 1n);

    this.addOutput(outputSatoshis, to, this.amount, this.status);
  }

  /**
   * Split: 1 UTXO -> 2 UTXOs. Recipient gets `splitAmount`, owner keeps the
   * remainder. Amount is conserved; attestor/category are inherited
   * automatically because both children reuse this same code part.
   */
  public split(sig: Sig, to: PubKey, splitAmount: bigint, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    assert(this.status === 1n);
    assert(outputSatoshis >= 1n);
    assert(splitAmount > 0n);
    assert(splitAmount < this.amount);

    this.addOutput(outputSatoshis, to, splitAmount, this.status);
    this.addOutput(outputSatoshis, this.owner, this.amount - splitAmount, this.status);
  }

  /** Retire: mark the token consumed. Active -> Retired. Amount and owner
   *  preserved as the permanent record. */
  public retire(sig: Sig, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    assert(this.status === 1n);
    assert(outputSatoshis >= 1n);

    this.addOutput(outputSatoshis, this.owner, this.amount, 3n);
  }

  /**
   * Revoke: attestor-only error correction. Active -> Revoked (status 4).
   *
   * Beyond its business meaning, this method is what forces BOTH attribute
   * slots on-chain: `checkSig(sig, this.attestor)` bakes the attestor pubkey
   * as a constructorSlot, and the `category` floor assert bakes the category
   * opcode. Attributes you can verify in Script exist only because the
   * contract itself commits to them.
   */
  public revoke(sig: Sig, outputSatoshis: bigint) {
    assert(checkSig(sig, this.attestor));
    // On-chain anchor for `category` + enum floor (0 would bake as an OP_0
    // placeholder-lookalike -- see the encoding note on the property).
    assert(this.category >= 1n);
    assert(this.status === 1n);
    assert(outputSatoshis >= 1n);

    this.addOutput(outputSatoshis, this.owner, this.amount, 4n);
  }
}

// Deployment notes: what this file does and does not enforce.
//
// - Category range. 1..16 is a deployer precondition, not a checked invariant.
//   The constructor stores any bigint, `revoke` asserts only `category >= 1`,
//   and the SDK (`resolveSlotLayout`, `RunarContract`) reports the encoding it
//   finds ('op-0' for 0, 'op-n' for 1..16, 'scriptnum-push' for 17 and up)
//   rather than refusing a value. Only 1..16 bake as the single OP_N byte that
//   CompanionVerifier's fixed offsets assume.
// - batchId. Constructor metadata only. No method reads it, so the compiler
//   eliminates it: it is not in the locking script, children do not inherit
//   it on-chain, and no verifier can read it. The committed attributes are
//   exactly the constructor slots `attestor` and `category`. To make a batch
//   identity verifiable, a method must reference it (which commits it).
