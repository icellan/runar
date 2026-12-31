import { SmartContract, assert, cat, checkMultiSig, checkPreimage } from 'runar-lang';
import type { ByteString, PubKey, Sig, SigHashPreimage } from 'runar-lang';

/** Stateless methods for the on-chain mode of the SDK interpreters: each has its own OP_CODESEPARATOR. */
export class OnChainStateless extends SmartContract {
  readonly owner: PubKey;
  readonly limit: bigint;

  constructor(owner: PubKey, limit: bigint) {
    super(owner, limit);
    this.owner = owner;
    this.limit = limit;
  }

  public first(x: bigint, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(x === this.limit);
    assert(this.owner !== '00');
  }

  public second(x: bigint, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(x > this.limit);
    assert(this.owner !== '00');
  }

  // No argument is the preimage, so the interpreters cannot compare its script.
  public assembled(head: ByteString, tail: ByteString) {
    assert(checkPreimage(cat(head, tail)));
    assert(this.limit === 5n);
  }

  public signedTwice(sig1: Sig, sig2: Sig, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(this.limit === 5n);
    assert(checkMultiSig([sig1, sig2], [this.owner, this.owner]));
  }

  // The note is not checked, so it may be a copy of the preimage.
  public labelled(note: ByteString, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(this.limit === 5n);
    assert(note !== '00');
  }

  // No transaction satisfies both checks: each covers another part of the script.
  public checkedTwice(preimage: SigHashPreimage, again: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(this.limit === 5n);
    assert(checkPreimage(again));
    assert(this.owner !== '00');
  }

  private checkIt(given: SigHashPreimage) {
    const renamed: SigHashPreimage = given;
    assert(checkPreimage(renamed));
  }

  // The checked value is the argument, under other names.
  public viaHelper(x: bigint, preimage: SigHashPreimage) {
    this.checkIt(preimage);
    assert(x === this.limit);
    assert(this.owner !== '00');
  }

  // As checkedTwice, but the second preimage is no argument. Must stay the last
  // method: generate.ts takes its separators from the end of the list.
  public checkedAndAssembled(preimage: SigHashPreimage, head: ByteString, tail: ByteString) {
    assert(checkPreimage(preimage));
    assert(this.limit === 5n);
    assert(checkPreimage(cat(head, tail)));
    assert(this.owner !== '00');
  }
}
