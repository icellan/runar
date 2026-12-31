import { SmartContract, assert, cat, checkMultiSig, checkPreimage, checkSig } from 'runar-lang';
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
    // @ts-expect-error tsc wants a SigHashPreimage; Rúnar takes any ByteString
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

  /** @sighash SINGLE|ANYONECANPAY|FORKID */
  public singled(x: bigint, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(x === this.limit);
    assert(this.owner !== '00');
  }

  /** @bindingVariant all */
  public compact(x: bigint, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(x === this.limit);
    assert(this.owner !== '00');
  }

  // The signature covers the whole script, the preimage only the part from its check on.
  public signedBefore(sig: Sig, preimage: SigHashPreimage) {
    const signed: boolean = checkSig(sig, this.owner);
    assert(checkPreimage(preimage));
    assert(signed || this.limit === 5n);
  }

  private plusLimit(limit: bigint): bigint {
    return this.limit + limit;
  }

  // On chain the parameter and the property of the same name are two values.
  public sum(limit: bigint, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(this.limit + limit === 12n);
    assert(this.plusLimit(limit) === 12n);
  }

  // As checkedTwice, but the second preimage is no argument. Must stay the last
  // method: generate.ts takes its separators from the end of the list.
  public checkedAndAssembled(preimage: SigHashPreimage, head: ByteString, tail: ByteString) {
    assert(checkPreimage(preimage));
    assert(this.limit === 5n);
    // @ts-expect-error tsc wants a SigHashPreimage; Rúnar takes any ByteString
    assert(checkPreimage(cat(head, tail)));
    assert(this.owner !== '00');
  }
}
