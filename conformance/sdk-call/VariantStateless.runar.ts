import { SmartContract, assert, checkPreimage, checkSig, extractVersion } from 'runar-lang';
import type { PubKey, Sig, SigHashPreimage } from 'runar-lang';

/** F-0901: the version of the spending transaction, as each method of a stateless contract reads it. */
export class VariantStateless extends SmartContract {
  readonly owner: PubKey;
  readonly version: bigint;

  constructor(owner: PubKey, version: bigint) {
    super(owner, version);
    this.owner = owner;
    this.version = version;
  }

  /** @bindingVariant all */
  public compact(preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(extractVersion(preimage) === this.version + 1n);
  }

  public standard(preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(extractVersion(preimage) === this.version);
  }

  /** @bindingVariant all */
  public compactSigned(sig: Sig, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(extractVersion(preimage) === this.version + 1n);
    assert(checkSig(sig, this.owner));
  }
}
