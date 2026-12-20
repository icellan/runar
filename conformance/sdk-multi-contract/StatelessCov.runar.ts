import { SmartContract, assert, checkPreimage } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';

// Stateless covenant: the preimage is a USER-VISIBLE param.
class StatelessCov extends SmartContract {
  readonly tag: bigint;

  constructor(tag: bigint) {
    super(tag);
    this.tag = tag;
  }

  public spend(x: bigint, txPreimage: SigHashPreimage): void {
    assert(checkPreimage(txPreimage));
    assert(x === this.tag);
  }
}
