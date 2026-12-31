// `this` is the contract, not an array. `this[0]` split the empty `this`
// placeholder, so the method could never be spent.
import { SmartContract, assert } from 'runar-lang';

export class IndexThis extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public go(x: bigint) {
    assert(this[0]);
    assert(x === this.a);
  }
}
