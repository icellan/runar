// F-0776: super() is not the first statement of the constructor.
import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  readonly y: bigint;
  constructor(y: bigint) { this.y = y; super(y); }
  public unlock(x: bigint) { assert(x === this.y); }
}
