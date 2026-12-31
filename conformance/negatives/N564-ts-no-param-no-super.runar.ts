// F-0776: a constructor without parameters also has to call super().
import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  constructor() { }
  public unlock(x: bigint) { assert(x === 1n); }
}
