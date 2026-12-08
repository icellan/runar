// F-0260: `let fee: bigint;` with a real type and no initializer. Go, Python,
// Ruby and Java used to default the local to 0, so `assert(paid >= fee)`
// compiled to `paid >= 0` (00a2690000a0) and any non-negative payment
// passed. spec/grammar.md requires `= Expression`; every tier must refuse
// ("Variable 'fee' must have an initializer").
import { SmartContract, assert } from 'runar-lang';

class LocalNoInit extends SmartContract {
  readonly t: bigint;

  constructor(t: bigint) {
    super(t);
    this.t = t;
  }

  public verify(paid: bigint): void {
    let fee: bigint;
    assert(paid >= fee);
    assert(paid > this.t);
  }
}
