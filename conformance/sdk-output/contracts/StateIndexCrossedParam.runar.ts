import { StatefulSmartContract, assert } from 'runar-lang';

/**
 * F-0182: the constructor parameter NAMED `count` seeds `limit`, and the one
 * named `x` seeds the state field `count` (ctorParamIndex 1). A name match
 * seeds `count` from the wrong argument. Deployed with (99, 1), limit = 99
 * and the state tail must be count = 1.
 */
export class StateIndexCrossedParam extends StatefulSmartContract {
  readonly limit: bigint;
  count: bigint;

  constructor(count: bigint, x: bigint) {
    super(count, x);
    this.limit = count;
    this.count = x;
  }

  public inc() {
    this.count = this.count + 1n;
    assert(this.count <= this.limit);
  }
}
