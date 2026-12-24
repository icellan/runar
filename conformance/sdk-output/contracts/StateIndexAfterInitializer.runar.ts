import { StatefulSmartContract, assert } from 'runar-lang';

/**
 * F-0182: an initialized property (`fee`) declared before a constructor-seeded
 * mutable field (`count`). `stateFields[].index` of `count` is 1 (a
 * declaration position that counts `fee`), but the argument that seeds it is
 * constructor argument 0 (`ctorParamIndex`). Deployed with (1, 99), the state
 * tail must be count = 1; an SDK reading constructorArgs[index] deploys 99.
 */
export class StateIndexAfterInitializer extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;

  constructor(count: bigint, limit: bigint) {
    super(count, limit);
    this.count = count;
    this.limit = limit;
  }

  public inc() {
    this.count = this.count + 1n;
    assert(this.count <= this.limit);
  }
}
