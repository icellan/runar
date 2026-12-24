import { StatefulSmartContract, assert } from 'runar-lang';

/**
 * F-0182: the constructor parameter that seeds `count` is named `c`, so a
 * name match finds nothing and a fallback to `index` (1) seeds `count` from
 * `l`. Deployed with (1, 99), the state tail must be count = 1.
 */
export class StateIndexRenamedParam extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;

  constructor(c: bigint, l: bigint) {
    super(c, l);
    this.count = c;
    this.limit = l;
  }

  public inc() {
    this.count = this.count + 1n;
    assert(this.count <= this.limit);
  }
}
