import { StatefulSmartContract, assert } from 'runar-lang';

/**
 * A public parameter named like the mutable property and never reassigned, so
 * the ANF keeps its source name: `load_param count` and `load_prop count` are
 * two values, before and after `update_prop count`.
 */
class ParamNamedLikeState extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  private plus(x: bigint): bigint {
    return this.count + x;
  }

  public add(count: bigint) {
    assert(count > 0n);
    this.count = this.count + count;
    this.count = this.plus(count) * 10n + count;
  }
}
