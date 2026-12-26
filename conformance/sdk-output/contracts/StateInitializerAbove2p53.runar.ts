import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

/**
 * F-0447: bigint state initializers that a JSON number (a double) cannot hold
 * exactly, as scalars and as FixedArray leaves. An SDK that reads an
 * `initialValue` through a double deploys the rounded neighbour: 2^60 instead
 * of 2^60 + 1, -2^53 instead of -(2^53 + 1).
 *
 * The last value is -(2^63 - 1), the smallest one an 8-byte state word holds.
 */
export class StateInitializerAbove2p53 extends StatefulSmartContract {
  a: bigint = 1152921504606846977n;
  b: bigint = -9007199254740993n;
  xs: FixedArray<bigint, 2> = [9007199254740993n, -9223372036854775807n];

  constructor() {
    super();
  }

  /** Moves one unit from `a` to `b`. */
  public shift() {
    assert(this.a > 0n);
    this.a = this.a - 1n;
    this.b = this.b + 1n;
    this.xs[0] = this.a;
  }
}
