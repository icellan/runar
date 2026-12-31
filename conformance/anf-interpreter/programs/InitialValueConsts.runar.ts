import { StatefulSmartContract, assert } from 'runar-lang';

/**
 * InitialValueConsts -- source for `initial-value-consts.anf.json` (F-0290).
 *
 * Readonly properties with a compile-time value are not in the contract state
 * and not in the constructor, so an interpreter reads them from the ANF's
 * `initialValue`. The compilers write an integer past 2^53 - 1 there as the
 * string "<n>n". An interpreter that keeps that string handles an operator
 * between two such properties as one on ByteStrings: `+` joins the two texts,
 * and `>` or `&` is refused.
 *
 * `go` uses the constants with each other, so both operands are quoted.
 */
class InitialValueConsts extends StatefulSmartContract {
  readonly k: bigint = 9007199254740993n;
  readonly m: bigint = 9007199254740995n;
  readonly n: bigint = -9007199254740997n;
  copied: bigint = 0n;
  sum: bigint = 0n;
  negated: bigint = 0n;
  and: bigint = 0n;
  xor: bigint = 0n;
  shifted: bigint = 0n;
  larger: bigint = 0n;

  constructor() {
    super();
  }

  public go(x: bigint) {
    assert(this.k > this.n);
    this.copied = this.k;
    this.sum = this.k + this.n;
    this.negated = -this.n;
    this.and = this.k & this.m;
    this.xor = this.k ^ this.m;
    this.shifted = this.m << 1n;
    if (this.m > this.k) {
      this.larger = this.m + x;
    }
  }
}
