import { StatefulSmartContract } from 'runar-lang';

/**
 * An `if` whose then arm writes `a` only through private methods, while the else
 * arm writes `b`. The compilers left `a` out of the `if` node's `results`, and
 * stack lowering dropped the write: with flag > 0 the script refused the state
 * below and accepted the one with the old `a`.
 */
class HelperWriteInBranch extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  sum: bigint;

  constructor(a: bigint, b: bigint, sum: bigint) {
    super(a, b, sum);
    this.a = a;
    this.b = b;
    this.sum = sum;
  }

  private write(x: bigint): void {
    this.a = x + 1n;
  }

  private outer(x: bigint): void {
    this.write(x * 2n);
  }

  public go(x: bigint, flag: bigint) {
    if (flag > 0n) {
      this.outer(x);
    } else {
      this.b = x + 3n;
    }
    this.sum = this.a + this.b;
  }
}
