import { StatefulSmartContract, ByteString } from 'runar-lang';

/**
 * F-0251: an `if` arm that emits three outputs. Joining them takes two
 * concatenations, whose names the compilers used to give out again after the
 * `if`; the `--ir` route and the Go source route then refused the contract.
 */
export class BranchThreeOutputs extends StatefulSmartContract {
  n: bigint;

  constructor(n: bigint) {
    super(n);
    this.n = n;
  }

  /** One state output and a data output, or two state outputs and a data output. */
  public go(c: boolean, d: ByteString) {
    if (c) {
      this.addOutput(1000n, this.n + 2n);
      this.addDataOutput(0n, d);
    } else {
      this.addOutput(2000n, this.n + 5n);
      this.addOutput(3000n, this.n + 6n);
      this.addDataOutput(1n, d);
    }
  }
}
