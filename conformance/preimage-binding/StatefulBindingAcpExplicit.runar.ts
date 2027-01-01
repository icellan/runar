// F-0950: the explicit-addOutput counter of StatefulBindingExplicit.runar.ts
// under ALL|ANYONECANPAY|FORKID, so its blob carries flag 0xC1. A mutate-only
// method with the same directive carries 0xC3 instead (D25).
import { StatefulSmartContract, assert } from 'runar-lang';

export class StatefulBindingAcpExplicit extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  /** @sighash ALL|ANYONECANPAY|FORKID */
  public bump(amount: bigint) {
    assert(this.count >= 0n);
    this.addOutput(amount, this.count + 1n);
  }
}
