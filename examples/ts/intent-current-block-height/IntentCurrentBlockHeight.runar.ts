import { StatefulSmartContract, assert, currentBlockHeight, extractSequence } from 'runar-lang';

/**
 * IntentCurrentBlockHeight exercises the `currentBlockHeight`
 * shorthand: `extractLocktime(this.txPreimage)` plus an asserted
 * `< 500000000` height-domain pin, emitted at ANF lowering time --
 * no new ANF kind or stack codegen is needed.
 *
 * `spend` cannot confirm before block `deadline`. The gate has two parts:
 * nLockTime must be at least `deadline`, and nSequence must not be
 * 0xffffffff. Without the second part a transaction with final inputs could
 * name any future nLockTime and still confirm at once.
 *
 * The reverse, `currentBlockHeight() <= deadline`, does not make a spend
 * expire. The value is the nLockTime the spender writes, not the chain height,
 * so a late spender writes an old one. Script cannot enforce "not after".
 */
class IntentCurrentBlockHeight extends StatefulSmartContract {
  readonly deadline: bigint;
  count: bigint;

  constructor(deadline: bigint, count: bigint) {
    super(deadline, count);
    this.deadline = deadline;
    this.count = count;
  }

  public spend() {
    const h = currentBlockHeight();
    assert(h >= this.deadline);
    assert(extractSequence(this.txPreimage) !== 0xffffffffn);
    this.count = this.count + 1n;
  }
}
