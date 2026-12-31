from runar import (
    StatefulSmartContract, Bigint, Readonly,
    public, assert_, current_block_height, extract_sequence,
)


class IntentCurrentBlockHeight(StatefulSmartContract):
    """Exercises the current_block_height shorthand: extract_locktime(self.tx_preimage)
    plus an asserted `< 500000000` height-domain pin.

    `spend` cannot confirm before block `deadline`. The gate has two parts:
    nLockTime must be at least `deadline`, and nSequence must not be
    0xffffffff. Without the second part a transaction with final inputs could
    name any future nLockTime and still confirm at once.

    The reverse, `current_block_height() <= deadline`, does not make a spend
    expire. The value is the nLockTime the spender writes, not the chain height,
    so a late spender writes an old one. Script cannot enforce "not after".
    """

    deadline: Readonly[Bigint]
    count: Bigint

    def __init__(self, deadline: Bigint, count: Bigint):
        super().__init__(deadline, count)
        self.deadline = deadline
        self.count = count

    @public
    def spend(self):
        h = current_block_height()
        assert_(h >= self.deadline)
        assert_(extract_sequence(self.tx_preimage) != 4294967295)  # 0xffffffff
        self.count = self.count + 1
