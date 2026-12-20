from runar import (
    StatefulSmartContract, Bigint, Readonly,
    public, assert_, current_block_height,
)


class IntentCurrentBlockHeight(StatefulSmartContract):
    """Exercises the current_block_height shorthand: extract_locktime(self.tx_preimage)
    plus an asserted `< 500000000` height-domain pin."""

    deadline: Readonly[Bigint]
    count: Bigint

    def __init__(self, deadline: Bigint, count: Bigint):
        super().__init__(deadline, count)
        self.deadline = deadline
        self.count = count

    @public
    def spend(self):
        h = current_block_height()
        assert_(h <= self.deadline)
        self.count = self.count + 1
