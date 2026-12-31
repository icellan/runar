// IntentCurrentBlockHeight -- exercises the `currentBlockHeight`
// shorthand: `extractLocktime(self.tx_preimage)` plus an asserted
// `< 500000000` height-domain pin.
//
// `spend` cannot confirm before block `deadline`. The gate has two parts:
// nLockTime must be at least `deadline`, and nSequence must not be
// 0xffffffff. Without the second part a transaction with final inputs could
// name any future nLockTime and still confirm at once.
//
// The reverse, `currentBlockHeight() <= deadline`, does not make a spend
// expire. The value is the nLockTime the spender writes, not the chain height,
// so a late spender writes an old one. Script cannot enforce "not after".
module IntentCurrentBlockHeight {

    resource struct IntentCurrentBlockHeight {
        deadline: bigint,
        count: &mut bigint,
    }

    public fun spend(contract: &mut IntentCurrentBlockHeight) {
        let h: bigint = currentBlockHeight();
        assert!(h >= contract.deadline, 0);
        assert!(extract_sequence(contract.tx_preimage) != 4294967295, 0); // 0xffffffff
        contract.count = contract.count + 1;
    }
}
