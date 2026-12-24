// IntentCurrentBlockHeight -- exercises the `currentBlockHeight`
// shorthand: `extractLocktime(self.tx_preimage)` plus an asserted
// `< 500000000` height-domain pin.
module IntentCurrentBlockHeight {

    resource struct IntentCurrentBlockHeight {
        deadline: bigint,
        count: &mut bigint,
    }

    public fun spend(contract: &mut IntentCurrentBlockHeight) {
        let h: bigint = currentBlockHeight();
        assert!(h <= contract.deadline, 0);
        contract.count = contract.count + 1;
    }
}
