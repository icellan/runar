pragma runar ^0.1.0;

/// @title IntentCurrentBlockHeight
/// @notice Exercises the `currentBlockHeight` shorthand: `extractLocktime(this.txPreimage)`
/// plus an asserted `< 500000000` height-domain pin.
///
/// `spend` cannot confirm before block `deadline`. The gate has two parts:
/// nLockTime must be at least `deadline`, and nSequence must not be
/// 0xffffffff. Without the second part a transaction with final inputs could
/// name any future nLockTime and still confirm at once.
///
/// The reverse, `currentBlockHeight() <= deadline`, does not make a spend
/// expire. The value is the nLockTime the spender writes, not the chain height,
/// so a late spender writes an old one. Script cannot enforce "not after".
contract IntentCurrentBlockHeight is StatefulSmartContract {
    bigint immutable deadline;
    bigint count;

    constructor(bigint _deadline, bigint _count) {
        deadline = _deadline;
        count = _count;
    }

    function spend() public {
        bigint h = currentBlockHeight();
        require(h >= this.deadline);
        require(extractSequence(this.txPreimage) != 4294967295); // 0xffffffff
        this.count = this.count + 1;
    }
}
