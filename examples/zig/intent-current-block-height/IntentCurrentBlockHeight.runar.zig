const runar = @import("runar");

// IntentCurrentBlockHeight -- a block-height gate on the spending transaction.
//
// `spend` cannot confirm before block `deadline`. The gate has two parts:
// nLockTime must be at least `deadline`, and nSequence must not be
// 0xffffffff. Without the second part a transaction with final inputs could
// name any future nLockTime and still confirm at once.
//
// The reverse, `currentBlockHeight() <= deadline`, does not make a spend
// expire. The value is the nLockTime the spender writes, not the chain height,
// so a late spender writes an old one. Script cannot enforce "not after".
pub const IntentCurrentBlockHeight = struct {
    pub const Contract = runar.StatefulSmartContract;

    deadline: i64,
    count: i64 = 0,

    pub fn init(deadline: i64, count: i64) IntentCurrentBlockHeight {
        return .{ .deadline = deadline, .count = count };
    }

    pub fn spend(self: *IntentCurrentBlockHeight, ctx: runar.StatefulContext) void {
        const h = runar.currentBlockHeight();
        runar.assert(h >= self.deadline);
        runar.assert(runar.extractSequence(ctx.txPreimage) != 4294967295); // 0xffffffff
        self.count = self.count + 1;
    }
};
