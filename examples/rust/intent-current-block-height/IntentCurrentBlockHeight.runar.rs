use runar::prelude::*;

/// IntentCurrentBlockHeight -- exercises the `current_block_height`
/// shorthand: `extract_locktime(self.tx_preimage)` plus an asserted
/// `< 500000000` height-domain pin.
///
/// `spend` cannot confirm before block `deadline`. The gate has two parts:
/// nLockTime must be at least `deadline`, and nSequence must not be
/// 0xffffffff. Without the second part a transaction with final inputs could
/// name any future nLockTime and still confirm at once.
///
/// The reverse, `current_block_height() <= deadline`, does not make a spend
/// expire. The value is the nLockTime the spender writes, not the chain height,
/// so a late spender writes an old one. Script cannot enforce "not after".
#[runar::contract]
pub struct IntentCurrentBlockHeight {
    #[readonly]
    pub deadline: Bigint,
    pub count: Bigint,
    /// Sighash preimage injected by the compiler for `checkPreimage` verification.
    pub tx_preimage: SigHashPreimage,
}

impl IntentCurrentBlockHeight {
    pub fn spend(&mut self) {
        let h = current_block_height();
        assert!(h >= self.deadline);
        assert!(extract_sequence(&self.tx_preimage) != 4294967295); // 0xffffffff
        self.count = self.count + 1;
    }
}
