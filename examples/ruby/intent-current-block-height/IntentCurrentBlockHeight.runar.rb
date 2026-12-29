require 'runar'

# IntentCurrentBlockHeight -- a block-height gate on the spending transaction.
#
# `spend` cannot confirm before block `deadline`. The gate has two parts:
# nLockTime must be at least `deadline`, and nSequence must not be
# 0xffffffff. Without the second part a transaction with final inputs could
# name any future nLockTime and still confirm at once.
#
# The reverse, `current_block_height() <= deadline`, does not make a spend
# expire. The value is the nLockTime the spender writes, not the chain height,
# so a late spender writes an old one. Script cannot enforce "not after".
class IntentCurrentBlockHeight < Runar::StatefulSmartContract
  prop :deadline, Bigint, readonly: true
  prop :count, Bigint

  def initialize(deadline, count)
    super(deadline, count)
    @deadline = deadline
    @count = count
  end

  runar_public
  def spend
    h = current_block_height()
    assert h >= @deadline
    assert extract_sequence(@tx_preimage) != 4294967295 # 0xffffffff
    @count = @count + 1
  end
end
