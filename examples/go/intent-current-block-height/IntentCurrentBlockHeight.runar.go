package x

import runar "github.com/icellan/runar/packages/runar-go"

// IntentCurrentBlockHeight exercises the runar.CurrentBlockHeight
// shorthand: `runar.ExtractLocktime(this.txPreimage)` plus an asserted
// `< 500000000` height-domain pin, emitted at ANF lowering time — no
// new ANF kind or stack codegen is needed.
//
// `Spend` cannot confirm before block `deadline`. The gate has two parts:
// nLockTime must be at least `deadline`, and nSequence must not be
// 0xffffffff. Without the second part a transaction with final inputs could
// name any future nLockTime and still confirm at once.
//
// The reverse, `runar.CurrentBlockHeight() <= deadline`, does not make a spend
// expire. The value is the nLockTime the spender writes, not the chain height,
// so a late spender writes an old one. Script cannot enforce "not after".
type IntentCurrentBlockHeight struct {
	runar.StatefulSmartContract

	Deadline runar.Bigint `runar:"readonly"`
	Count    runar.Bigint
}

func (c *IntentCurrentBlockHeight) Spend() {
	h := runar.CurrentBlockHeight()
	runar.Assert(h >= c.Deadline)
	runar.Assert(runar.ExtractSequence(c.TxPreimage) != 4294967295) // 0xffffffff
	c.Count = c.Count + 1
}
