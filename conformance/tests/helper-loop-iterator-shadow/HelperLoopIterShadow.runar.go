//go:build ignore

package x

import runar "github.com/icellan/runar/packages/runar-go"

// HelperLoopIterShadow -- a private helper whose loop iterator is named like a
// local of the public method that calls it (F-0165). See
// HelperLoopIterShadow.runar.ts.
type HelperLoopIterShadow struct {
	runar.SmartContract
}

func (c *HelperLoopIterShadow) sumIs(n runar.Bigint) bool {
	s := runar.Bigint(0)
	for i := runar.Bigint(0); i < 1; i++ {
		s = s + i
	}
	return s == n
}

func (c *HelperLoopIterShadow) LiveLocal(a runar.Bigint, b runar.Bigint, ex runar.Bigint) {
	i := a
	i = i + 1
	runar.Assert(c.sumIs(b))
	runar.Assert(i == ex)
}

func (c *HelperLoopIterShadow) DeadLocal(a runar.Bigint, b runar.Bigint, ex runar.Bigint) {
	i := a
	runar.Assert(i == ex)
	runar.Assert(c.sumIs(b))
}
