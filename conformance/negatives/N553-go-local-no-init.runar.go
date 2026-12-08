// F-0260 / F-1324: a Go `var fee runar.Int` with a real type and no
// initializer (N290 uses an unknown type, so its refusal comes from the
// type). Python and Java used to default the local to 0, turning
// `runar.Assert(paid >= fee)` into `paid >= 0`; Zig failed late with an
// unlocated error. Every tier must refuse.
package contract

import runar "github.com/icellan/runar/packages/runar-go"

type LocalNoInit struct {
	runar.SmartContract
	T runar.Int `runar:"readonly"`
}

func (c *LocalNoInit) Verify(paid runar.Int) {
	var fee runar.Int
	runar.Assert(paid >= fee)
	runar.Assert(paid > c.T)
}
