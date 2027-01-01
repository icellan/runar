// NEGATIVE FIXTURE (F-0717): `!ok` on its own line is a statement, not an
// assertion. Go refuses it as unused.
package contract

import "github.com/icellan/runar/packages/runar-go"

type GoUnusedCondition struct {
	runar.SmartContract
	K runar.Int `runar:"readonly"`
}

func (c *GoUnusedCondition) Unlock(a runar.Int) {
	ok := a == c.K
	!ok
	runar.Assert(a > 0)
}
