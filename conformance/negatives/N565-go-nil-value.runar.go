// NEGATIVE FIXTURE (F-0775): `nil` is not a Rúnar value.
//
// The Zig tier read `nil` as `false`, so `ok != nil` compiled as `ok != false`.
// The other six tiers refuse the undefined name.
package contract

import "github.com/icellan/runar/packages/runar-go"

type GoNilValue struct {
	runar.SmartContract
	K runar.Int `runar:"readonly"`
}

func (c *GoNilValue) Unlock(a runar.Int) {
	runar.Assert((a == c.K) != nil)
}
