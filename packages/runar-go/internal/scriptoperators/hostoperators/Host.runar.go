package hostoperators

import runar "github.com/icellan/runar/packages/runar-go"

// Host is a valid contract whose package has no runar.TestMain.
type Host struct {
	runar.SmartContract
	A runar.Bigint `runar:"readonly"`
}

// Check needs an operator.
func (c *Host) Check(expected runar.Bigint) {
	runar.Assert(c.A>>1 == expected)
}
