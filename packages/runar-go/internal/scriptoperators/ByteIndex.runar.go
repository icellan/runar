package scriptoperators

import runar "github.com/icellan/runar/packages/runar-go"

// ByteIndex reads one byte of a ByteString. Go types it uint8, so a contract
// that also runs natively converts it.
type ByteIndex struct {
	runar.SmartContract
	Limit runar.Bigint `runar:"readonly"`
}

func (c *ByteIndex) at(data runar.ByteString, i runar.Bigint) runar.Bigint {
	return runar.Bigint(data[i])
}

func (c *ByteIndex) Check(data runar.ByteString, i runar.Bigint) {
	runar.Assert(c.at(data, i)*2 < c.Limit)
}
