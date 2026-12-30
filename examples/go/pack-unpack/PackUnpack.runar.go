package contract

import runar "github.com/icellan/runar/packages/runar-go"

// PackUnpack: Pack is the minimal script-number encoding, Unpack its inverse.
// See the `.runar.ts` port for the rationale.
type PackUnpack struct {
	runar.SmartContract
	Suffix runar.ByteString `runar:"readonly"`
}

func (c *PackUnpack) CheckPack(n runar.Bigint, expected runar.ByteString) {
	runar.Assert(runar.Cat(runar.Pack(n), c.Suffix) == expected)
}

func (c *PackUnpack) CheckUnpack(data runar.ByteString, expected runar.Bigint) {
	runar.Assert(runar.Unpack(data) == expected)
}
