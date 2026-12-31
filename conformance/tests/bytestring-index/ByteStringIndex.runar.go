package x

import runar "github.com/icellan/runar/packages/runar-go"

// ByteStringIndex -- data[i] on a ByteString is the unsigned value of the byte
// at index i, and fails when there is no such byte (F-1420). Go types the byte
// uint8, hence the conversions. See ByteStringIndex.runar.ts.
type ByteStringIndex struct {
	runar.StatefulSmartContract

	Last runar.Bigint
}

func (c *ByteStringIndex) byteAt(data runar.ByteString, i runar.Bigint) runar.Bigint {
	return runar.Bigint(data[i])
}

func (c *ByteStringIndex) Store(data runar.ByteString, i runar.Bigint) {
	c.Last = runar.Bigint(data[i])
}

func (c *ByteStringIndex) Check(data runar.ByteString, i runar.Bigint, first runar.Bigint, value runar.Bigint) {
	runar.Assert(runar.Bigint(data[0]) == first)
	runar.Assert(c.byteAt(data, i) == value)
}

func (c *ByteStringIndex) SumFirst(data runar.ByteString, total runar.Bigint) {
	sum := runar.Bigint(0)
	for i := runar.Bigint(0); i < 3; i++ {
		sum = sum + runar.Bigint(data[i])
	}
	runar.Assert(sum == total)
}
