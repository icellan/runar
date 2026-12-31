package scriptoperators

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// F-1420: `data[i]` on a ByteString is the unsigned value of one byte, and a
// native run panics where the script fails. Does not prove the compiled script,
// see conformance/negatives/f1420-bytestring-index-parity.test.ts.
func TestByteIndex(t *testing.T) {
	c := &ByteIndex{Limit: 510}
	data := runar.ByteString("\x00\x7f\x80\xff")
	for i, want := range []runar.Bigint{0, 127, 128, 255} {
		if got := c.at(data, runar.Bigint(i)); got != want {
			t.Errorf("byte %d = %d, want %d", i, got, want)
		}
	}
	for _, i := range []runar.Bigint{4, 5, -1, 1 << 32} {
		mustPanic(t, "out of range", func() { c.at(data, i) })
	}
	mustPanic(t, "out of range", func() { c.at("", 0) })
	c.Check(data, 2)
	mustPanic(t, "", func() { c.Check(data, 3) }) // 510 < 510
}

func TestByteIndexCompiles(t *testing.T) {
	if err := runar.CompileCheck("ByteIndex.runar.go"); err != nil {
		t.Fatal(err)
	}
}
