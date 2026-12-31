package runar

import (
	"math/big"
	"testing"
)

// F-1420: the SDK ANF interpreter reads `data[i]` as the script does, the
// unsigned value of one byte, and aborts when there is no byte at i. The call
// used to evaluate to nil. The vectors are executed on the Spend engine by
// conformance/negatives/f1420-bytestring-index-parity.test.ts.
func TestF1420_AnfInterpreterByteStringIndex(t *testing.T) {
	const data = "007f80ff"
	for i, want := range []int64{0, 127, 128, 255} {
		got, ok := anfEvalCall("__array_access", []interface{}{data, int64(i)}, nil, nil, "probe").(*big.Int)
		if !ok || got.Cmp(big.NewInt(want)) != 0 {
			t.Errorf("byte %d = %v, want %d", i, got, want)
		}
	}
	for _, c := range []struct {
		data  string
		index interface{}
	}{
		{data, int64(4)}, {data, int64(5)}, {data, int64(-1)}, {data, int64(1) << 32},
		{data, new(big.Int).Lsh(big.NewInt(1), 64)}, {"", int64(0)},
	} {
		func() {
			defer func() {
				if _, ok := recover().(*ScriptOpcodeError); !ok {
					t.Errorf("%q[%v]: want a *ScriptOpcodeError", c.data, c.index)
				}
			}()
			anfEvalCall("__array_access", []interface{}{c.data, c.index}, nil, nil, "probe")
		}()
	}
}
