package runar

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
)

// #320: pack(n) is the MINIMAL script-number encoding (OP_BIN2NUM OP_SIZE OP_NUM2BIN)
// and unpack is OP_BIN2NUM. Expected bytes are hand-written; the compiled script is
// run against the same ones in conformance/negatives/i320-pack-minimal-encoding-parity.test.ts.
// The `<<` case hands pack a NON-minimal stack value (2 << 8 leaves [0x00]), which
// OP_BIN2NUM accepts, so the interpreter's minimal-operand gate must not refuse it.
func TestI320_PackIsTheMinimalEncoding(t *testing.T) {
	run := func(src string, a interface{}, b int64, r interface{}) interface{} {
		t.Helper()
		var anf ANFProgram
		if err := json.Unmarshal([]byte(src), &anf); err != nil {
			t.Fatal(err)
		}
		st, err := ComputeNewState(&anf, "m", map[string]interface{}{"r": r},
			map[string]interface{}{"a": a, "b": big.NewInt(b)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return st["r"]
	}
	const packSrc = `{"contractName": "Pack320", "properties": [{"name": "r", "type": "ByteString", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "v", "value": {"kind": "call", "func": "pack", "args": ["x"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}`
	const shiftSrc = `{"contractName": "Pack320", "properties": [{"name": "r", "type": "ByteString", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "y", "value": {"kind": "load_param", "name": "b"}}, {"name": "s", "value": {"kind": "bin_op", "op": "<<", "left": "x", "right": "y"}}, {"name": "v", "value": {"kind": "call", "func": "pack", "args": ["s"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}`
	const unpackSrc = `{"contractName": "Pack320", "properties": [{"name": "r", "type": "bigint", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "ByteString"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "v", "value": {"kind": "call", "func": "unpack", "args": ["x"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}`

	for _, c := range []struct {
		n    int64
		want string
	}{{0, ""}, {5, "05"}, {-1, "81"}, {127, "7f"}, {128, "8000"}, {-127, "ff"}, {-128, "8080"}, {255, "ff00"}, {256, "0001"}, {-32768, "008080"}} {
		if got := hex.EncodeToString([]byte(Pack(c.n))); got != c.want {
			t.Errorf("Pack(%d) = %s, want %s", c.n, got, c.want)
		}
		if got := Unpack(Pack(c.n)); got != c.n {
			t.Errorf("Unpack(Pack(%d)) = %d", c.n, got)
		}
		if got := run(packSrc, big.NewInt(c.n), 0, "aa"); got != c.want {
			t.Errorf("interpreter pack(%d) = %v, want %s", c.n, got, c.want)
		}
		if got := anfToBigInt(run(unpackSrc, c.want, 0, big.NewInt(99))); got.Int64() != c.n {
			t.Errorf("interpreter unpack(%s) = %v, want %d", c.want, got, c.n)
		}
	}
	if got := run(shiftSrc, big.NewInt(2), 8, "aa"); got != "" {
		t.Errorf("pack(2 << 8) = %v, want empty", got)
	}
}
