package runar

// F-0202 (CL-BUG-285): the raw stack bytes of a byte-array-op result (`n >> 1n` of 1
// leaves the one-byte, non-minimal 0x00) stopped at the private-method boundary, in
// both directions. The interpreter re-minimised the value there, so strict mode
// accepted a spend the script aborts on (OP_ADD / OP_NUMEQUAL refuse a non-minimal
// operand), and refused a chained byte op the script accepts (OP_OR length
// mismatch). Port of the TypeScript fix F-0004.
//
// The ANF programs are the compiler's own output for the source in each `src`
// (constructor method removed).
//
// Proves: the bytes follow an argument into a helper and a return value out of it,
// the caller's entries do not reach the helper's same-named bindings, and a
// reassigned public param keeps its bytes. Does NOT prove: that bytes follow a
// property a helper writes and the caller reads, or anything about the script itself
// (the TypeScript spec has the same limits).

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

func TestF0202_HelperBoundaryKeepsScriptBytes(t *testing.T) {
	cases := []struct {
		name, src string
		n         int64
		aborts    bool
		anf       string
	}{
		{"non-minimal argument consumed in the helper", "assert(this.h(this.n >> 1n) === 0n), h(x) = x + 0n", 1, true, `{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"h","isPublic":false,"params":[{"name":"x","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_const","value":"0n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"load_const","value":"@this"}},
  {"name":"t4","value":{"kind":"method_call","object":"t3","method":"h","args":["t2"]}},
  {"name":"t5","value":{"kind":"load_const","value":"0n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"assert","value":"t6"}}]}]}`},
		{"non-minimal helper return consumed by the caller", "assert(this.g() === 0n), g() = this.n >> 1n", 1, true, `{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"g","isPublic":false,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_const","value":"@this"}},
  {"name":"t1","value":{"kind":"method_call","object":"t0","method":"g","args":[]}},
  {"name":"t2","value":{"kind":"load_const","value":"0n"}},
  {"name":"t3","value":{"kind":"bin_op","op":"===","left":"t1","right":"t2"}},
  {"name":"t4","value":{"kind":"assert","value":"t3"}}]}]}`},
		{"chained byte op on a helper return", "assert((this.g() | 5n) === 5n), g() = this.n << 8n", 2, false, `{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"g","isPublic":false,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"8n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"<<","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_const","value":"@this"}},
  {"name":"t1","value":{"kind":"method_call","object":"t0","method":"g","args":[]}},
  {"name":"t2","value":{"kind":"load_const","value":"5n"}},
  {"name":"t3","value":{"kind":"bin_op","op":"|","left":"t1","right":"t2"}},
  {"name":"t4","value":{"kind":"load_const","value":"5n"}},
  {"name":"t5","value":{"kind":"bin_op","op":"===","left":"t3","right":"t4"}},
  {"name":"t6","value":{"kind":"assert","value":"t5"}}]}]}`},
		{"chained byte op on a helper argument", "assert(this.h(this.n << 8n) === 5n), h(x) = x | 5n", 2, false, `{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"h","isPublic":false,"params":[{"name":"x","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_param","name":"x"}},
  {"name":"t1","value":{"kind":"load_const","value":"5n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"|","left":"t0","right":"t1"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"8n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"<<","left":"t0","right":"t1"}},
  {"name":"t3","value":{"kind":"load_const","value":"@this"}},
  {"name":"t4","value":{"kind":"method_call","object":"t3","method":"h","args":["t2"]}},
  {"name":"t5","value":{"kind":"load_const","value":"5n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"assert","value":"t6"}}]}]}`},
		{"caller bytes do not leak into the helper", "a = this.n >> 1n; assert(this.k() === 3n); assert((a | 5n) === 5n), k() { p = this.n + 1n; return p + 1n }", 1, false, `{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"k","isPublic":false,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}},
  {"name":"p","value":{"kind":"load_const","value":"@ref:t2"}},
  {"name":"t3","value":{"kind":"load_const","value":"1n"}},
  {"name":"t4","value":{"kind":"bin_op","op":"+","left":"p","right":"t3"}}]},
{"name":"f","isPublic":true,"params":[],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"a","value":{"kind":"load_const","value":"@ref:t2"}},
  {"name":"t3","value":{"kind":"load_const","value":"@this"}},
  {"name":"t4","value":{"kind":"method_call","object":"t3","method":"k","args":[]}},
  {"name":"t5","value":{"kind":"load_const","value":"3n"}},
  {"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},
  {"name":"t7","value":{"kind":"assert","value":"t6"}},
  {"name":"t8","value":{"kind":"load_const","value":"5n"}},
  {"name":"t9","value":{"kind":"bin_op","op":"|","left":"a","right":"t8"}},
  {"name":"t10","value":{"kind":"load_const","value":"5n"}},
  {"name":"t11","value":{"kind":"bin_op","op":"===","left":"t9","right":"t10"}},
  {"name":"t12","value":{"kind":"assert","value":"t11"}}]}]}`},
		{"reassigned public param", "x = this.n >> 1n; assert(x + 0n === 0n)", 1, true, `{"contractName":"S","properties":[{"name":"n","type":"bigint","readonly":true}],"methods":[
{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"}],"body":[
  {"name":"t0","value":{"kind":"load_prop","name":"n"}},
  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
  {"name":"x","value":{"kind":"load_const","value":"@ref:t2"}},
  {"name":"t3","value":{"kind":"load_param","name":"x"}},
  {"name":"t4","value":{"kind":"load_const","value":"0n"}},
  {"name":"t5","value":{"kind":"bin_op","op":"+","left":"t3","right":"t4"}},
  {"name":"t6","value":{"kind":"load_const","value":"0n"}},
  {"name":"t7","value":{"kind":"bin_op","op":"===","left":"t5","right":"t6"}},
  {"name":"t8","value":{"kind":"assert","value":"t7"}}]}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var anf ANFProgram
			if err := json.Unmarshal([]byte(c.anf), &anf); err != nil {
				t.Fatal(err)
			}
			_, _, _, err := ExecuteStrict(&anf, "f", map[string]interface{}{},
				map[string]interface{}{"x": big.NewInt(7)}, []interface{}{big.NewInt(c.n)})
			if !c.aborts {
				if err != nil {
					t.Fatalf("%s with n = %d: the script accepts, the interpreter refused: %v", c.src, c.n, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("%s with n = %d: the script aborts, the interpreter accepted", c.src, c.n)
			}
			if !strings.Contains(err.Error(), "non-minimally encoded") {
				t.Fatalf("expected a non-minimal-operand abort, got: %v", err)
			}
		})
	}
}
