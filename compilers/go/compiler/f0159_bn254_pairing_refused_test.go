package compiler

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F-0159 (CL-BUG-002) — bn254Pairing as a user-level call.
//
// The typechecker gave bn254Pairing a bigint return type, but
// EmitBN254Pairing leaves the TWELVE Fp limbs of the Fp12 pairing value on
// the stack, and lowerBN254Builtin pushed ONE binding name for them. Every
// later stack depth was off by 11. Measured at a7ef30163 with runar-go:
//
//	x := Bn254Pairing(p, q0, q1, q2, q3); Assert(x == e); Assert(tag == 7)
//
// compiled (exit 0) to a 1,883,820-byte script ending
// `OP_FROMALTSTACK OP_DROP OP_ROT OP_NUMEQUALVERIFY OP_7 OP_NUMEQUAL`: the
// model believes the top three items are (e, tag, x), the real stack holds
// pairing limbs there and e / tag 12 items lower, so honest spends abort.
// The same IR compiled through --ir.
//
// The fix refuses the builtin (it has no Rúnar type for its 12-limb result)
// at two layers: the typechecker (located source diagnostic) and
// checkProgramRules (every IR / program entry point, before fold and DCE).
//
// Proves: a contract calling bn254Pairing is refused through the .runar.ts and
// .runar.go source surfaces, through CompileFromSourceStrWithResult, and
// through CompileFromIRBytes with the call at top level, inside an if arm,
// inside a loop body, in a private method, and with its result unused (a dead
// call DCE would drop), fold on and off; the internal composites stay
// compilable (bn254MultiPairing4 in a source contract).
//
// Does not prove: anything about bn254MultiPairing3's spender-supplied
// precomputed limbs (F-0160), nor that the internal pairing emitters are
// correct. Hand-built ANF given straight to the exported codegen.LowerToStack
// bypasses both gates and still reaches the 12-limb emitter (no shipped
// caller does that: every one typechecks first). Byte identity of every
// other Go-compiled contract is checked by the before/after sweep recorded in
// the F-0159 report, not here.

func f0159Want(t *testing.T, where string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: compiled; want the bn254Pairing refusal", where)
		return
	}
	msg := err.Error()
	if !strings.Contains(msg, "bn254Pairing() is refused") || !strings.Contains(msg, "bn254MultiPairing4") {
		t.Errorf("%s: wrong error; want the bn254Pairing refusal, got: %s", where, msg)
	}
}

func f0159WriteSource(t *testing.T, name, src string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const f0159TSSource = `import { SmartContract, assert, bn254Pairing } from 'runar-lang';
import type { Point } from 'runar-lang';

class PairArity extends SmartContract {
  constructor() {
    super();
  }

  public check(p: Point, q0: bigint, q1: bigint, q2: bigint, q3: bigint, e: bigint, tag: bigint) {
    const x = bn254Pairing(p, q0, q1, q2, q3);
    assert(x == e);
    assert(tag == 7n);
  }
}
`

const f0159GoSource = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type PairArity struct {
	runar.SmartContract
}

func (c *PairArity) Check(p runar.Point, q0, q1, q2, q3, e, tag runar.Bigint) {
	x := runar.Bn254Pairing(p, q0, q1, q2, q3)
	runar.Assert(x == e)
	runar.Assert(tag == 7)
}
`

func TestF0159_Bn254PairingRefused_Source(t *testing.T) {
	for _, c := range []struct{ name, src string }{
		{"PairArity.runar.ts", f0159TSSource},
		{"PairArity.runar.go", f0159GoSource},
	} {
		_, err := CompileFromSource(f0159WriteSource(t, c.name, c.src))
		f0159Want(t, c.name, err)
	}
}

// The params/load_param prefix every IR case shares.
const f0159Params = `"params": [{"name": "p", "type": "Point"}, {"name": "q0", "type": "bigint"}, {"name": "q1", "type": "bigint"},
  {"name": "q2", "type": "bigint"}, {"name": "q3", "type": "bigint"}, {"name": "e", "type": "bigint"}, {"name": "tag", "type": "bigint"}]`

const f0159Loads = `{"name": "t0", "value": {"kind": "load_param", "name": "p"}},
  {"name": "t1", "value": {"kind": "load_param", "name": "q0"}},
  {"name": "t2", "value": {"kind": "load_param", "name": "q1"}},
  {"name": "t3", "value": {"kind": "load_param", "name": "q2"}},
  {"name": "t4", "value": {"kind": "load_param", "name": "q3"}}`

// The three ANF spellings that reach the 12-limb lowering arm.
// `call` always goes to lowerCall. `method_call` goes to lowerMethodCall,
// which inlines a PRIVATE method of that name if the contract has one and
// otherwise falls through to lowerCall whatever the object names (the IR
// loader requires an object field).
var f0159CallSpellings = []struct{ name, json string }{
	{"call", `{"name": "t5", "value": {"kind": "call", "func": "bn254Pairing", "args": ["t0", "t1", "t2", "t3", "t4"]}}`},
	{"method_call this", `{"name": "t5", "value": {"kind": "method_call", "object": "this", "method": "bn254Pairing", "args": ["t0", "t1", "t2", "t3", "t4"]}}`},
	{"method_call other object", `{"name": "t5", "value": {"kind": "method_call", "object": "c", "method": "bn254Pairing", "args": ["t0", "t1", "t2", "t3", "t4"]}}`},
}

const f0159Ctor = `{"name": "constructor", "isPublic": false, "params": [], "body": [{"name": "t0", "value": {"kind": "call", "func": "super", "args": []}}]}`

func f0159Program(methods string) []byte {
	return []byte(`{"contractName": "PairArity", "parentClass": "SmartContract", "properties": [], "methods": [` +
		f0159Ctor + `, ` + methods + `]}`)
}

// f0159Shapes places one spelling of the call (binding t5) in each position.
func f0159Shapes(call string) []struct {
	name string
	ir   []byte
} {
	return []struct {
		name string
		ir   []byte
	}{
		// With the `call` spelling this is the ANF runar-go --emit-ir produced
		// for f0159TSSource at a7ef30163 (sourceLoc stripped); `runar-go --ir`
		// compiled it to the same 1,883,820-byte script.
		{"top-level", f0159Program(`{"name": "check", "isPublic": true, ` + f0159Params + `, "body": [
  ` + f0159Loads + `, ` + call + `,
  {"name": "x", "value": {"kind": "load_const", "value": "@ref:t5"}},
  {"name": "t6", "value": {"kind": "load_param", "name": "e"}},
  {"name": "t7", "value": {"kind": "bin_op", "op": "===", "left": "x", "right": "t6"}},
  {"name": "t8", "value": {"kind": "assert", "value": "t7"}},
  {"name": "t9", "value": {"kind": "load_param", "name": "tag"}},
  {"name": "t10", "value": {"kind": "load_const", "value": 7}},
  {"name": "t11", "value": {"kind": "bin_op", "op": "===", "left": "t9", "right": "t10"}},
  {"name": "t12", "value": {"kind": "assert", "value": "t11"}}]}`)},
		// In the then-arm of an if.
		{"if-arm", f0159Program(`{"name": "check", "isPublic": true, ` + f0159Params + `, "body": [
  ` + f0159Loads + `,
  {"name": "t9", "value": {"kind": "load_param", "name": "tag"}},
  {"name": "t10", "value": {"kind": "load_const", "value": 7}},
  {"name": "c", "value": {"kind": "bin_op", "op": "===", "left": "t9", "right": "t10"}},
  {"name": "r", "value": {"kind": "if", "cond": "c",
    "then": [` + call + `,
      {"name": "t6", "value": {"kind": "load_param", "name": "e"}},
      {"name": "t7", "value": {"kind": "bin_op", "op": "===", "left": "t5", "right": "t6"}}],
    "else": [{"name": "f", "value": {"kind": "load_const", "value": false}}]}},
  {"name": "t12", "value": {"kind": "assert", "value": "r"}}]}`)},
		// Inside a loop body.
		{"loop-body", f0159Program(`{"name": "check", "isPublic": true, ` + f0159Params + `, "body": [
  ` + f0159Loads + `,
  {"name": "l", "value": {"kind": "loop", "count": 1, "start": 0, "step": 1, "iterVar": "i", "body": [` + call + `]}},
  {"name": "t9", "value": {"kind": "load_param", "name": "tag"}},
  {"name": "t10", "value": {"kind": "load_const", "value": 7}},
  {"name": "t11", "value": {"kind": "bin_op", "op": "===", "left": "t9", "right": "t10"}},
  {"name": "t12", "value": {"kind": "assert", "value": "t11"}}]}`)},
		// In a private helper the public method calls.
		{"private-helper", f0159Program(`{"name": "pair", "isPublic": false, ` + f0159Params + `, "body": [
  ` + f0159Loads + `, ` + call + `]},
  {"name": "check", "isPublic": true, ` + f0159Params + `, "body": [
  ` + f0159Loads + `,
  {"name": "e0", "value": {"kind": "load_param", "name": "e"}},
  {"name": "g0", "value": {"kind": "load_param", "name": "tag"}},
  {"name": "x", "value": {"kind": "method_call", "object": "this", "method": "pair", "args": ["t0", "t1", "t2", "t3", "t4", "e0", "g0"]}},
  {"name": "t7", "value": {"kind": "bin_op", "op": "===", "left": "x", "right": "e0"}},
  {"name": "t8", "value": {"kind": "assert", "value": "t7"}}]}`)},
		// Result never read: DCE would drop it, so a refusal placed after
		// DCE would depend on optimizer flags.
		{"dead", f0159Program(`{"name": "check", "isPublic": true, ` + f0159Params + `, "body": [
  ` + f0159Loads + `, ` + call + `,
  {"name": "t9", "value": {"kind": "load_param", "name": "tag"}},
  {"name": "t10", "value": {"kind": "load_const", "value": 7}},
  {"name": "t11", "value": {"kind": "bin_op", "op": "===", "left": "t9", "right": "t10"}},
  {"name": "t12", "value": {"kind": "assert", "value": "t11"}}]}`)},
	}
}

func TestF0159_Bn254PairingRefused_IR(t *testing.T) {
	for _, sp := range f0159CallSpellings {
		for _, c := range f0159Shapes(sp.json) {
			for _, fold := range []bool{false, true} {
				_, err := CompileFromIRBytes(c.ir, CompileOptions{DisableConstantFolding: !fold})
				f0159Want(t, sp.name+" "+c.name, err)
			}
		}
	}
}

// A contract with a PRIVATE method literally named bn254Pairing: a
// method_call to it is inlined (lowerMethodCall resolves private methods
// first), never reaches the builtin, and must still compile. A `call` with
// the same name ignores private methods in lowerCall, reaches the builtin,
// and is refused.
func f0159ShadowProgram(call string) []byte {
	return f0159Program(`{"name": "bn254Pairing", "isPublic": false, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}],
  "body": [{"name": "s0", "value": {"kind": "load_param", "name": "a"}},
    {"name": "s1", "value": {"kind": "load_param", "name": "b"}},
    {"name": "s2", "value": {"kind": "bin_op", "op": "+", "left": "s0", "right": "s1"}}]},
  {"name": "check", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}, {"name": "e", "type": "bigint"}],
  "body": [{"name": "t0", "value": {"kind": "load_param", "name": "a"}},
    {"name": "t1", "value": {"kind": "load_param", "name": "b"}},
    ` + call + `,
    {"name": "t6", "value": {"kind": "load_param", "name": "e"}},
    {"name": "t7", "value": {"kind": "bin_op", "op": "===", "left": "t5", "right": "t6"}},
    {"name": "t8", "value": {"kind": "assert", "value": "t7"}}]}`)
}

func TestF0159_CallSpellingIgnoresPrivateShadow(t *testing.T) {
	call := `{"name": "t5", "value": {"kind": "call", "func": "bn254Pairing", "args": ["t0", "t1", "t0", "t1", "t0"]}}`
	_, err := CompileFromIRBytes(f0159ShadowProgram(call))
	f0159Want(t, "call bn254Pairing next to a private bn254Pairing", err)
}

func TestF0159_PrivateMethodNamedBn254PairingStillCompiles(t *testing.T) {
	for _, call := range []string{
		`{"name": "t5", "value": {"kind": "method_call", "object": "this", "method": "bn254Pairing", "args": ["t0", "t1"]}}`,
		`{"name": "t5", "value": {"kind": "method_call", "object": "c", "method": "bn254Pairing", "args": ["t0", "t1"]}}`,
	} {
		for _, fold := range []bool{false, true} {
			if _, err := CompileFromIRBytes(f0159ShadowProgram(call), CompileOptions{DisableConstantFolding: !fold}); err != nil {
				t.Errorf("private method bn254Pairing (%s, fold=%v) must compile: %v", call, fold, err)
			}
		}
	}
}

// The *WithResult entry points (the playground's path) report the refusal as
// an error diagnostic and produce no script.
func TestF0159_Bn254PairingRefused_WithResult(t *testing.T) {
	res := CompileFromSourceStrWithResult(f0159TSSource, "PairArity.runar.ts")
	if res.Success || res.ScriptHex != "" {
		t.Fatalf("CompileFromSourceStrWithResult: success=%v, script %d hex chars; want a refusal", res.Success, len(res.ScriptHex))
	}
	var msgs []string
	for _, d := range res.Diagnostics {
		msgs = append(msgs, d.Message)
	}
	f0159Want(t, "WithResult", errors.New(strings.Join(msgs, "\n")))
}

// Control: the internal composite the conformance fixture uses still compiles.
func TestF0159_Bn254MultiPairing4StillCompiles(t *testing.T) {
	src := filepath.Join("..", "..", "..", "conformance", "tests", "bn254-pairing", "Bn254Pairing.runar.ts")
	if _, err := CompileFromSource(src); err != nil {
		t.Fatalf("bn254MultiPairing4 contract must compile: %v", err)
	}
}
