package compiler

import (
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"
)

// F-0160 (CL-BUG-003) — bn254MultiPairing3 is refused outright.
//
// EmitBN254MultiPairing3WithPrecomputed multiplies the 3-pair Miller-loop
// product by a 12-limb Fp12 factor `pre` (arguments 15..26) before the final
// exponentiation and constrains it in no way. At 8439b3b45 the audit probe
// ForgeMP3.runar.go (all 27 arguments are method parameters) compiled to a
// 3,780,141-byte script (sha1 of hex 0b5c594e5ad3…), and a spender who
// pushes pre = MillerLoop(pairs)^-1 made ([1]G1,G2), ([2]G1,G2),
// ([3]G1,[5]G2), whose pairing product is not one, verify on three
// consensus engines.
//
// Three revisions tried to allow only FIXED `pre` (literals / readonly
// properties) with name-based rules on the ANF. Each was bypassed through a
// stack slot the rule did not count, with an executed forgery under go-sdk:
// no-slot calls and inlined-helper parameters/locals (B1-B3), state and
// update_prop slots, computeStateOutput* (C1-C4), duplicate properties (C5),
// helper chains deeper than a recursion cap (D1, D2) and raw_script output
// slots (D3). A sound rule needs slot tagging in stack lowering. Until then
// the builtin is refused outright, exactly like bn254Pairing (F-0159): the
// typechecker for every source surface, compiler.checkProgramRules for every
// IR / program entry point (before fold and DCE), in the `call` spelling and
// the unshadowed `method_call` spelling, whatever the arity. Forms that would
// be sound (pre from readonly properties or literals) are ALSO refused; they
// are refused outright until sound fixedness exists. bn254MultiPairing4 is
// the replacement (the fixed pair, e.g. (alpha, -beta), as readonly
// properties); TestF0159_Bn254MultiPairing4StillCompiles is the control.
//
// Proves: every spelling and position listed is refused with the F-0160
// diagnostic, fold on and off, including the reviewers' eleven IR forgeries;
// a private method named bn254MultiPairing3 still resolves to itself.
// Does not prove: hand-built ANF passed straight to the exported
// codegen.LowerToStack is not gated (no shipped caller does that); nothing
// is executed except, conditionally, B1 if it ever compiles again.

func f0160Want(t *testing.T, where string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: compiled; want the bn254MultiPairing3 refusal", where)
		return
	}
	msg := err.Error()
	if !strings.Contains(msg, "bn254MultiPairing3() is refused") || !strings.Contains(msg, "bn254MultiPairing4") {
		t.Errorf("%s: wrong error; want the bn254MultiPairing3 refusal, got: %s", where, msg)
	}
}

// The audit probe, verbatim (PROBE/c/ForgeMP3.runar.go).
const f0160GoForge = `package contracts

import runar "github.com/icellan/runar/packages/runar-go"

type ForgeMP3 struct {
	runar.SmartContract
}

func (c *ForgeMP3) Check(p1 runar.Point, q1x0 runar.Bigint, q1x1 runar.Bigint, q1y0 runar.Bigint, q1y1 runar.Bigint, p2 runar.Point, q2x0 runar.Bigint, q2x1 runar.Bigint, q2y0 runar.Bigint, q2y1 runar.Bigint, p3 runar.Point, q3x0 runar.Bigint, q3x1 runar.Bigint, q3y0 runar.Bigint, q3y1 runar.Bigint, pre0 runar.Bigint, pre1 runar.Bigint, pre2 runar.Bigint, pre3 runar.Bigint, pre4 runar.Bigint, pre5 runar.Bigint, pre6 runar.Bigint, pre7 runar.Bigint, pre8 runar.Bigint, pre9 runar.Bigint, pre10 runar.Bigint, pre11 runar.Bigint) {
	runar.Assert(runar.Bn254MultiPairing3(p1, q1x0, q1x1, q1y0, q1y1, p2, q2x0, q2x1, q2y0, q2y1, p3, q3x0, q3x1, q3y0, q3y1, pre0, pre1, pre2, pre3, pre4, pre5, pre6, pre7, pre8, pre9, pre10, pre11))
}
`

var f0160PairNames = []string{
	"p1", "q1x0", "q1x1", "q1y0", "q1y1",
	"p2", "q2x0", "q2x1", "q2y0", "q2y1",
	"p3", "q3x0", "q3x1", "q3y0", "q3y1",
}

// f0160TSSource builds a .runar.ts contract calling bn254MultiPairing3. The
// pair coordinates are always method parameters. Limb i of pre is a method
// parameter when paramLimb[i], else readonly property this.pre<i>. local
// routes limb `local` (if >= 0) through `const lk = <param>` first.
func f0160TSSource(paramLimb map[int]bool, local int) string {
	var props, ctorParams, ctorAssign, superArgs []string
	params := []string{}
	for i, n := range f0160PairNames {
		ty := "bigint"
		if i%5 == 0 {
			ty = "Point"
		}
		params = append(params, n+": "+ty)
	}
	args := append([]string{}, f0160PairNames...)
	var pre []string
	for i := 0; i < 12; i++ {
		n := fmt.Sprintf("pre%d", i)
		if paramLimb[i] {
			params = append(params, n+": bigint")
			pre = append(pre, n)
			continue
		}
		props = append(props, "  readonly "+n+": bigint;")
		ctorParams = append(ctorParams, n+": bigint")
		superArgs = append(superArgs, n)
		ctorAssign = append(ctorAssign, "    this."+n+" = "+n+";")
		pre = append(pre, "this."+n)
	}
	body := ""
	if local >= 0 {
		body = fmt.Sprintf("    const lk = %s;\n", pre[local])
		pre[local] = "lk"
	}
	args = append(args, pre...)
	return `import { SmartContract, assert, bn254MultiPairing3 } from 'runar-lang';
import type { Point } from 'runar-lang';

class MP3 extends SmartContract {
` + strings.Join(props, "\n") + `

  constructor(` + strings.Join(ctorParams, ", ") + `) {
    super(` + strings.Join(superArgs, ", ") + `);
` + strings.Join(ctorAssign, "\n") + `
  }

  public check(` + strings.Join(params, ", ") + `) {
` + body + `    assert(bn254MultiPairing3(` + strings.Join(args, ", ") + `));
  }
}
`
}

func f0160AllLimbs() map[int]bool {
	m := map[int]bool{}
	for i := 0; i < 12; i++ {
		m[i] = true
	}
	return m
}

func f0160Params() string {
	var ps []string
	for i, n := range f0160PairNames {
		ty := "bigint"
		if i%5 == 0 {
			ty = "Point"
		}
		ps = append(ps, fmt.Sprintf(`{"name": %q, "type": %q}`, n, ty))
	}
	for i := 0; i < 12; i++ {
		ps = append(ps, fmt.Sprintf(`{"name": "pre%d", "type": "bigint"}`, i))
	}
	return `"params": [` + strings.Join(ps, ", ") + `]`
}

func f0160Props(readonly bool) string {
	var ps []string
	for i := 0; i < 12; i++ {
		ps = append(ps, fmt.Sprintf(`{"name": "pre%d", "type": "bigint", "readonly": %v}`, i, readonly))
	}
	return `"properties": [` + strings.Join(ps, ", ") + `]`
}

func f0160PairLoads() []string {
	var bs []string
	for i, n := range f0160PairNames {
		bs = append(bs, fmt.Sprintf(`{"name": "t%d", "value": {"kind": "load_param", "name": %q}}`, i, n))
	}
	return bs
}

type f0160PreLoad func(i int) string

func f0160PreFromParam(i int) string {
	return fmt.Sprintf(`{"name": "k%d", "value": {"kind": "load_param", "name": "pre%d"}}`, i, i)
}
func f0160PreFromProp(i int) string {
	return fmt.Sprintf(`{"name": "k%d", "value": {"kind": "load_prop", "name": "pre%d"}}`, i, i)
}
func f0160PreFromConst(i int) string {
	return fmt.Sprintf(`{"name": "k%d", "value": {"kind": "load_const", "value": %d}}`, i, i+1)
}

func f0160PreLoads(load f0160PreLoad) []string {
	var bs []string
	for i := 0; i < 12; i++ {
		bs = append(bs, load(i))
	}
	return bs
}

func f0160Args() string {
	var as []string
	for i := 0; i < 15; i++ {
		as = append(as, fmt.Sprintf("%q", fmt.Sprintf("t%d", i)))
	}
	for i := 0; i < 12; i++ {
		as = append(as, fmt.Sprintf("%q", fmt.Sprintf("k%d", i)))
	}
	return `[` + strings.Join(as, ", ") + `]`
}

var f0160CallSpellings = []struct{ name, json string }{
	{"call", `{"name": "r", "value": {"kind": "call", "func": "bn254MultiPairing3", "args": ` + f0160Args() + `}}`},
	{"method_call this", `{"name": "r", "value": {"kind": "method_call", "object": "this", "method": "bn254MultiPairing3", "args": ` + f0160Args() + `}}`},
	{"method_call other object", `{"name": "r", "value": {"kind": "method_call", "object": "c", "method": "bn254MultiPairing3", "args": ` + f0160Args() + `}}`},
}

func f0160Program(props string, methods string) []byte {
	return []byte(`{"contractName": "MP3", "parentClass": "SmartContract", ` + props + `, "methods": [` +
		f0159Ctor + `, ` + methods + `]}`)
}

const f0160Tail = `{"name": "g0", "value": {"kind": "load_const", "value": true}},
  {"name": "g1", "value": {"kind": "assert", "value": "g0"}}`

// f0160Shapes places the loads + one spelling of the call in each position.
func f0160Shapes(call string, load f0160PreLoad, props string) []struct {
	name string
	ir   []byte
} {
	loads := strings.Join(append(f0160PairLoads(), f0160PreLoads(load)...), ",\n  ")
	return []struct {
		name string
		ir   []byte
	}{
		{"top-level", f0160Program(props, `{"name": "check", "isPublic": true, `+f0160Params()+`, "body": [
  `+loads+`, `+call+`,
  {"name": "a", "value": {"kind": "assert", "value": "r"}}]}`)},
		{"if-arm", f0160Program(props, `{"name": "check", "isPublic": true, `+f0160Params()+`, "body": [
  {"name": "c0", "value": {"kind": "load_param", "name": "q1x0"}},
  {"name": "c1", "value": {"kind": "load_const", "value": 7}},
  {"name": "c", "value": {"kind": "bin_op", "op": "===", "left": "c0", "right": "c1"}},
  {"name": "x", "value": {"kind": "if", "cond": "c",
    "then": [`+loads+`, `+call+`],
    "else": [{"name": "f", "value": {"kind": "load_const", "value": false}}]}},
  {"name": "a", "value": {"kind": "assert", "value": "x"}}]}`)},
		{"loop-body", f0160Program(props, `{"name": "check", "isPublic": true, `+f0160Params()+`, "body": [
  {"name": "l", "value": {"kind": "loop", "count": 1, "start": 0, "step": 1, "iterVar": "i", "body": [`+loads+`, `+call+`]}},
  `+f0160Tail+`]}`)},
		{"private-helper", f0160Program(props, `{"name": "pair", "isPublic": false, `+f0160Params()+`, "body": [
  `+loads+`, `+call+`]},
  {"name": "check", "isPublic": true, `+f0160Params()+`, "body": [
  `+strings.Join(append(f0160PairLoads(), f0160PreLoads(f0160PreFromParam)...), ",\n  ")+`,
  {"name": "x", "value": {"kind": "method_call", "object": "this", "method": "pair", "args": `+f0160Args()+`}},
  {"name": "a", "value": {"kind": "assert", "value": "x"}}]}`)},
		// Result never read: DCE would drop it, so a gate placed after DCE
		// would depend on optimizer flags.
		{"dead", f0160Program(props, `{"name": "check", "isPublic": true, `+f0160Params()+`, "body": [
  `+loads+`, `+call+`,
  `+f0160Tail+`]}`)},
	}
}

func TestF0160_Bn254MultiPairing3Refused_Source(t *testing.T) {
	_, err := CompileFromSource(f0159WriteSource(t, "ForgeMP3.runar.go", f0160GoForge))
	f0160Want(t, "ForgeMP3.runar.go (audit probe)", err)

	for _, c := range []struct {
		name  string
		limbs map[int]bool
	}{
		{"pre from parameters", f0160AllLimbs()},
		// Would be sound; refused outright until fixedness can be enforced.
		{"pre from readonly properties", map[int]bool{}},
	} {
		_, err := CompileFromSource(f0159WriteSource(t, "MP3.runar.ts", f0160TSSource(c.limbs, -1)))
		f0160Want(t, c.name+" (.runar.ts)", err)
	}

	res := CompileFromSourceStrWithResult(f0160TSSource(f0160AllLimbs(), -1), "MP3.runar.ts")
	if res.Success || res.ScriptHex != "" {
		t.Fatalf("CompileFromSourceStrWithResult: success=%v, script %d hex chars; want a refusal", res.Success, len(res.ScriptHex))
	}
	var msgs []string
	for _, d := range res.Diagnostics {
		msgs = append(msgs, d.Message)
	}
	f0160Want(t, "WithResult", errors.New(strings.Join(msgs, "\n")))
}

func TestF0160_Bn254MultiPairing3Refused_IR(t *testing.T) {
	for _, src := range []struct {
		name  string
		load  f0160PreLoad
		props string
	}{
		{"pre from params", f0160PreFromParam, `"properties": []`},
		{"pre from readonly props", f0160PreFromProp, f0160Props(true)},
		{"pre from literals", f0160PreFromConst, `"properties": []`},
	} {
		for _, sp := range f0160CallSpellings {
			for _, c := range f0160Shapes(sp.json, src.load, src.props) {
				for _, fold := range []bool{false, true} {
					_, err := CompileFromIRBytes(c.ir, CompileOptions{DisableConstantFolding: !fold})
					f0160Want(t, fmt.Sprintf("%s / %s / %s / fold=%v", src.name, sp.name, c.name, fold), err)
				}
			}
		}
	}
}

// Any arity: a method_call with too few args would make the emitter read the
// missing limbs from whatever lies below on the stack.
func TestF0160_AnyArityRefused_IR(t *testing.T) {
	loads := strings.Join(f0160PairLoads(), ",\n  ")
	for _, n := range []int{0, 15, 26, 28} {
		var args []string
		for i := 0; i < n; i++ {
			args = append(args, fmt.Sprintf("%q", fmt.Sprintf("t%d", i%15)))
		}
		call := `{"name": "r", "value": {"kind": "method_call", "object": "this", "method": "bn254MultiPairing3", "args": [` + strings.Join(args, ", ") + `]}}`
		ir := f0160Program(`"properties": []`, `{"name": "check", "isPublic": true, `+f0160Params()+`, "body": [`+loads+`, `+call+`,
  {"name": "a", "value": {"kind": "assert", "value": "r"}}]}`)
		_, err := CompileFromIRBytes(ir)
		f0160Want(t, fmt.Sprintf("method_call with %d args", n), err)
	}
}

// testdata/f0160/ holds the reviewers' IR forgeries verbatim. Each passed one
// revision of the earlier fixedness gate; B1-B3 and D1-D3 executed the
// audit's forgery under go-sdk (control pre = 1 rejected).
var f0160ReviewProbes = []string{
	"b1_noslot_assert_in_helper_all12.json",
	"b2_helper_param_leak_all12.json",
	"b3_helper_local_leak_all12.json",
	"c1_st_binding_then_update_prop.json",
	"c2_st_noslot_named_mutprop.json",
	"c3_st_cso_chain.json",
	"c4_st_csoh_chain.json",
	"c5_st_dup_props_z.json",
	"d1_chain33_param_leak.json",
	"d2_chain34_local_leak.json",
	"d3_rawscript_slots_UnsafeSmartContract.json",
}

func f0160ReadProbe(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "f0160", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestF0160_ReviewForgeriesRefused_IR(t *testing.T) {
	for _, name := range f0160ReviewProbes {
		for _, fold := range []bool{false, true} {
			_, err := CompileFromIRBytes(f0160ReadProbe(t, name), CompileOptions{DisableConstantFolding: !fold})
			f0160Want(t, fmt.Sprintf("%s fold=%v", name, fold), err)
		}
	}
}

func TestF0160_PrivateShadow(t *testing.T) {
	shadow := func(call string) []byte {
		return f0160Program(`"properties": []`, `{"name": "bn254MultiPairing3", "isPublic": false, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}],
  "body": [{"name": "s0", "value": {"kind": "load_param", "name": "a"}},
    {"name": "s1", "value": {"kind": "load_param", "name": "b"}},
    {"name": "s2", "value": {"kind": "bin_op", "op": "===", "left": "s0", "right": "s1"}}]},
  {"name": "check", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}],
  "body": [{"name": "t0", "value": {"kind": "load_param", "name": "a"}},
    {"name": "t1", "value": {"kind": "load_param", "name": "b"}},
    `+call+`,
    {"name": "t8", "value": {"kind": "assert", "value": "t5"}}]}`)
	}
	for _, call := range []string{
		`{"name": "t5", "value": {"kind": "method_call", "object": "this", "method": "bn254MultiPairing3", "args": ["t0", "t1"]}}`,
		`{"name": "t5", "value": {"kind": "method_call", "object": "c", "method": "bn254MultiPairing3", "args": ["t0", "t1"]}}`,
	} {
		for _, fold := range []bool{false, true} {
			if _, err := CompileFromIRBytes(shadow(call), CompileOptions{DisableConstantFolding: !fold}); err != nil {
				t.Errorf("private method bn254MultiPairing3 (%s, fold=%v) must compile: %v", call, fold, err)
			}
		}
	}
	// 27 args so the arity rule is not what refuses it.
	var args []string
	for i := 0; i < 27; i++ {
		args = append(args, fmt.Sprintf("%q", []string{"t0", "t1"}[i%2]))
	}
	call := `{"name": "t5", "value": {"kind": "call", "func": "bn254MultiPairing3", "args": [` + strings.Join(args, ", ") + `]}}`
	_, err := CompileFromIRBytes(shadow(call))
	f0160Want(t, "call bn254MultiPairing3 next to a private bn254MultiPairing3", err)
}

// Control: the IR gate is scope-aware. Literal limbs bound inside the if arm
// that calls the builtin (what the frontend emits for a literal argument
// there) compile, and so do readonly-property limbs at top level.

func f0160Gen() (bn254.G1Affine, bn254.G2Affine) {
	_, _, g1, g2 := bn254.Generators()
	return g1, g2
}

func f0160Spend(t *testing.T, lockHex string, ps [3]bn254.G1Affine, qs [3]bn254.G2Affine, extra ...*big.Int) error {
	t.Helper()
	lock, err := script.NewFromHex(lockHex)
	if err != nil {
		t.Fatal(err)
	}
	unlock := &script.Script{}
	push := func(bs []byte) {
		if err := unlock.AppendPushData(bs); err != nil {
			t.Fatal(err)
		}
	}
	for k := 0; k < 3; k++ {
		x, y := new(big.Int), new(big.Int)
		ps[k].X.BigInt(x)
		ps[k].Y.BigInt(y)
		buf := make([]byte, 64)
		x.FillBytes(buf[:32])
		y.FillBytes(buf[32:])
		push(buf)
		for _, c := range []interface{ BigInt(*big.Int) *big.Int }{&qs[k].X.A0, &qs[k].X.A1, &qs[k].Y.A0, &qs[k].Y.A1} {
			v := new(big.Int)
			c.BigInt(v)
			push(scriptNumBytes(v))
		}
	}
	for _, v := range extra {
		push(scriptNumBytes(v))
	}
	return interpreter.NewEngine().Execute(
		interpreter.WithScripts(lock, unlock),
		interpreter.WithAfterGenesis(),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
	)
}

// B1 executed: if the helper-aliasing program ever compiles again, the
// spender pushes pre = MillerLoop(pairs)^-1 for the audit's forgery pairs
// and the test reports whether the forgery verifies (it did at revision 2).
func TestF0160_B1ForgeryRefused(t *testing.T) {
	art, err := CompileFromIRBytes(f0160ReadProbe(t, f0160ReviewProbes[0]))
	if err != nil {
		f0160Want(t, "B1", err)
		return
	}
	g, q := f0160Gen()
	var g2x, g3x bn254.G1Affine
	g2x.ScalarMultiplication(&g, big.NewInt(2))
	g3x.ScalarMultiplication(&g, big.NewInt(3))
	var q5 bn254.G2Affine
	q5.ScalarMultiplication(&q, big.NewInt(5))
	ps := [3]bn254.G1Affine{g, g2x, g3x}
	qs := [3]bn254.G2Affine{q, q, q5}
	if ok, _ := bn254.PairingCheck(ps[:], qs[:]); ok {
		t.Fatal("forgery pairs have pairing product one (vacuous)")
	}
	ml, err := bn254.MillerLoop(ps[:], qs[:])
	if err != nil {
		t.Fatal(err)
	}
	var inv bn254.E12
	inv.Inverse(&ml)
	var pre []*big.Int
	for _, l := range []interface{ BigInt(*big.Int) *big.Int }{
		&inv.C0.B0.A0, &inv.C0.B0.A1, &inv.C0.B1.A0, &inv.C0.B1.A1, &inv.C0.B2.A0, &inv.C0.B2.A1,
		&inv.C1.B0.A0, &inv.C1.B0.A1, &inv.C1.B1.A0, &inv.C1.B1.A1, &inv.C1.B2.A0, &inv.C1.B2.A1,
	} {
		v := new(big.Int)
		l.BigInt(v)
		pre = append(pre, v)
	}
	one := []*big.Int{big.NewInt(1)}
	for i := 1; i < 12; i++ {
		one = append(one, big.NewInt(0))
	}
	ctl := f0160Spend(t, art.Script, ps, qs, one...)
	forge := f0160Spend(t, art.Script, ps, qs, pre...)
	t.Fatalf("SECURITY: B1 compiled (%d bytes); forgery accepted=%v (err %v), control pre=1 accepted=%v",
		len(art.Script)/2, forge == nil, forge, ctl == nil)
}

// The IR gate also runs on the source path, so it must accept every shape
// the source rule accepts. Limbs built with bin_op / unary_op and several
// allow-listed pure builtins over readonly properties compile from source,
