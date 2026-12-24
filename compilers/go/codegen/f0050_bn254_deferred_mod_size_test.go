package codegen

// F-0050 (CL-BUG-050, AG-BUG-029 first half): the BN254 hybrid flat adapters
// (bn254Fp2*Flat, bn254Fp2MulCopy, bn254Fp2SqrCopy) each build a fresh
// flatEmitter that seeds every stack slot at 48 bytes, whatever the slot
// really holds. Under the witness-assisted verifier's tracker settings
// (SetQAtBottom + modThreshold > 0) the size estimate inside one Fp2 op never
// reaches a threshold such as the 2048 bytes DefaultGroth16Config /
// Groth16ConfigFromGnark set, so no deferred reduction ever fires and the real
// size of an unreduced value roughly doubles on every chained multiplication.
//
// This test runs chained Fp12 squarings (the Miller loop's f <- f^2 shape)
// under exactly those settings, executes the script on the go-sdk interpreter
// with a debugger that records the largest stack element, and checks:
//   1. every limb, fully reduced at the end, equals gnark's E12.Square^n;
//   2. over 12 squarings no stack element ever exceeds threshold + 64 bytes
//      (64 bytes at threshold 0, where every op reduces). The flat emitter
//      reduces as soon as an estimated size passes the threshold, so a value
//      can only overshoot it by about one reduced operand (~64 bytes); the
//      bound is tight enough that a scheme under-estimating sizes, or letting
//      values reach twice the threshold, fails it. Before the fix 8 squarings
//      already peaked at 8228 bytes (sizes double every squaring); after it 12
//      squarings peak at 2057 against the 2112 limit.
//
// The end-to-end honest-proof run at ModuloThreshold = 2048 lives in
// packages/runar-go/bn254witness/f0050_threshold_e2e_test.go.
//
// What this does NOT prove: that the size estimate is an upper bound on
// every path of the full verifier (only this chain measures sizes), nor
// anything about the separate
// single-mod subtraction in flatEmitter.fp2MulByNonResidue (F-0051).

import (
	"math/big"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	bn "github.com/consensys/gnark-crypto/ecc/bn254"
)

type f0050SizeDbg struct {
	maxLen int
	last   [][]byte
}

func (c *f0050SizeDbg) BeforeExecute(*interpreter.State) {}
func (c *f0050SizeDbg) AfterExecute(*interpreter.State)  {}
func (c *f0050SizeDbg) BeforeStep(*interpreter.State)    {}
func (c *f0050SizeDbg) AfterStep(s *interpreter.State) {
	for _, b := range s.DataStack {
		if len(b) > c.maxLen {
			c.maxLen = len(b)
		}
	}
	c.last = s.DataStack
}
func (c *f0050SizeDbg) BeforeExecuteOpcode(*interpreter.State)     {}
func (c *f0050SizeDbg) AfterExecuteOpcode(*interpreter.State)      {}
func (c *f0050SizeDbg) BeforeScriptChange(*interpreter.State)      {}
func (c *f0050SizeDbg) AfterScriptChange(*interpreter.State)       {}
func (c *f0050SizeDbg) AfterSuccess(*interpreter.State)            {}
func (c *f0050SizeDbg) AfterError(*interpreter.State, error)       {}
func (c *f0050SizeDbg) BeforeStackPush(*interpreter.State, []byte) {}
func (c *f0050SizeDbg) AfterStackPush(*interpreter.State, []byte)  {}
func (c *f0050SizeDbg) BeforeStackPop(*interpreter.State)          {}
func (c *f0050SizeDbg) AfterStackPop(*interpreter.State, []byte)   {}

// f0050ScriptNum decodes a Bitcoin Script number (little-endian sign-magnitude).
func f0050ScriptNum(b []byte) *big.Int {
	if len(b) == 0 {
		return big.NewInt(0)
	}
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	neg := be[0]&0x80 != 0
	be[0] &= 0x7f
	n := new(big.Int).SetBytes(be)
	if neg {
		n.Neg(n)
	}
	return n
}

var f0050Sfx = []string{"_a_0_0", "_a_0_1", "_a_1_0", "_a_1_1", "_a_2_0", "_a_2_1",
	"_b_0_0", "_b_0_1", "_b_1_0", "_b_1_1", "_b_2_0", "_b_2_1"}

func f0050Limbs(e *bn.E12) []*big.Int {
	g := func(x interface{ BigInt(*big.Int) *big.Int }) *big.Int { z := new(big.Int); x.BigInt(z); return z }
	return []*big.Int{g(&e.C0.B0.A0), g(&e.C0.B0.A1), g(&e.C0.B1.A0), g(&e.C0.B1.A1), g(&e.C0.B2.A0), g(&e.C0.B2.A1),
		g(&e.C1.B0.A0), g(&e.C1.B0.A1), g(&e.C1.B1.A0), g(&e.C1.B1.A1), g(&e.C1.B2.A0), g(&e.C1.B2.A1)}
}

// f0050RunSqrChain emits n chained bn254Fp12Sqr under the WA tracker
// settings, fully reduces the 12 limbs, executes the script, and returns the
// largest stack element seen and the final limbs (nil on execution error).
func f0050RunSqrChain(t *testing.T, f *bn.E12, n, thr int) (int, []*big.Int) {
	t.Helper()
	in := f0050Limbs(f)
	var ops []StackOp
	ops = append(ops, pushBigInt(bn254FieldP))
	names := []string{"_q"}
	for i, v := range in {
		ops = append(ops, pushBigInt(v))
		names = append(names, "f"+f0050Sfx[i])
	}
	ops = append(ops, gatherOps(func(emit func(StackOp)) {
		tr := NewBN254Tracker(names, emit)
		tr.SetQAtBottom()
		tr.primeCacheActive = true
		tr.modThreshold = thr
		for i := 0; i < n; i++ {
			bn254Fp12Sqr(tr, "f", "fs")
			bn254Fp12RenamePrefix(tr, "fs", "f")
		}
		for _, s := range f0050Sfx {
			bn254FieldMod(tr, "f"+s, "r"+s)
		}
		for _, s := range f0050Sfx {
			tr.toTop("r" + s)
		}
	})...)
	res, err := Emit([]StackMethod{{Name: "t", Ops: ops}})
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	ls, err := script.NewFromHex(res.ScriptHex)
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	d := &f0050SizeDbg{}
	// The script leaves 13 items (q + 12 limbs) on the stack, so the engine's
	// final clean-stack/truthiness verdict is irrelevant here; only the
	// recorded stack is inspected.
	_ = interpreter.NewEngine().Execute(interpreter.WithScripts(ls, &script.Script{}),
		interpreter.WithAfterGenesis(), interpreter.WithAfterChronicle(), interpreter.WithForkID(),
		interpreter.WithDebugger(d))
	if len(d.last) != 13 {
		t.Fatalf("thr=%d n=%d: expected 13 stack items at end, got %d (script aborted early)", thr, n, len(d.last))
	}
	out := make([]*big.Int, 12)
	for i := 0; i < 12; i++ {
		out[i] = f0050ScriptNum(d.last[1+i])
	}
	return d.maxLen, out
}

func TestF0050_DeferredModBoundsChainedFp12Sqr(t *testing.T) {
	// Fixed, full-size Fp12 element (deterministic; no SetRandom).
	var f bn.E12
	vals := []string{
		"12345678901234567890123456789012345678901234567890123456789012345678901234567",
		"98765432109876543210987654321098765432109876543210987654321098765432109876543",
		"11111111111111111111111111111111111111111111111111111111111111111111111111111",
		"22222222222222222222222222222222222222222222222222222222222222222222222222222",
		"3333333333333333333333333333333333333333333333333333333333333333333333333333",
		"4444444444444444444444444444444444444444444444444444444444444444444444444444",
		"5555555555555555555555555555555555555555555555555555555555555555555555555555",
		"6666666666666666666666666666666666666666666666666666666666666666666666666666",
		"7777777777777777777777777777777777777777777777777777777777777777777777777777",
		"8888888888888888888888888888888888888888888888888888888888888888888888888888",
		"9999999999999999999999999999999999999999999999999999999999999999999999999999",
		"21888242871839275222246405745257275088696311157297823662689037894645226208582", // p - 1
	}
	limbs := []*bn.E2{&f.C0.B0, &f.C0.B1, &f.C0.B2, &f.C1.B0, &f.C1.B1, &f.C1.B2}
	for i, e2 := range limbs {
		e2.A0.SetString(vals[2*i])
		e2.A1.SetString(vals[2*i+1])
	}

	const n = 12
	exp := f
	for i := 0; i < n; i++ {
		exp.Square(&exp)
	}
	want := f0050Limbs(&exp)

	for _, thr := range []int{0, 2048} {
		maxLen, got := f0050RunSqrChain(t, &f, n, thr)
		t.Logf("thr=%d n=%d maxElemBytes=%d", thr, n, maxLen)
		for i := range want {
			if got[i].Cmp(want[i]) != 0 {
				t.Errorf("thr=%d: limb %d = %s, gnark Square^%d = %s", thr, i, got[i], n, want[i])
			}
		}
		limit := thr + 64
		if maxLen > limit {
			t.Errorf("thr=%d: largest stack element %d bytes exceeds %d: deferred mod reduction did not bound the value size",
				thr, maxLen, limit)
		}
	}
}
