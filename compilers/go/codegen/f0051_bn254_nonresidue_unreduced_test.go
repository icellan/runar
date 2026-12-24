package codegen

// F-0051 (CL-BUG-051, second half of AG-BUG-029): the flat
// flatEmitter.fp2MulByNonResidue computed r0 = 9*a0 - a1 with fSub's single
// (diff + q) % q. Under qAtBottom (the witness-assisted Groth16 verifiers)
// Fp6Mul and Fp6Inv feed it the unreduced sum from Fp2AddUnreduced, so a1 can
// reach 2p-2 while a0 is small. Then 9*a0 - a1 + q < 0, and because BSV
// OP_MOD keeps the dividend's sign the result is a NEGATIVE value congruent
// to r0 (e.g. 2 - p for a0 = 0, a1 = 2p-2) instead of the canonical element.
// The tracker path (bn254Fp2MulByNonResidue without qAtBottom) was already
// fixed for exactly this case; the flat path was not.
//
// These tests run the emitted opcodes on the real go-sdk script interpreter
// and compare against gnark-crypto (E2.MulByNonResidue, E6.Mul) on the
// reduced inputs, with byte-level OP_EQUALVERIFY, so a negative congruent
// value fails just as a wrong value does.
//
// What they prove:
//   - flat fp2MulByNonResidue returns the canonical r0, r1 in [0, p) for
//     unreduced inputs in [0, 2p-2], including the inputs where the old
//     single mod went negative (a1 > 9*a0 + p), at threshold 0 and whenever
//     the threshold > 0 gate decides to reduce;
//   - the production route (bn254Fp6Mul on a qAtBottom tracker at
//     ModuloThreshold 0, the CompileGroth16WA default) reaches that input
//     class from REDUCED Fp6 operands and now returns the canonical gnark
//     product.
// What they do not prove:
//   - canonical output under ModuloThreshold > 0 when the gate DEFERS the
//     reduction: deferral leaves unreduced, possibly negative, congruent
//     values by design; that case is only checked for congruence here;
//   - that every other single-mod subtraction in the flat emitter (fSub in
//     fp2Sub, deferred fNeg) is safe on unreduced inputs: those are separate
//     sites and not part of this item.

import (
	"crypto/sha256"
	"math/big"
	"testing"

	bn "github.com/consensys/gnark-crypto/ecc/bn254"
)

// f0051GnarkNonResidue returns the canonical (9 + u) * (a0 + a1 u) from gnark.
func f0051GnarkNonResidue(a0, a1 *big.Int) (*big.Int, *big.Int) {
	var x bn.E2
	x.A0.SetBigInt(a0)
	x.A1.SetBigInt(a1)
	x.MulByNonResidue(&x)
	var r0, r1 big.Int
	x.A0.BigInt(&r0)
	x.A1.BigInt(&r1)
	return &r0, &r1
}

type f0051Case struct {
	name   string
	a0, a1 *big.Int
}

func f0051Cases() []f0051Case {
	p := new(big.Int).Set(bn254FieldP)
	twoPm2 := new(big.Int).Sub(new(big.Int).Lsh(p, 1), big.NewInt(2))
	n := func(v int64) *big.Int { return big.NewInt(v) }
	add := func(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
	// boundary: a1 = 9*a0 + p is the last value the single mod handled
	// (gives 0); one more goes negative.
	a0b := n(7)
	bnd := add(new(big.Int).Mul(n(9), a0b), p)
	cs := []f0051Case{
		{"a0=0,a1=2p-2 (reviewer case)", n(0), twoPm2},
		{"a0=1,a1=2p-2", n(1), twoPm2},
		{"a0=0,a1=p+1", n(0), add(p, n(1))},
		{"a1=9a0+p (boundary)", a0b, bnd},
		{"a1=9a0+p+1 (first negative)", a0b, add(bnd, n(1))},
		{"a0=0,a1=p", n(0), new(big.Int).Set(p)},
		{"a0=2p-2,a1=2p-2", twoPm2, new(big.Int).Set(twoPm2)},
		{"a0=p-1,a1=0", new(big.Int).Sub(p, n(1)), n(0)},
		{"reduced a0=5,a1=3", n(5), n(3)},
	}
	// Deterministic pseudo-random unreduced pairs in [0, 2p-2], with a0
	// forced small in half of them so the negative branch is exercised.
	lim := add(twoPm2, n(1))
	for i := 0; i < 8; i++ {
		h0 := sha256.Sum256([]byte{'f', '5', '1', 'a', byte(i)})
		h1 := sha256.Sum256([]byte{'f', '5', '1', 'b', byte(i)})
		a0 := new(big.Int).Mod(new(big.Int).SetBytes(h0[:]), lim)
		a1 := new(big.Int).Mod(new(big.Int).SetBytes(h1[:]), lim)
		if i%2 == 0 {
			a0.Rsh(a0, 200) // small a0
			a1.Add(a1.Rsh(a1, 1), p)
		}
		cs = append(cs, f0051Case{"random", a0, a1})
	}
	return cs
}

// f0051RunFlat runs one flat fp2MulByNonResidue on [q, a0, a1] and checks the
// outputs. canonical: compare bytes directly; otherwise normalize each output
// with ((x % q) + q) % q first (congruence only).
func f0051RunFlat(t *testing.T, threshold int, canonical bool, c f0051Case) {
	t.Helper()
	p := new(big.Int).Set(bn254FieldP)
	r0, r1 := f0051GnarkNonResidue(c.a0, c.a1)
	flatOps := gatherOps(func(emit func(StackOp)) {
		var fe *flatEmitter
		if threshold == 0 {
			fe = newFlatEmitter(emit, 3)
		} else {
			fe = newFlatEmitterWithThreshold(emit, 3, threshold)
		}
		fe.fp2MulByNonResidue()
	})
	norm := func() []StackOp {
		if canonical {
			return nil
		}
		return []StackOp{
			pushBigInt(p), opcode("OP_MOD"), pushBigInt(p), opcode("OP_ADD"),
			pushBigInt(p), opcode("OP_MOD"),
		}
	}
	var ops []StackOp
	ops = append(ops, pushBigInt(p), pushBigInt(c.a0), pushBigInt(c.a1))
	ops = append(ops, flatOps...)
	ops = append(ops, norm()...)
	ops = append(ops, pushBigInt(r1), opcode("OP_EQUALVERIFY"))
	ops = append(ops, norm()...)
	ops = append(ops, pushBigInt(r0), opcode("OP_EQUALVERIFY"))
	ops = append(ops, pushBigInt(p), opcode("OP_EQUALVERIFY"), opcode("OP_1"))
	if err := buildAndExecute(t, ops); err != nil {
		t.Errorf("%s: a0=%s a1=%s want r0=%s r1=%s: %v", c.name, c.a0, c.a1, r0, r1, err)
	}
}

// TestF0051_FlatFp2MulByNonResidue_UnreducedCanonical: threshold 0 (the
// CompileGroth16WA default) must leave canonical r0, r1. Before the fix the
// reviewer case [q, 0, 2p-2] left r0 = 2 - p.
func TestF0051_FlatFp2MulByNonResidue_UnreducedCanonical(t *testing.T) {
	for _, c := range f0051Cases() {
		f0051RunFlat(t, 0, true, c)
	}
}

// TestF0051_FlatFp2MulByNonResidue_ThresholdReducesCanonical: with a
// threshold the gate always fires on (threshold 1), the reducing path must be
// canonical too.
func TestF0051_FlatFp2MulByNonResidue_ThresholdReducesCanonical(t *testing.T) {
	for _, c := range f0051Cases() {
		f0051RunFlat(t, 1, true, c)
	}
}

// TestF0051_FlatFp2MulByNonResidue_ThresholdDeferredCongruent: at 2048 the
// gate defers; outputs are unreduced by design, so only congruence is checked.
func TestF0051_FlatFp2MulByNonResidue_ThresholdDeferredCongruent(t *testing.T) {
	for _, c := range f0051Cases() {
		f0051RunFlat(t, 2048, false, c)
	}
}

// f0051Fp6Inputs builds REDUCED Fp6 operands a, b whose Fp6Mul cross term
// cross0 = a1*b2 + a2*b1 (canonical Fp2 products, summed unreduced by
// Fp2AddUnreduced) is exactly (0, 2p-2), the reviewer's underflow input:
// b1 = b2 = 1 and a1 = a2 = (0, p-1). The other limbs are pseudo-random.
// The helper asserts the cross term lands in the class a1 > 9*a0 + p where
// the old single-mod r0 went negative.
func f0051Fp6Inputs(t *testing.T) (bn.E6, bn.E6) {
	t.Helper()
	p := new(big.Int).Set(bn254FieldP)
	el := func(i int) *big.Int {
		h := sha256.Sum256([]byte("f0051-fp6-" + string(rune('a'+i))))
		return new(big.Int).Mod(new(big.Int).SetBytes(h[:]), p)
	}
	var a, b bn.E6
	pm1 := new(big.Int).Sub(p, big.NewInt(1))
	a.B0.A0.SetBigInt(el(0))
	a.B0.A1.SetBigInt(el(1))
	a.B1.A0.SetZero()
	a.B1.A1.SetBigInt(pm1)
	a.B2.A0.SetZero()
	a.B2.A1.SetBigInt(pm1)
	b.B0.A0.SetBigInt(el(2))
	b.B0.A1.SetBigInt(el(3))
	b.B1.SetOne()
	b.B2.SetOne()

	toBig := func(x *bn.E2) (*big.Int, *big.Int) {
		var u, v big.Int
		x.A0.BigInt(&u)
		x.A1.BigInt(&v)
		return &u, &v
	}
	var c01, c02 bn.E2
	c01.Mul(&a.B1, &b.B2)
	c02.Mul(&a.B2, &b.B1)
	x0, x1 := toBig(&c01)
	y0, y1 := toBig(&c02)
	s0 := new(big.Int).Add(x0, y0)
	s1 := new(big.Int).Add(x1, y1)
	lim := new(big.Int).Add(new(big.Int).Mul(big.NewInt(9), s0), p)
	if s1.Cmp(lim) <= 0 {
		t.Fatalf("cross term (%s, %s) is not in the underflow class", s0, s1)
	}
	return a, b
}

// TestF0051_Fp6Mul_QAtBottomThreshold0_Canonical: the production route.
// bn254Fp6Mul on a qAtBottom tracker at ModuloThreshold 0 with reduced
// operands built so the cross term underflows the old single mod; all six
// output limbs must equal gnark's canonical E6.Mul.
func TestF0051_Fp6Mul_QAtBottomThreshold0_Canonical(t *testing.T) {
	p := new(big.Int).Set(bn254FieldP)
	a, b := f0051Fp6Inputs(t)
	var want bn.E6
	want.Mul(&a, &b)

	limbs := func(x *bn.E6) []*big.Int {
		var out []*big.Int
		for _, e := range []*bn.E2{&x.B0, &x.B1, &x.B2} {
			var u, v big.Int
			e.A0.BigInt(&u)
			e.A1.BigInt(&v)
			out = append(out, new(big.Int).Set(&u), new(big.Int).Set(&v))
		}
		return out
	}
	names := []string{"_q"}
	var ops []StackOp
	ops = append(ops, pushBigInt(p))
	for _, pre := range []string{"a", "b"} {
		for i := 0; i < 3; i++ {
			for j := 0; j < 2; j++ {
				names = append(names, pre+"_"+string(rune('0'+i))+"_"+string(rune('0'+j)))
			}
		}
	}
	for _, v := range append(limbs(&a), limbs(&b)...) {
		ops = append(ops, pushBigInt(v))
	}
	outNames := []string{"r_0_0", "r_0_1", "r_1_0", "r_1_1", "r_2_0", "r_2_1"}
	ops = append(ops, gatherOps(func(emit func(StackOp)) {
		tr := NewBN254Tracker(names, emit)
		// Production verifier configuration at the default threshold.
		tr.SetQAtBottom()
		tr.primeCacheActive = true
		tr.modThreshold = 0
		bn254Fp6Mul(tr, "a", "b", "r")
		for _, n := range outNames {
			tr.toTop(n)
		}
	})...)
	w := limbs(&want)
	for i := len(w) - 1; i >= 0; i-- {
		ops = append(ops, pushBigInt(w[i]), opcode("OP_EQUALVERIFY"))
	}
	ops = append(ops, pushBigInt(p), opcode("OP_EQUALVERIFY"), opcode("OP_1"))
	if err := buildAndExecute(t, ops); err != nil {
		t.Errorf("Fp6Mul (qAtBottom, threshold 0) on underflow-class operands: %v", err)
	}
}
