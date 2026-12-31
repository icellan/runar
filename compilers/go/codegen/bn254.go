// BN254 codegen -- BN254 elliptic curve field arithmetic and G1 point operations
// for Bitcoin Script.
//
// Follows the ec.go pattern: self-contained module imported by stack.go.
// Uses a BN254Tracker (mirrors ECTracker) for named stack state tracking.
//
// BN254 parameters:
//
//	Field prime: p = 21888242871839275222246405745257275088696311157297823662689037894645226208583
//	Curve order: r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
//	Curve:       y^2 = x^3 + 3
//	Generator:   G1 = (1, 2)
//
// Point representation: 64 bytes (x[32] || y[32], big-endian unsigned).
// Internal arithmetic uses Jacobian coordinates for scalar multiplication.
package codegen

import (
	"fmt"
	"math/big"
)

// ===========================================================================
// Constants
// ===========================================================================

// bn254FieldP is the BN254 field prime.
var bn254FieldP *big.Int

// bn254FieldPMinus2 is p - 2, used for Fermat's little theorem modular inverse.
var bn254FieldPMinus2 *big.Int

// bn254CurveR is the BN254 curve order.
var bn254CurveR *big.Int

// bn254GenX is the BN254 G1 generator x-coordinate.
var bn254GenX *big.Int

// bn254GenY is the BN254 G1 generator y-coordinate.
var bn254GenY *big.Int

// BN254 (alt_bn128) domain parameters.
//
// Source: EIP-196 and EIP-197, which fix the curve Ethereum's precompiles use —
// https://eips.ethereum.org/EIPS/eip-197 — a Barreto-Naehrig curve at
// u = 4965661367192848881.
//
// bn254FieldP is the base-field prime, bn254CurveR the group order, and the G1
// generator is (1, 2). SP1's Groth16 proofs are over this curve, which is why
// the verifier here must be on exactly it.
//
// R-239: same reasoning as the secp256k1 block in codegen/ec.go — these were
// bare literals in a package whose Poseidon2 and SLH-DSA constants cite their
// upstream.
func init() {
	var ok bool
	bn254FieldP, ok = new(big.Int).SetString("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47", 16)
	if !ok {
		panic("bn254: failed to parse field prime")
	}
	bn254FieldPMinus2 = new(big.Int).Sub(bn254FieldP, big.NewInt(2))
	bn254CurveR, ok = new(big.Int).SetString("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001", 16)
	if !ok {
		panic("bn254: failed to parse curve order")
	}
	bn254GenX = big.NewInt(1)
	bn254GenY = big.NewInt(2)
}

// ===========================================================================
// BN254Tracker -- named stack state tracker (mirrors ECTracker)
// ===========================================================================

// BN254Tracker tracks named stack positions and emits StackOps for BN254 codegen.
type BN254Tracker struct {
	nm               []string // stack names ("" for anonymous)
	e                func(StackOp)
	primeCacheActive bool // true when the field prime is cached on the alt-stack
	// qAtBottom indicates the field modulus is stored at the bottom of the main stack.
	// When true, fetchPrime uses OP_DEPTH OP_1SUB OP_PICK instead of alt-stack.
	// This frees the alt-stack for other uses at the same 3-byte cost.
	qAtBottom bool
	// modThreshold controls deferred mod reduction in the flat emitter.
	// 0 = always reduce (default), >0 = only reduce when estimated byte size exceeds threshold.
	modThreshold int
	// sz records the estimated byte size of named slots produced by the flat
	// emitter (deferred-mod outputs). Names absent from it are reduced values.
	sz map[string]int
}

// NewBN254Tracker creates a new tracker with initial named stack slots.
func NewBN254Tracker(init []string, emit func(StackOp)) *BN254Tracker {
	nm := make([]string, len(init))
	copy(nm, init)
	return &BN254Tracker{nm: nm, e: emit}
}

// PushPrimeCache pushes the BN254 field prime onto the alt-stack for caching.
// Subsequent calls to bn254FieldMod will use OP_FROMALTSTACK/DUP/OP_TOALTSTACK
// instead of pushing the 34-byte prime literal, saving ~93 bytes per Fp mod.
func (t *BN254Tracker) PushPrimeCache() {
	t.pushBigInt("_pcache_p", bn254FieldP)
	t.op("OP_TOALTSTACK")
	if len(t.nm) > 0 {
		t.nm = t.nm[:len(t.nm)-1]
	}
	t.primeCacheActive = true
}

// PopPrimeCache removes the cached field prime from the alt-stack.
func (t *BN254Tracker) PopPrimeCache() {
	t.op("OP_FROMALTSTACK")
	t.nm = append(t.nm, "_pcache_cleanup")
	t.drop()
	t.primeCacheActive = false
}

// SetQAtBottom marks that the field modulus is already at the bottom of the
// main stack. When active, fetchPrime uses OP_DEPTH OP_1SUB OP_PICK (3 bytes)
// instead of the alt-stack pattern, freeing the alt-stack for other uses.
func (t *BN254Tracker) SetQAtBottom() {
	t.qAtBottom = true
}

// PushQToBottom pushes the BN254 field prime and sinks it to the bottom
// of the main stack. Sets qAtBottom = true so that subsequent prime fetches
// use OP_DEPTH OP_1SUB OP_PICK.
//
// Implementation: pushes the prime, then uses OP_TOALTSTACK to shuttle all
// N existing items off the stack, leaving the prime alone on the main stack,
// then OP_FROMALTSTACK to bring everything back on top of it. This costs
// 2*N single-byte opcodes but is only done once at setup.
func (t *BN254Tracker) PushQToBottom() {
	t.pushBigInt("_qbot_p", bn254FieldP)
	// Number of items below _qbot_p (everything that was there before the push)
	depth := len(t.nm) - 1
	if depth > 0 {
		// Save tracked names before rawBlock
		savedNames := make([]string, depth)
		copy(savedNames, t.nm[:depth])
		// rawBlock consumes all names (including _qbot_p) and we rebuild
		allNames := make([]string, len(t.nm))
		copy(allNames, t.nm)
		t.rawBlock(allNames, "", func(e func(StackOp)) {
			// Shuttle all items above the prime off to alt-stack
			for i := 0; i < depth; i++ {
				e(StackOp{Op: "swap"})
				e(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
			}
			// Now only _qbot_p is on the main stack.
			// Bring everything back from alt-stack (LIFO = reverse order)
			for i := 0; i < depth; i++ {
				e(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
			}
		})
		// Rebuild tracker: prime at bottom, then original items on top
		t.nm = append(t.nm, "_qbot_p")
		t.nm = append(t.nm, savedNames...)
	}
	t.qAtBottom = true
	t.primeCacheActive = true
}

// PopQFromBottom removes the field prime from the bottom of the main stack.
func (t *BN254Tracker) PopQFromBottom() {
	// Roll bottom element to top, then drop it
	depth := len(t.nm) - 1
	if depth >= 0 {
		// Find _qbot_p in nm
		idx := -1
		for i, n := range t.nm {
			if n == "_qbot_p" {
				idx = i
				break
			}
		}
		if idx >= 0 {
			rollDepth := len(t.nm) - 1 - idx
			t.roll(rollDepth)
			t.drop()
		}
	}
	t.qAtBottom = false
	t.primeCacheActive = false
}

// qIndex returns the nm index of the field modulus when it is tracked as a
// named slot ("_q" from the Groth16 witness layout, "_qbot_p" from
// PushQToBottom), or -1.
func (t *BN254Tracker) qIndex() int {
	for i, n := range t.nm {
		if n == "_q" || n == "_qbot_p" {
			return i
		}
	}
	return -1
}

// emitFetchQ emits a copy of the field modulus onto the top of the stack from
// inside a rawBlock. `above` is the number of live items the block currently
// holds above the tracker's nm (rawBlock pops the consumed names before the
// body runs, so a block that has turned its two inputs into one product has
// above = 1).
//
// When the modulus is a tracked slot its depth is known at codegen time, so
// the fetch is one push plus OP_PICK instead of OP_DEPTH OP_1SUB OP_PICK.
// Pushes do not count toward SV Node's maxopsperscriptpolicy (Arcade's GoBDK
// runs it at 1,000,000), so this is two counted ops fewer per fetch; across
// the ~100,000 fetches in the Groth16 verifier that is ~200,000 ops, for at
// most one extra byte per fetch (depths of 128 and above take a two-byte
// push). Falls back to the dynamic form when the modulus is not tracked.
func (t *BN254Tracker) emitFetchQ(e func(StackOp), above int) {
	if t.qAtBottom {
		if idx := t.qIndex(); idx >= 0 {
			d := len(t.nm) - 1 - idx + above
			e(StackOp{Op: "push", Value: bigIntPush(int64(d))})
			e(StackOp{Op: "pick", Depth: d})
			return
		}
		e(StackOp{Op: "opcode", Code: "OP_DEPTH"})
		e(StackOp{Op: "opcode", Code: "OP_1SUB"})
		e(StackOp{Op: "opcode", Code: "OP_PICK"})
		return
	}
	e(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
	e(StackOp{Op: "opcode", Code: "OP_DUP"})
	e(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
}

func (t *BN254Tracker) findDepth(name string) int {
	for i := len(t.nm) - 1; i >= 0; i-- {
		if t.nm[i] == name {
			return len(t.nm) - 1 - i
		}
	}
	panic(fmt.Sprintf("BN254Tracker: '%s' not on stack %v", name, t.nm))
}

func (t *BN254Tracker) pushBigInt(n string, v *big.Int) {
	delete(t.sz, n)
	t.e(StackOp{Op: "push", Value: PushValue{Kind: "bigint", BigInt: new(big.Int).Set(v)}})
	t.nm = append(t.nm, n)
}

func (t *BN254Tracker) pushInt(n string, v int64) {
	delete(t.sz, n)
	t.e(StackOp{Op: "push", Value: bigIntPush(v)})
	t.nm = append(t.nm, n)
}

func (t *BN254Tracker) dup(n string) {
	t.e(StackOp{Op: "dup"})
	t.copySize(len(t.nm)-1, n)
	t.nm = append(t.nm, n)
}

func (t *BN254Tracker) drop() {
	t.e(StackOp{Op: "drop"})
	if len(t.nm) > 0 {
		t.nm = t.nm[:len(t.nm)-1]
	}
}

func (t *BN254Tracker) over(n string) {
	t.e(StackOp{Op: "over"})
	t.copySize(len(t.nm)-2, n)
	t.nm = append(t.nm, n)
}

func (t *BN254Tracker) swap() {
	t.e(StackOp{Op: "swap"})
	L := len(t.nm)
	if L >= 2 {
		t.nm[L-1], t.nm[L-2] = t.nm[L-2], t.nm[L-1]
	}
}

func (t *BN254Tracker) rot() {
	t.e(StackOp{Op: "rot"})
	L := len(t.nm)
	if L >= 3 {
		r := t.nm[L-3]
		t.nm = append(t.nm[:L-3], t.nm[L-2:]...)
		t.nm = append(t.nm, r)
	}
}

func (t *BN254Tracker) op(code string) {
	t.e(StackOp{Op: "opcode", Code: code})
}

func (t *BN254Tracker) roll(d int) {
	if d == 0 {
		return
	}
	if d == 1 {
		t.swap()
		return
	}
	if d == 2 {
		t.rot()
		return
	}
	t.e(StackOp{Op: "push", Value: bigIntPush(int64(d))})
	t.nm = append(t.nm, "")
	t.e(StackOp{Op: "roll", Depth: d})
	t.nm = t.nm[:len(t.nm)-1] // pop the push placeholder
	idx := len(t.nm) - 1 - d
	r := t.nm[idx]
	t.nm = append(t.nm[:idx], t.nm[idx+1:]...)
	t.nm = append(t.nm, r)
}

func (t *BN254Tracker) pick(d int, n string) {
	if d == 0 {
		t.dup(n)
		return
	}
	if d == 1 {
		t.over(n)
		return
	}
	t.e(StackOp{Op: "push", Value: bigIntPush(int64(d))})
	t.nm = append(t.nm, "")
	t.e(StackOp{Op: "pick", Depth: d})
	t.nm = t.nm[:len(t.nm)-1] // pop the push placeholder
	t.copySize(len(t.nm)-1-d, n)
	t.nm = append(t.nm, n)
}

func (t *BN254Tracker) toTop(name string) {
	t.roll(t.findDepth(name))
}

func (t *BN254Tracker) copyToTop(name, n string) {
	t.pick(t.findDepth(name), n)
}

func (t *BN254Tracker) toAlt() {
	t.op("OP_TOALTSTACK")
	if len(t.nm) > 0 {
		t.nm = t.nm[:len(t.nm)-1]
	}
}

func (t *BN254Tracker) fromAlt(n string) {
	t.op("OP_FROMALTSTACK")
	delete(t.sz, n)
	t.nm = append(t.nm, n)
}

func (t *BN254Tracker) rename(n string) {
	if len(t.nm) > 0 {
		t.copySize(len(t.nm)-1, n)
		t.nm[len(t.nm)-1] = n
	}
}

// slotSize returns the estimated byte size of the slot named n.
func (t *BN254Tracker) slotSize(n string) int {
	if v, ok := t.sz[n]; ok {
		return v
	}
	return 48
}

// copySize gives name n the size estimate of the slot at index idx.
func (t *BN254Tracker) copySize(idx int, n string) {
	if idx < 0 || idx >= len(t.nm) {
		delete(t.sz, n)
		return
	}
	if v, ok := t.sz[t.nm[idx]]; ok {
		t.sz[n] = v
	} else {
		delete(t.sz, n)
	}
}

// copySizeMap copies a size map for a sub-tracker that starts from the
// same stack.
func copySizeMap(m map[string]int) map[string]int {
	if m == nil {
		return nil
	}
	c := make(map[string]int, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// newFlat builds a flat emitter over the current stack, seeded with the
// tracked size of every slot.
func (t *BN254Tracker) newFlat() *flatEmitter {
	fe := newFlatEmitterWithThreshold(t.e, len(t.nm), t.modThreshold)
	for i, n := range t.nm {
		fe.sizes[i] = t.slotSize(n)
	}
	return fe
}

// syncFlatSizes records the flat emitter's size estimates for the two
// output slots it left on top of the stack.
func (t *BN254Tracker) syncFlatSizes(fe *flatEmitter) {
	if t.sz == nil {
		t.sz = map[string]int{}
	}
	L, F := len(t.nm), len(fe.sizes)
	for k := 1; k <= 2 && k <= L && k <= F; k++ {
		if v := fe.sizes[F-k]; v > 48 {
			t.sz[t.nm[L-k]] = v
		} else {
			delete(t.sz, t.nm[L-k])
		}
	}
}

// rawBlock emits raw opcodes; tracker only records net stack effect.
// produce="" means no output pushed.
func (t *BN254Tracker) rawBlock(consume []string, produce string, fn func(emit func(StackOp))) {
	// Size bound for the produced slot (F-0050): if any consumed slot holds a
	// tracked unreduced value and the block does not end in OP_MOD, bound the
	// output by the sum of the consumed sizes (covers OP_MUL / OP_ADD / OP_SUB).
	tracked, sum := false, 0
	for i := len(consume) - 1; i >= 0; i-- {
		if len(t.nm) > 0 {
			n := t.nm[len(t.nm)-1]
			if _, ok := t.sz[n]; ok {
				tracked = true
			}
			sum += t.slotSize(n)
			t.nm = t.nm[:len(t.nm)-1]
		}
	}
	lastMod := false
	fn(func(op StackOp) {
		lastMod = op.Op == "opcode" && op.Code == "OP_MOD"
		t.e(op)
	})
	if produce != "" {
		if tracked && !lastMod {
			t.sz[produce] = sum
		} else {
			delete(t.sz, produce)
		}
		t.nm = append(t.nm, produce)
	}
}

// ===========================================================================
// Field arithmetic helpers
// ===========================================================================

// bn254PushFieldP pushes the BN254 field prime p onto the stack.
func bn254PushFieldP(t *BN254Tracker, name string) {
	t.pushBigInt(name, bn254FieldP)
}

// bn254FieldMod reduces TOS mod p, ensuring non-negative result.
// Pattern: (a % p + p) % p
//
// When primeCacheActive is true, the field prime is fetched from a cache:
//   - qAtBottom: uses OP_DEPTH OP_1SUB OP_PICK (3 bytes, prime at stack bottom)
//   - otherwise: uses OP_FROMALTSTACK/DUP/OP_TOALTSTACK (3 bytes, alt-stack)
//
// Both save ~93 bytes per mod reduction vs pushing a fresh 34-byte literal.
// At ~70,000 Fp operations in a Groth16 verifier, this totals ~6.5 MB saved.
func bn254FieldMod(t *BN254Tracker, aName, resultName string) {
	t.toTop(aName)
	if t.primeCacheActive {
		t.rawBlock([]string{aName}, resultName, func(e func(StackOp)) {
			if t.qAtBottom {
				t.emitFetchQ(e, 1)
			} else {
				e(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
				e(StackOp{Op: "opcode", Code: "OP_DUP"})
				e(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
			}
			// [a, p] -> TUCK -> [p, a, p]
			e(StackOp{Op: "opcode", Code: "OP_TUCK"})
			// [p, a, p] -> MOD -> [p, a%p]
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
			// [p, a%p] -> OVER -> [p, a%p, p]
			e(StackOp{Op: "over"})
			// [p, a%p, p] -> ADD -> [p, a%p+p]
			e(StackOp{Op: "opcode", Code: "OP_ADD"})
			// [p, a%p+p] -> SWAP -> [a%p+p, p]
			e(StackOp{Op: "swap"})
			// [a%p+p, p] -> MOD -> [(a%p+p)%p]
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
	} else {
		bn254PushFieldP(t, "_fmod_p")
		t.rawBlock([]string{aName, "_fmod_p"}, resultName, func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_TUCK"})
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
			e(StackOp{Op: "over"})
			e(StackOp{Op: "opcode", Code: "OP_ADD"})
			e(StackOp{Op: "swap"})
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
	}
}

// bn254FieldAdd computes (a + b) mod p.
// Both operands are non-negative, so the sum is non-negative; use single-mod.
func bn254FieldAdd(t *BN254Tracker, aName, bName, resultName string) {
	t.toTop(aName)
	t.toTop(bName)
	if t.qAtBottom {
		t.rawBlock([]string{aName, bName}, resultName, func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_ADD"})
			t.emitFetchQ(e, 1)
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
		return
	}
	t.rawBlock([]string{aName, bName}, "_fadd_sum", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
	})
	bn254FieldModPositive(t, "_fadd_sum", resultName)
}

// bn254FieldAddUnreduced computes a + b WITHOUT modular reduction.
// The result is in [0, 2p-2] for inputs in [0, p-1]. This is safe for
// intermediate values that will be immediately consumed by multiplication,
// which applies its own mod reduction. Skipping the mod here saves one
// full (a % p + p) % p reduction per call site.
//
// SAFETY: Only use when the result is immediately consumed by
// bn254FieldMul or bn254FieldSqr. Do NOT use when the result feeds
// into comparison, another add (risk of multi-accumulation overflow in
// deeply chained adds -- though BSV script numbers can handle it), or
// is a final output value.
func bn254FieldAddUnreduced(t *BN254Tracker, aName, bName, resultName string) {
	t.toTop(aName)
	t.toTop(bName)
	t.rawBlock([]string{aName, bName}, resultName, func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
	})
}

// bn254FieldSubUnreduced computes a - b WITHOUT modular reduction.
// The result may be negative (when a < b). Safe only when the result is
// immediately consumed by bn254FieldMod or fed into another operation
// that will apply mod reduction before any comparison or output.
func bn254FieldSubUnreduced(t *BN254Tracker, aName, bName, resultName string) {
	t.toTop(aName)
	t.toTop(bName)
	t.rawBlock([]string{aName, bName}, resultName, func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_SUB"})
	})
}

// bn254FieldMulUnreduced computes a * b WITHOUT modular reduction.
// Result can be up to p^2 ~ 2^508 (64 bytes). Safe for BSV (supports up to
// 32 MB numbers). Use when the result will be consumed by further arithmetic
// before a final mod reduction.
func bn254FieldMulUnreduced(t *BN254Tracker, aName, bName, resultName string) {
	t.toTop(aName)
	t.toTop(bName)
	t.rawBlock([]string{aName, bName}, resultName, func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_MUL"})
	})
}

// bn254FieldSub computes (a - b) mod p (non-negative).
// Computes (a - b + p) mod p. Works for a >= 0 (including unreduced values)
// and b in [0, p-1]. The single OP_MOD handles the reduction correctly since
// a - b + p is always positive. Fetches p once and reuses it for both add and mod.
func bn254FieldSub(t *BN254Tracker, aName, bName, resultName string) {
	t.toTop(aName)
	t.toTop(bName)
	if t.primeCacheActive {
		// Single rawBlock: (a - b + p) % p, fetching p once using TUCK
		t.rawBlock([]string{aName, bName}, resultName, func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_SUB"}) // [diff]
			if t.qAtBottom {
				t.emitFetchQ(e, 1)
			} else {
				e(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
				e(StackOp{Op: "opcode", Code: "OP_DUP"})
				e(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
			}
			// [diff, p] -> TUCK -> [p, diff, p]
			e(StackOp{Op: "opcode", Code: "OP_TUCK"})
			// [p, diff, p] -> ADD -> [p, diff+p]
			e(StackOp{Op: "opcode", Code: "OP_ADD"})
			// [p, diff+p] -> SWAP -> [diff+p, p]
			e(StackOp{Op: "swap"})
			// [diff+p, p] -> MOD -> [(diff+p)%p]
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
	} else {
		t.rawBlock([]string{aName, bName}, "_fsub_diff", func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_SUB"})
		})
		bn254FieldMod(t, "_fsub_diff", resultName)
	}
}

// bn254FieldMul computes (a * b) mod p.
// Since both operands are non-negative (field elements or unreduced sums/products),
// the product is always non-negative, so we use the optimized single-mod reduction.
func bn254FieldMul(t *BN254Tracker, aName, bName, resultName string) {
	t.toTop(aName)
	t.toTop(bName)
	if t.qAtBottom {
		// Flat: a b -> a*b -> (a*b) % q. All in one rawBlock.
		t.rawBlock([]string{aName, bName}, resultName, func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_MUL"})
			t.emitFetchQ(e, 1)
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
		return
	}
	t.rawBlock([]string{aName, bName}, "_fmul_prod", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_MUL"})
	})
	bn254FieldModPositive(t, "_fmul_prod", resultName)
}

// bn254FieldModPositive reduces a non-negative value modulo p using a single OP_MOD.
// This is an optimization over bn254FieldMod which uses the double-mod (a%p+p)%p
// to handle negative inputs. When we know the input is non-negative (e.g., after
// OP_MUL of two non-negative values, or after OP_ADD of non-negative values),
// a single a%p suffices and saves 6 bytes per call (5 bytes vs 11 bytes).
//
// SAFETY: Only use when the input is guaranteed non-negative. After OP_SUB, the
// result can be negative and MUST use bn254FieldMod instead.
func bn254FieldModPositive(t *BN254Tracker, aName, resultName string) {
	t.toTop(aName)
	if t.primeCacheActive {
		t.rawBlock([]string{aName}, resultName, func(e func(StackOp)) {
			if t.qAtBottom {
				t.emitFetchQ(e, 1)
			} else {
				e(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
				e(StackOp{Op: "opcode", Code: "OP_DUP"})
				e(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
			}
			// [a, p] -> a % p (single mod, since a >= 0)
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
	} else {
		bn254PushFieldP(t, "_fmodp_p")
		t.rawBlock([]string{aName, "_fmodp_p"}, resultName, func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
	}
}

// bn254FieldSqr computes (a * a) mod p.
func bn254FieldSqr(t *BN254Tracker, aName, resultName string) {
	t.copyToTop(aName, "_fsqr_copy")
	bn254FieldMul(t, aName, "_fsqr_copy", resultName)
}

// bn254FieldNeg computes (p - a) mod p.
// Since a is a field element in [0, p-1], p - a is always in [1, p].
// We fetch p once, DUP for reuse: one copy for the subtraction, one for the mod.
func bn254FieldNeg(t *BN254Tracker, aName, resultName string) {
	t.toTop(aName)
	if t.primeCacheActive {
		t.rawBlock([]string{aName}, resultName, func(e func(StackOp)) {
			// [a]
			if t.qAtBottom {
				t.emitFetchQ(e, 1)
			} else {
				e(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
				e(StackOp{Op: "opcode", Code: "OP_DUP"})
				e(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
			}
			// [a, p] -> DUP -> [a, p, p]
			e(StackOp{Op: "opcode", Code: "OP_DUP"})
			// [a, p, p] -> ROT -> [p, p, a]
			e(StackOp{Op: "rot"})
			// [p, p, a] -> SUB -> [p, p-a]
			e(StackOp{Op: "opcode", Code: "OP_SUB"})
			// [p, p-a] -> SWAP -> [p-a, p]
			e(StackOp{Op: "swap"})
			// [p-a, p] -> MOD -> [(p-a)%p]
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
	} else {
		bn254PushFieldP(t, "_fneg_p")
		t.rawBlock([]string{aName, "_fneg_p"}, resultName, func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_DUP"})
			e(StackOp{Op: "rot"})
			e(StackOp{Op: "opcode", Code: "OP_SUB"})
			e(StackOp{Op: "swap"})
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})
	}
}

// bn254FieldInv computes a^(p-2) mod p via square-and-multiply (Fermat's little theorem).
//
// BN254 p is a 254-bit prime, so p-2 is also 254 bits with MSB at bit 253. We
// handle the MSB by initializing result = a (which is equivalent to processing
// bit 253 with an empty accumulator), then loop over bits 252 down to 0. That
// gives 253 squarings (one per loop iteration) plus one conditional multiply
// per set bit in positions 252..0. The popcount of p-2 is 110 total; one of
// those is the implicit MSB, so the loop performs 109 multiplies.
//
// NOTE: This is not constant-time — the branch pattern depends on the bits of p-2.
// Since p-2 is a public constant this does not leak secret information. If field
// inversion of secret values is ever needed, a constant-time variant should be used.
func bn254FieldInv(t *BN254Tracker, aName, resultName string) {
	// result = a implicitly handles bit 253 (the MSB of p-2, always set)
	t.copyToTop(aName, "_inv_r")

	// Process bits 252 down to 0 (253 iterations, one squaring each)
	for i := 252; i >= 0; i-- {
		// Always square
		bn254FieldSqr(t, "_inv_r", "_inv_r2")
		t.rename("_inv_r")

		// Multiply if bit is set
		if bn254FieldPMinus2.Bit(i) == 1 {
			t.copyToTop(aName, "_inv_a")
			bn254FieldMul(t, "_inv_r", "_inv_a", "_inv_m")
			t.rename("_inv_r")
		}
	}

	// Clean up original input and rename result
	t.toTop(aName)
	t.drop()
	t.toTop("_inv_r")
	t.rename(resultName)
}

// ===========================================================================
// Point decompose / compose
// ===========================================================================

// bn254DecomposePoint decomposes a 64-byte Point into (x_num, y_num) on stack.
// Consumes pointName, produces xName and yName.
func bn254DecomposePoint(t *BN254Tracker, pointName, xName, yName string) {
	t.toTop(pointName)
	// R-141: gate the WIDTH here, so every consumer that decomposes a BN254
	// Point inherits the check -- the same placement CL-BUG-095 chose for
	// ecDecomposePoint, and for the same reason. Without it OP_SPLIT at 32
	// simply discards whatever follows byte 64, so `bn254G1OnCurve(G || 0xff)`
	// returned TRUE (measured on the go-sdk interpreter), and every value
	// builtin silently accepted a longer blob as the point it prefixes.
	//
	// ABORTING form. EmitBN254G1OnCurve must stay TOTAL, so it clamps and flags
	// the length BEFORE calling this, exactly as EmitEcOnCurve does; by the
	// time it reaches here the value is already exactly 64 bytes and this
	// verify cannot fire for it.
	t.rawBlock([]string{pointName}, "", func(e func(StackOp)) {
		ecEmitPointLenVerify(e, 64)
		e(StackOp{Op: "push", Value: bigIntPush(32)})
		e(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	})
	// Manually track the two new items
	t.nm = append(t.nm, "_dp_xb")
	t.nm = append(t.nm, "_dp_yb")

	// Convert y_bytes (on top) to num
	// Reverse from BE to LE, append 0x00 sign byte to ensure unsigned, then BIN2NUM
	t.rawBlock([]string{"_dp_yb"}, yName, func(e func(StackOp)) {
		ecEmitReverse32(e)
		e(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x00}}})
		e(StackOp{Op: "opcode", Code: "OP_CAT"})
		e(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
	})

	// Convert x_bytes to num
	t.toTop("_dp_xb")
	t.rawBlock([]string{"_dp_xb"}, xName, func(e func(StackOp)) {
		ecEmitReverse32(e)
		e(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x00}}})
		e(StackOp{Op: "opcode", Code: "OP_CAT"})
		e(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
	})

	// Stack: [yName, xName] -- swap to standard order [xName, yName]
	t.swap()
}

// bn254ComposePoint composes (x_num, y_num) into a 64-byte Point.
// Consumes xName and yName, produces resultName.
//
// IMPORTANT: Callers must ensure x and y are valid field elements in [0, p-1].
// This function does not validate input range. Passing values >= p will produce
// incorrect big-endian encodings.
func bn254ComposePoint(t *BN254Tracker, xName, yName, resultName string) {
	// Convert x to 32-byte big-endian
	t.toTop(xName)
	t.rawBlock([]string{xName}, "_cp_xb", func(e func(StackOp)) {
		e(StackOp{Op: "push", Value: bigIntPush(33)})
		e(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
		// Drop the sign byte (last byte) -- split at 32, keep left
		e(StackOp{Op: "push", Value: bigIntPush(32)})
		e(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		e(StackOp{Op: "drop"})
		ecEmitReverse32(e)
	})

	// Convert y to 32-byte big-endian
	t.toTop(yName)
	t.rawBlock([]string{yName}, "_cp_yb", func(e func(StackOp)) {
		e(StackOp{Op: "push", Value: bigIntPush(33)})
		e(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
		e(StackOp{Op: "push", Value: bigIntPush(32)})
		e(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		e(StackOp{Op: "drop"})
		ecEmitReverse32(e)
	})

	// Cat: x_be || y_be (x is below y after the two toTop calls)
	t.toTop("_cp_xb")
	t.toTop("_cp_yb")
	t.rawBlock([]string{"_cp_xb", "_cp_yb"}, resultName, func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_CAT"})
	})
}

// ===========================================================================
// Affine point addition (for bn254G1Add)
// ===========================================================================

// bn254G1AffineAdd performs affine point addition on BN254 G1.
// Expects px, py, qx, qy on tracker. Produces rx, ry. Consumes all four inputs.
//
// Uses the unified slope formula
//
//	s = (px^2 + px*qx + qx^2) / (py + qy)
//
// which works for both the addition case (P != Q) and the doubling case
// (P == Q) on y^2 = x^3 + b. The standard chord formula s = (qy-py)/(qx-px)
// divides by zero when P == Q; the unified form is mathematically equivalent
// for distinct points (multiply numerator and denominator by (qx-px) and use
// the curve equation y^2 = x^3 + b), and collapses to 3*px^2/(2*py) when
// P == Q, which is the correct doubling slope.
//
// Every input with py + qy == 0 still fails: P == -Q (group identity), and
// the omega-partner pairs Q = (w*px, -py), (w^2*px, -py) with px != qx, where
// the slope is 0/0 and the result is a wrong but ON-CURVE point (F-091). The
// bn254G1Add builtin handles both in EmitBN254G1Add (infinity mask, omega
// abort); the Groth16 MSM bind calls it through emitG1AffineAddNamed, which
// aborts on py + qy == 0 mod p first (GK-BUG-007). This helper itself is
// unguarded: every caller must exclude that input.
func bn254G1AffineAdd(t *BN254Tracker) {
	// s_num = px^2 + px*qx + qx^2
	t.copyToTop("px", "_px_sq_in")
	bn254FieldSqr(t, "_px_sq_in", "_px_sq")
	t.copyToTop("px", "_px_m")
	t.copyToTop("qx", "_qx_m")
	bn254FieldMul(t, "_px_m", "_qx_m", "_px_qx")
	t.copyToTop("qx", "_qx_sq_in")
	bn254FieldSqr(t, "_qx_sq_in", "_qx_sq")
	bn254FieldAdd(t, "_px_sq", "_px_qx", "_s_num_tmp")
	bn254FieldAdd(t, "_s_num_tmp", "_qx_sq", "_s_num")

	// s_den = py + qy
	t.copyToTop("py", "_py_a")
	t.copyToTop("qy", "_qy_a")
	bn254FieldAdd(t, "_py_a", "_qy_a", "_s_den")

	// s = s_num / s_den mod p
	bn254FieldInv(t, "_s_den", "_s_den_inv")
	bn254FieldMul(t, "_s_num", "_s_den_inv", "_s")

	// rx = s^2 - px - qx mod p
	t.copyToTop("_s", "_s_keep")
	bn254FieldSqr(t, "_s", "_s2")
	t.copyToTop("px", "_px2")
	bn254FieldSub(t, "_s2", "_px2", "_rx1")
	t.copyToTop("qx", "_qx2")
	bn254FieldSub(t, "_rx1", "_qx2", "rx")

	// ry = s * (px - rx) - py mod p
	t.copyToTop("px", "_px3")
	t.copyToTop("rx", "_rx2")
	bn254FieldSub(t, "_px3", "_rx2", "_px_rx")
	bn254FieldMul(t, "_s_keep", "_px_rx", "_s_px_rx")
	t.copyToTop("py", "_py2")
	bn254FieldSub(t, "_s_px_rx", "_py2", "ry")

	// Clean up original points
	t.toTop("px")
	t.drop()
	t.toTop("py")
	t.drop()
	t.toTop("qx")
	t.drop()
	t.toTop("qy")
	t.drop()
}

// ===========================================================================
// Jacobian point operations (for bn254G1ScalarMul)
// ===========================================================================

// bn254G1JacobianDouble performs Jacobian point doubling (a=0 for BN254).
// Expects jx, jy, jz on tracker. Replaces with updated values.
//
// Formulas (a=0 since y^2 = x^3 + b):
//
//	A  = Y^2
//	B  = 4*X*A
//	C  = 8*A^2
//	D  = 3*X^2  (a=0, so 3*X^2 + a*Z^4 simplifies to 3*X^2)
//	X' = D^2 - 2*B
//	Y' = D*(B - X') - C
//	Z' = 2*Y*Z
func bn254G1JacobianDouble(t *BN254Tracker) {
	// Save copies of jx, jy, jz for later use
	t.copyToTop("jy", "_jy_save")
	t.copyToTop("jx", "_jx_save")
	t.copyToTop("jz", "_jz_save")

	// A = jy^2
	bn254FieldSqr(t, "jy", "_A")

	// B = 4 * jx * A
	t.copyToTop("_A", "_A_save")
	bn254FieldMul(t, "jx", "_A", "_xA")
	t.pushInt("_four", 4)
	bn254FieldMul(t, "_xA", "_four", "_B")

	// C = 8 * A^2
	bn254FieldSqr(t, "_A_save", "_A2")
	t.pushInt("_eight", 8)
	bn254FieldMul(t, "_A2", "_eight", "_C")

	// D = 3 * X^2
	bn254FieldSqr(t, "_jx_save", "_x2")
	t.pushInt("_three", 3)
	bn254FieldMul(t, "_x2", "_three", "_D")

	// nx = D^2 - 2*B
	t.copyToTop("_D", "_D_save")
	t.copyToTop("_B", "_B_save")
	bn254FieldSqr(t, "_D", "_D2")
	t.copyToTop("_B", "_B1")
	bn254FieldMulConst(t, "_B1", 2, "_2B")
	bn254FieldSub(t, "_D2", "_2B", "_nx")

	// ny = D*(B - nx) - C
	t.copyToTop("_nx", "_nx_copy")
	bn254FieldSub(t, "_B_save", "_nx_copy", "_B_nx")
	bn254FieldMul(t, "_D_save", "_B_nx", "_D_B_nx")
	bn254FieldSub(t, "_D_B_nx", "_C", "_ny")

	// nz = 2 * Y * Z
	bn254FieldMul(t, "_jy_save", "_jz_save", "_yz")
	bn254FieldMulConst(t, "_yz", 2, "_nz")

	// Clean up leftovers: _B and old jz
	t.toTop("_B")
	t.drop()
	t.toTop("jz")
	t.drop()
	t.toTop("_nx")
	t.rename("jx")
	t.toTop("_ny")
	t.rename("jy")
	t.toTop("_nz")
	t.rename("jz")
}

// bn254G1JacobianToAffine converts Jacobian to affine coordinates.
// Consumes jx, jy, jz; produces rxName, ryName.
func bn254G1JacobianToAffine(t *BN254Tracker, rxName, ryName string) {
	bn254FieldInv(t, "jz", "_zinv")
	t.copyToTop("_zinv", "_zinv_keep")
	bn254FieldSqr(t, "_zinv", "_zinv2")
	t.copyToTop("_zinv2", "_zinv2_keep")
	bn254FieldMul(t, "_zinv_keep", "_zinv2", "_zinv3")
	bn254FieldMul(t, "jx", "_zinv2_keep", rxName)
	bn254FieldMul(t, "jy", "_zinv3", ryName)
}

// ===========================================================================
// Jacobian mixed addition (P_jacobian + Q_affine)
// ===========================================================================

// bn254BuildJacobianAddAffineStandard emits the standard Jacobian mixed-add
// sequence assuming the doubling case has already been excluded by the caller.
//
// Consumes jx, jy, jz on the tracker (the affine base point ax, ay is read
// via copy-to-top) and produces replacement jx, jy, jz.
//
// WARNING: this function fails (H = 0 in the chord formula) when the
// Jacobian accumulator equals the affine base point in affine form. Callers
// must guard against that case; see bn254BuildJacobianAddAffineInline for the
// complete doubling-safe wrapper used by scalar multiplication.
func bn254BuildJacobianAddAffineStandard(it *BN254Tracker) {
	// Save copies of values that get consumed but are needed later
	it.copyToTop("jz", "_jz_for_z1cu") // consumed by Z1sq, needed for Z1cu
	it.copyToTop("jz", "_jz_for_z3")   // needed for Z3
	it.copyToTop("jy", "_jy_for_y3")   // consumed by R, needed for Y3
	it.copyToTop("jx", "_jx_for_u1h2") // consumed by H, needed for U1H2

	// Z1sq = jz^2
	bn254FieldSqr(it, "jz", "_Z1sq")

	// Z1cu = _jz_for_z1cu * Z1sq (copy Z1sq for U2)
	it.copyToTop("_Z1sq", "_Z1sq_for_u2")
	bn254FieldMul(it, "_jz_for_z1cu", "_Z1sq", "_Z1cu")

	// U2 = ax * Z1sq_for_u2
	it.copyToTop("ax", "_ax_c")
	bn254FieldMul(it, "_ax_c", "_Z1sq_for_u2", "_U2")

	// S2 = ay * Z1cu
	it.copyToTop("ay", "_ay_c")
	bn254FieldMul(it, "_ay_c", "_Z1cu", "_S2")

	// H = U2 - jx
	bn254FieldSub(it, "_U2", "jx", "_H")

	// R = S2 - jy
	bn254FieldSub(it, "_S2", "jy", "_R")

	// Save copies of H (consumed by H2 sqr, needed for H3 and Z3)
	it.copyToTop("_H", "_H_for_h3")
	it.copyToTop("_H", "_H_for_z3")

	// H2 = H^2
	bn254FieldSqr(it, "_H", "_H2")

	// Save H2 for U1H2
	it.copyToTop("_H2", "_H2_for_u1h2")

	// H3 = H_for_h3 * H2
	bn254FieldMul(it, "_H_for_h3", "_H2", "_H3")

	// U1H2 = _jx_for_u1h2 * H2_for_u1h2
	bn254FieldMul(it, "_jx_for_u1h2", "_H2_for_u1h2", "_U1H2")

	// Save R, U1H2, H3 for Y3 computation
	it.copyToTop("_R", "_R_for_y3")
	it.copyToTop("_U1H2", "_U1H2_for_y3")
	it.copyToTop("_H3", "_H3_for_y3")

	// X3 = R^2 - H3 - 2*U1H2
	bn254FieldSqr(it, "_R", "_R2")
	bn254FieldSub(it, "_R2", "_H3", "_x3_tmp")
	bn254FieldMulConst(it, "_U1H2", 2, "_2U1H2")
	bn254FieldSub(it, "_x3_tmp", "_2U1H2", "_X3")

	// Y3 = R_for_y3*(U1H2_for_y3 - X3) - jy_for_y3*H3_for_y3
	it.copyToTop("_X3", "_X3_c")
	bn254FieldSub(it, "_U1H2_for_y3", "_X3_c", "_u_minus_x")
	bn254FieldMul(it, "_R_for_y3", "_u_minus_x", "_r_tmp")
	bn254FieldMul(it, "_jy_for_y3", "_H3_for_y3", "_jy_h3")
	bn254FieldSub(it, "_r_tmp", "_jy_h3", "_Y3")

	// Z3 = _jz_for_z3 * _H_for_z3
	bn254FieldMul(it, "_jz_for_z3", "_H_for_z3", "_Z3")

	// Rename results to jx/jy/jz
	it.toTop("_X3")
	it.rename("jx")
	it.toTop("_Y3")
	it.rename("jy")
	it.toTop("_Z3")
	it.rename("jz")
}

// bn254BuildJacobianAddAffineInline builds doubling-safe Jacobian mixed-add
// ops for use inside OP_IF. Uses an inner BN254Tracker to leverage the field
// arithmetic helpers.
//
// Stack layout: [..., ax, ay, _k, jx, jy, jz]
// After:        [..., ax, ay, _k, jx', jy', jz']
//
// The standard Jacobian mixed-add formula divides by H = ax*jz^2 - jx, which
// is 0 when the accumulator's affine image equals the base point — a
// deterministic trajectory for certain scalars (k=2, etc.). To handle the
// doubling case, we check H == 0 at runtime and delegate to Jacobian doubling
// of (jx, jy, jz) when it fires. The standard mixed-add runs otherwise.
//
// `strict` additionally requires R == 0, which separates the two cases H == 0
// covers: accumulator == +base (double it) from accumulator == -base (the sum
// is the point at infinity). Without it BOTH went to the doubling branch, so
// accumulator == -base returned -2*base where the answer is O. That is NOT
// unreachable, as an earlier version of this comment claimed: sweeping
// c_i = (k+3r) >> i over k in [0, r-1] puts it at i = 0, k = 0 — and a Groth16
// public input of 0 is entirely ordinary. See bn254_scalar_domain_test.go for
// the sweep and EmitBN254G1ScalarMul for the interval bounds it rests on.
//
// The sweep also shows H == 0 is unreachable at every step EXCEPT i = 0, so
// `strict` is passed only there. Measured on EmitBN254G1ScalarMul: the extra
// R == 0 test (two field multiplications plus copies) is +23 bytes at one step
// and +5,865 bytes across all 255, so paying it everywhere would be ~5.8 KB
// spent re-deciding a branch that provably cannot fire. The cheap H == 0 test
// is kept at i >= 1 as-is rather than removed, because it is the existing
// shape and it costs nothing new.
func bn254BuildJacobianAddAffineInline(e func(StackOp), t *BN254Tracker, strict bool) {
	// Create inner tracker with cloned stack state
	initNm := make([]string, len(t.nm))
	copy(initNm, t.nm)
	it := NewBN254Tracker(initNm, e)
	// Propagate prime-cache state onto the inner tracker. Both the
	// alt-stack variant (primeCacheActive) and the q-at-bottom variant
	// (qAtBottom) emit distinct fetch sequences inside field-arithmetic
	// helpers; without qAtBottom propagation, nested field ops under
	// qAtBottom mode would emit OP_FROMALTSTACK on an empty alt-stack,
	// exploding as "index 0 is invalid for stack size 0" at runtime.
	it.primeCacheActive = t.primeCacheActive
	it.qAtBottom = t.qAtBottom
	it.modThreshold = t.modThreshold
	it.sz = copySizeMap(t.sz)

	// ------------------------------------------------------------------
	// Doubling-case detection: H = ax*jz^2 - jx == 0 ?
	// ------------------------------------------------------------------
	// Compute U2 = ax * jz^2 without consuming jx, jy, or jz, then
	// compare against a fresh copy of jx. Consumes only the copies.
	it.copyToTop("jz", "_jz_chk_in")
	bn254FieldSqr(it, "_jz_chk_in", "_jz_chk_sq")
	if strict {
		// Z1sq is consumed by U2 below; keep a copy for Z1cu.
		it.copyToTop("_jz_chk_sq", "_jz_chk_sq_keep")
	}
	it.copyToTop("ax", "_ax_chk_copy")
	bn254FieldMul(it, "_ax_chk_copy", "_jz_chk_sq", "_u2_chk")
	it.copyToTop("jx", "_jx_chk_copy")
	it.rawBlock([]string{"_u2_chk", "_jx_chk_copy"}, "_h_is_zero", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	})

	condName := "_h_is_zero"
	if strict {
		// R = ay*jz^3 - jy == 0 ? Only H == 0 AND R == 0 means the two
		// operands are the SAME point; H == 0 with R != 0 means they are
		// negatives, whose sum is O — and the standard mixed-add already
		// answers that correctly, with Z3 = jz*H = 0 flowing through the
		// Fermat inverse to the all-zero point.
		it.copyToTop("jz", "_jz_chk_for_cu")
		bn254FieldMul(it, "_jz_chk_for_cu", "_jz_chk_sq_keep", "_z1cu_chk")
		it.copyToTop("ay", "_ay_chk_copy")
		bn254FieldMul(it, "_ay_chk_copy", "_z1cu_chk", "_s2_chk")
		it.copyToTop("jy", "_jy_chk_copy")
		it.rawBlock([]string{"_s2_chk", "_jy_chk_copy"}, "_r_is_zero", func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
		})
		it.toTop("_h_is_zero")
		it.toTop("_r_is_zero")
		it.rawBlock([]string{"_h_is_zero", "_r_is_zero"}, "_dbl_cond", func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
		})
		condName = "_dbl_cond"
	}

	// Move the condition to top so OP_IF can consume it.
	it.toTop(condName)
	it.nm = it.nm[:len(it.nm)-1] // consumed by IF

	// ------------------------------------------------------------------
	// Gather doubling-branch ops
	// ------------------------------------------------------------------
	var doublingOps []StackOp
	doublingEmit := func(op StackOp) { doublingOps = append(doublingOps, op) }
	doublingTracker := NewBN254Tracker(append([]string{}, it.nm...), doublingEmit)
	doublingTracker.primeCacheActive = it.primeCacheActive
	doublingTracker.qAtBottom = it.qAtBottom
	doublingTracker.modThreshold = it.modThreshold
	doublingTracker.sz = copySizeMap(it.sz)
	bn254G1JacobianDouble(doublingTracker)

	// ------------------------------------------------------------------
	// Gather standard-add-branch ops
	// ------------------------------------------------------------------
	var addOps []StackOp
	addEmit := func(op StackOp) { addOps = append(addOps, op) }
	addTracker := NewBN254Tracker(append([]string{}, it.nm...), addEmit)
	addTracker.primeCacheActive = it.primeCacheActive
	addTracker.qAtBottom = it.qAtBottom
	addTracker.modThreshold = it.modThreshold
	addTracker.sz = copySizeMap(it.sz)
	bn254BuildJacobianAddAffineStandard(addTracker)

	// Both branches leave (jx, jy, jz) replacing the originals with the
	// same stack layout.
	it.e(StackOp{Op: "if", Then: doublingOps, Else: addOps})
	it.nm = doublingTracker.nm
	// Size invariant (F-0050): only the branch name list is merged back; the
	// branch trackers' size tables (doublingTracker.sz, addTracker.sz) are
	// discarded, and so is it.sz (the caller keeps its own t.sz). That is safe
	// only while these G1 Jacobian branches produce no flat (deferred-mod)
	// outputs: every field op in them ends in OP_MOD, so they create no tracked
	// entry, and any stale parent entry for a reused name can only
	// over-estimate (an extra reduction, never an under-sized bound). If a
	// flat Fp2/Fp6/Fp12 op is ever emitted inside these branches, its output
	// size must be merged back (max of the two branches) or it is lost.
}

// ===========================================================================
// Point at infinity for the bn254G1Add builtin
// ===========================================================================

// bn254G1InfinityFlag computes `_notinf`, 0 exactly when P == -Q and 1
// otherwise, from px/py/qx/qy WITHOUT consuming them. Call it before
// bn254G1AffineAdd; apply the result with bn254G1MaskInfinity afterwards.
//
// P + (-P) is the point at infinity, which affine x||y cannot represent. This
// codegen already has an encoding for O -- the ALL-ZERO blob, which is what
// bn254G1ScalarMul returns for k = 0 mod r (see
// TestBN254G1ScalarMul_ScalarDomain) and what secp256k1 (ecAffineAdd) and both
// NIST curves (cAffineAdd) return for their own P + (-P). bn254G1Add is a
// general contract-callable builtin, so it owes callers the same answer rather
// than the off-curve blob the unified slope produces there (py + qy == 0 and
// bn254FieldInv is Fermat, so inv(0) = 0). O is not on the curve
// (0^2 != 0^3 + 3), so the documented assert(bn254G1OnCurve(r)) idiom still
// rejects the result, and nothing here adds a failure channel to what is a
// pure value-producing expression.
//
// THE PREDICATE IS px == qx AND py != qy, NOT a zero denominator. BN254 has
// j-invariant 0 with p = 1 mod 3, so F_p holds a primitive cube root of unity
// w and Q = (w*px, -py) is an ordinary point that also zeroes py + qy while
// P + Q is an ordinary point, not O. Masking on the denominator would answer
// "infinity" there: on-curve-looking, plausible, and wrong -- the exact failure
// mode 03f50d48 introduced on the NIST curves and f16790a9 had to undo. That
// case is NOT handled by the unified slope either (0/0, and Fermat gives
// inv(0) = 0, so it yields a wrong but ON-CURVE point); EmitBN254G1Add rejects
// it up front with bn254G1OmegaCollisionVerify (F-091). Testing px == qx ALONE
// would be wrong for the same reason in the other direction: it would swallow
// the doubling case.
//
// This is deliberately NOT inside bn254G1AffineAdd. The Groth16 MSM bind
// (emitG1AffineAddNamed) shares that helper to accumulate vk_x against a
// witness-supplied point, where an accumulator that collapses to the all-zero
// blob would feed an encoding a pairing may read as the identity into the
// verification equation. That path keeps its fail-closed behaviour and its
// bytes unchanged.
func bn254G1InfinityFlag(t *BN254Tracker) {
	t.copyToTop("px", "_inf_px")
	t.copyToTop("qx", "_inf_qx")
	t.rawBlock([]string{"_inf_px", "_inf_qx"}, "_xeq", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	})
	t.copyToTop("py", "_inf_py")
	t.copyToTop("qy", "_inf_qy")
	t.rawBlock([]string{"_inf_py", "_inf_qy"}, "_yeq", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	})
	// cond = xeq AND yeq: 1 when doubling.
	t.copyToTop("_xeq", "_xeq_c")
	t.toTop("_yeq")
	t.rawBlock([]string{"_xeq_c", "_yeq"}, "_cond", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
	})
	// notinf = NOT(xeq - cond): xeq - cond is 1 exactly when px == qx and the
	// points are not equal, i.e. exactly the P == -Q case.
	t.toTop("_xeq")
	t.toTop("_cond")
	t.rawBlock([]string{"_xeq", "_cond"}, "_notinf", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_SUB"})
		e(StackOp{Op: "opcode", Code: "OP_NOT"})
	})
}

// bn254G1OmegaCollisionVerify -- F-091: abort when py + qy == 0 mod p while
// px != qx, reading px/py/qx/qy WITHOUT consuming them.
//
// That input is not P == -Q: it is the omega-partner pair Q = (w*px, -py) or
// (w^2*px, -py), w a primitive cube root of unity (BN254 has j-invariant 0 and
// p = 1 mod 3). Both numerator and denominator of the unified slope vanish,
// Fermat gives inv(0) = 0, and bn254G1AffineAdd returns (-(px+qx), -py): a
// point that satisfies y^2 = x^3 + 3 and is NOT P + Q, so
// assert(bn254G1OnCurve(r)) cannot catch it. Fail closed instead.
//
// The condition is (py + qy mod p != 0) OR (px == qx), so every case the
// builtin answers correctly keeps its answer: general addition (nonzero
// denominator), doubling and P == -Q (px == qx; the latter is then masked to
// the all-zero O by bn254G1MaskInfinity). O + Q and Q + O with Q on the curve
// pass too (y == 0 only at O), and bn254G1SaveIdentitySum answers them.
//
// Lives in the builtin entry point only, like the infinity mask. The Groth16
// MSM bind shares bn254G1AffineAdd but cannot represent O at all, so it
// refuses every py + qy == 0 step instead (emitG1AffineAddNamed, GK-BUG-007).
func bn254G1OmegaCollisionVerify(t *BN254Tracker) {
	t.copyToTop("px", "_om_px")
	t.copyToTop("qx", "_om_qx")
	t.rawBlock([]string{"_om_px", "_om_qx"}, "_om_xeq", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	})
	t.copyToTop("py", "_om_py")
	t.copyToTop("qy", "_om_qy")
	bn254FieldAdd(t, "_om_py", "_om_qy", "_om_den")
	t.rawBlock([]string{"_om_xeq", "_om_den"}, "", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLOR"})
		e(StackOp{Op: "opcode", Code: "OP_VERIFY"})
	})
}

// bn254G1MaskInfinity zeroes rx and ry when `_notinf` is 0, consuming it.
//
// The mask is a bare OP_MUL with no reduction: rx, ry are already in [0, p)
// and notinf is 0 or 1, so the product is canonical either way.
func bn254G1MaskInfinity(t *BN254Tracker) {
	t.toTop("rx")
	t.copyToTop("_notinf", "_notinf_x")
	t.rawBlock([]string{"rx", "_notinf_x"}, "rx", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_MUL"})
	})
	t.toTop("ry")
	t.toTop("_notinf")
	t.rawBlock([]string{"ry", "_notinf"}, "ry", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_MUL"})
	})
}

// bn254G1SaveIdentitySum -- F-0084: the point at infinity as an OPERAND of the
// bn254G1Add builtin. Reads px/py/qx/qy WITHOUT consuming them. Call it after
// bn254G1InfinityFlag and before bn254G1AffineAdd, which consumes them.
//
// O is the all-zero blob, and this codegen produces it itself (P + (-P), and
// bn254G1ScalarMul for k = 0 mod r). The unified slope has no case for it: for
// O + Q it gives s = qx^2/qy and a point that is not on the curve. When at
// least one operand is O, its coordinates are 0, so the plain integer sum
// (px + qx, py + qy) IS the other operand, already in [0, p); O + O gives O.
//
//	_bothfin = (px OR py) AND (qx OR qy)     1 when neither operand is O
//	_idx     = (px + qx) * NOT _bothfin      the answer if one is O, else 0
//	_idy     = (py + qy) * NOT _bothfin
//	_notinf  = _notinf AND _bothfin          drops the slope result if one is O
//
// bn254G1MaskInfinity then zeroes rx/ry and bn254G1AddIdentitySum adds the two
// saved values, so exactly one term is nonzero. Both coordinates are tested:
// only x == 0 AND y == 0 is O.
//
// It is in the builtin entry point only, for the reason given at
// bn254G1InfinityFlag: bn254G1AffineAdd is shared with the Groth16 MSM bind.
func bn254G1SaveIdentitySum(t *BN254Tracker) {
	t.copyToTop("px", "_id_px")
	t.copyToTop("py", "_id_py")
	t.rawBlock([]string{"_id_px", "_id_py"}, "_pfin", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLOR"})
	})
	t.copyToTop("qx", "_id_qx")
	t.copyToTop("qy", "_id_qy")
	t.rawBlock([]string{"_id_qx", "_id_qy"}, "_qfin", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLOR"})
	})
	t.rawBlock([]string{"_pfin", "_qfin"}, "_bothfin", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
	})

	saveSum := func(pName, qName, resultName string) {
		t.copyToTop(pName, "_id_p")
		t.copyToTop(qName, "_id_q")
		t.rawBlock([]string{"_id_p", "_id_q"}, "_id_sum", func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_ADD"})
		})
		t.copyToTop("_bothfin", "_id_bf")
		t.rawBlock([]string{"_id_sum", "_id_bf"}, resultName, func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_NOT"})
			e(StackOp{Op: "opcode", Code: "OP_MUL"})
		})
	}
	saveSum("px", "qx", "_idx")
	saveSum("py", "qy", "_idy")

	t.toTop("_notinf")
	t.toTop("_bothfin")
	t.rawBlock([]string{"_notinf", "_bothfin"}, "_notinf", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
	})
}

// bn254G1AddIdentitySum adds the values bn254G1SaveIdentitySum saved to rx and
// ry, consuming them. Call it after bn254G1MaskInfinity. No reduction: one term
// of each sum is 0 and the other is in [0, p).
func bn254G1AddIdentitySum(t *BN254Tracker) {
	t.toTop("rx")
	t.toTop("_idx")
	t.rawBlock([]string{"rx", "_idx"}, "rx", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
	})
	t.toTop("ry")
	t.toTop("_idy")
	t.rawBlock([]string{"ry", "_idy"}, "ry", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
	})
}

// ===========================================================================
// G1 point negation
// ===========================================================================

// bn254G1Negate negates a point: (x, p - y).
func bn254G1Negate(t *BN254Tracker, pointName, resultName string) {
	bn254DecomposePoint(t, pointName, "_nx", "_ny")
	// R-141: bn254ComposePoint below is documented as requiring [0, p-1] and
	// does not check, so without this the negation of a non-canonical point
	// re-emitted its x half verbatim -- a value builtin PRODUCING a blob that
	// is not a point.
	bn254EmitCoordCanonVerify(t, "_nx", "_ny")
	// Use bn254FieldNeg which already handles prime caching
	bn254FieldNeg(t, "_ny", "_neg_y")
	bn254ComposePoint(t, "_nx", "_neg_y", resultName)
}

// ===========================================================================
// Public emit functions -- entry points called from stack.go
// ===========================================================================

// bn254EmitFieldCanonVerify -- F-196: every operand of the five public BN254
// scalar-field entry points must BE a field element, aborting form. The R-119
// gate (bbEmitCanonVerify) for this field: before it, bn254FieldAdd(-1, 0)
// returned -1, because bn254FieldModPositive reduces with a bare OP_MOD that
// keeps the dividend's sign, and bn254FieldAdd(p, 0) accepted p as a second
// spelling of 0. Reject rather than reduce, on the INPUT, on the public entry
// points only -- the internal helpers run inside the Groth16 / pairing code on
// values that are canonical by construction or validated by their own
// preambles. Emitted before PushPrimeCache, so the alt-stack is untouched.
func bn254EmitFieldCanonVerify(t *BN254Tracker, names ...string) {
	for _, n := range names {
		t.copyToTop(n, "_bn_fcv")
		t.rawBlock([]string{"_bn_fcv"}, "", func(e func(StackOp)) {
			e(StackOp{Op: "push", Value: PushValue{Kind: "bigint", BigInt: big.NewInt(0)}})
			e(StackOp{Op: "push", Value: PushValue{Kind: "bigint", BigInt: new(big.Int).Set(bn254FieldP)}})
			e(StackOp{Op: "opcode", Code: "OP_WITHIN"})
			e(StackOp{Op: "opcode", Code: "OP_VERIFY"})
		})
	}
}

// EmitBN254FieldAdd emits BN254 field addition.
// Stack in: [..., a, b] (b on top)
// Stack out: [..., (a + b) mod p]
func EmitBN254FieldAdd(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"a", "b"}, emit)
	bn254EmitFieldCanonVerify(t, "a", "b")
	t.PushPrimeCache()
	bn254FieldAdd(t, "a", "b", "result")
	t.PopPrimeCache()
}

// EmitBN254FieldSub emits BN254 field subtraction.
// Stack in: [..., a, b] (b on top)
// Stack out: [..., (a - b) mod p]
func EmitBN254FieldSub(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"a", "b"}, emit)
	bn254EmitFieldCanonVerify(t, "a", "b")
	t.PushPrimeCache()
	bn254FieldSub(t, "a", "b", "result")
	t.PopPrimeCache()
}

// EmitBN254FieldMul emits BN254 field multiplication.
// Stack in: [..., a, b] (b on top)
// Stack out: [..., (a * b) mod p]
func EmitBN254FieldMul(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"a", "b"}, emit)
	bn254EmitFieldCanonVerify(t, "a", "b")
	t.PushPrimeCache()
	bn254FieldMul(t, "a", "b", "result")
	t.PopPrimeCache()
}

// EmitBN254FieldInv emits BN254 field multiplicative inverse.
// Stack in: [..., a]
// Stack out: [..., a^(p-2) mod p]
func EmitBN254FieldInv(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"a"}, emit)
	bn254EmitFieldCanonVerify(t, "a")
	t.PushPrimeCache()
	bn254FieldInv(t, "a", "result")
	t.PopPrimeCache()
}

// EmitBN254FieldNeg emits BN254 field negation.
// Stack in: [..., a]
// Stack out: [..., (p - a) mod p]
func EmitBN254FieldNeg(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"a"}, emit)
	bn254EmitFieldCanonVerify(t, "a")
	t.PushPrimeCache()
	bn254FieldNeg(t, "a", "result")
	t.PopPrimeCache()
}

// bn254EmitPointLengthGate -- R-141, CLAMPING form, the BN254 twin of
// ecEmitPointLengthGate in ec.go. Leaves [flag, clamped] on the tracker, where
// clamped is the value forced to exactly `want` bytes and flag is
// OP_SIZE(v) == want. Used by EmitBN254G1OnCurve, whose whole job is to answer
// "is this an acceptable point?" over untrusted bytes: for a wrong-length blob
// the correct answer is FALSE, not an aborted script.
func bn254EmitPointLengthGate(t *BN254Tracker, name string, want int, flagName string) {
	t.toTop(name)
	t.rawBlock([]string{name}, "", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_SIZE"})
		e(StackOp{Op: "push", Value: bigIntPush(int64(want))})
		e(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
		e(StackOp{Op: "swap"})
		e(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: make([]byte, want)}})
		e(StackOp{Op: "opcode", Code: "OP_CAT"})
		e(StackOp{Op: "push", Value: bigIntPush(int64(want))})
		e(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		e(StackOp{Op: "drop"})
	})
	t.nm = append(t.nm, flagName)
	t.nm = append(t.nm, name)
}

// bn254EmitCoordCanonVerify -- R-141: a BN254 G1 Point's two coordinates must
// be FIELD ELEMENTS, aborting form. The direct analogue of
// ecEmitCoordCanonVerify (R-117), and the placement decision is the same one,
// re-derived for this curve rather than copied.
//
// bn254DecomposePoint BIN2NUMs each half as an UNSIGNED integer, so any value
// that fits 32 bytes is accepted. On BN254 that is wider than on secp256k1:
// p is ~2^253.6, so x + p < 2^256 for EVERY x < p -- the alias exists for every
// point on the curve, not just the small-x ones. Measured on the go-sdk
// interpreter before this gate, with G = (1, 2):
//
//	bn254G1OnCurve(G)            -> 1
//	bn254G1OnCurve((1+p) || 2)   -> 1      <- the bug
//	bn254G1OnCurve(1 || (2+p))   -> 1      <- the bug
//	bn254G1OnCurve(G || 0xff)    -> 1      <- the width bug, same call
//
// WHY THE VALUE BUILTINS ABORT AND THE PREDICATE DOES NOT. Unlike secp256k1's
// affineAdd, BN254's adder is NOT fooled into a wrong answer by the alias --
// measured, bn254G1Add(G, (1+p)||2) returns the correct 2G, because
// bn254G1InfinityFlag reduces before it compares. So the argument for gating
// the value builtins here is not "it computes the wrong point"; it is that
// bn254ComposePoint's own contract says "Callers must ensure x and y are valid
// field elements in [0, p-1]. This function does not validate input range", and
// bn254G1Negate hands it the RAW decomposed x. Before this gate,
// bn254G1Negate((1+p) || 2) returned a 64-byte blob whose x half is x + p: a
// value builtin PRODUCING a non-canonical point, which then flows into the next
// builtin as if it were one. Rejecting keeps the predicate and the value
// builtins agreeing about what a point is -- the split-brain this branch keeps
// finding -- and matches the policy CL-BUG-095 set for the width.
//
// DELIBERATELY NOT folded into bn254DecomposePoint, for R-117's reason: that
// helper also runs inside EmitBN254G1OnCurve, which must return FALSE for a
// non-canonical blob rather than abort, and inside the Groth16 / pairing
// preambles, whose input-validation policy is decided in
// bn254_point_validation.go and is not this commit's to change.
//
// x and y are unsigned by construction, so "< p" is the whole check.
func bn254EmitCoordCanonVerify(t *BN254Tracker, xName, yName string) {
	t.copyToTop(xName, "_cc_x")
	bn254PushFieldP(t, "_cc_px")
	t.rawBlock([]string{"_cc_x", "_cc_px"}, "_cc_xok", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	})
	t.copyToTop(yName, "_cc_y")
	bn254PushFieldP(t, "_cc_py")
	t.rawBlock([]string{"_cc_y", "_cc_py"}, "_cc_yok", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	})
	t.rawBlock([]string{"_cc_xok", "_cc_yok"}, "", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
		e(StackOp{Op: "opcode", Code: "OP_VERIFY"})
	})
}

// bn254EmitPointGate -- F-0063, the BN254 twin of ecEmitPointGate (R-157) in
// ec.go: the base point of the scalar ladder must be ON the curve or be the
// all-zero O. ABORTS otherwise. Reads xName/yName WITHOUT consuming them.
//
// The ladder computes ((k mod r) + 3r)*P. The +3r is a no-op only when ord(P)
// divides r. G1 has cofactor 1, so that holds for every curve point and for no
// other point: an off-curve P lies on another curve y^2 = x^3 + b' of unrelated
// order, and the ladder returned a different point. For P = (x, 0), of order 2
// there, it returned O for every k, so a check like s*G == R + e*P passed for
// any e without the discrete log of P.
//
// O is exempt because the builtins produce it (k = 0 mod r, P + (-P)) and it is
// not on the curve. k*O is O.
//
// The caller runs bn254EmitCoordCanonVerify first, so x and y are in [0, p) and
// x == 0 AND y == 0 is exactly the all-zero blob.
//
// Only the builtin calls this. The Groth16 MSM ladder (emitG1ScalarMulNamed)
// multiplies IC points that are constants of the verifying key.
func bn254EmitPointGate(t *BN254Tracker, xName, yName string) {
	// lhs = y^2
	t.copyToTop(yName, "_pg_y")
	bn254FieldSqr(t, "_pg_y", "_pg_y2")
	// rhs = x^3 + 3
	t.copyToTop(xName, "_pg_x")
	bn254FieldSqr(t, "_pg_x", "_pg_x2")
	t.copyToTop(xName, "_pg_xc")
	bn254FieldMul(t, "_pg_x2", "_pg_xc", "_pg_x3")
	t.pushInt("_pg_three", 3) // b = 3 for BN254
	bn254FieldAdd(t, "_pg_x3", "_pg_three", "_pg_rhs")
	t.rawBlock([]string{"_pg_y2", "_pg_rhs"}, "_pg_on", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	})
	// isO = NOT (x OR y)
	t.copyToTop(xName, "_pg_xz")
	t.copyToTop(yName, "_pg_yz")
	t.rawBlock([]string{"_pg_xz", "_pg_yz"}, "_pg_isO", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLOR"})
		e(StackOp{Op: "opcode", Code: "OP_NOT"})
	})
	t.rawBlock([]string{"_pg_on", "_pg_isO"}, "", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLOR"})
		e(StackOp{Op: "opcode", Code: "OP_VERIFY"})
	})
}

// EmitBN254G1Add adds two BN254 G1 points. The all-zero O is the identity.
// Stack in: [point_a, point_b] (b on top)
// Stack out: [result_point]
func EmitBN254G1Add(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"_pa", "_pb"}, emit)
	t.PushPrimeCache()
	bn254DecomposePoint(t, "_pa", "px", "py")
	bn254DecomposePoint(t, "_pb", "qx", "qy")
	// R-141: both points must be canonical before anything consumes them.
	bn254EmitCoordCanonVerify(t, "px", "py")
	bn254EmitCoordCanonVerify(t, "qx", "qy")
	// F-091: the omega-partner 0/0 slope fails closed.
	bn254G1OmegaCollisionVerify(t)
	// The flag must be computed BEFORE the add: bn254G1AffineAdd consumes
	// px/py/qx/qy.
	bn254G1InfinityFlag(t)
	// F-0084: an operand that is O gives the other operand.
	bn254G1SaveIdentitySum(t)
	bn254G1AffineAdd(t)
	bn254G1MaskInfinity(t)
	bn254G1AddIdentitySum(t)
	bn254ComposePoint(t, "rx", "ry", "_result")
	t.PopPrimeCache()
}

// bn254EmitScalarReduce reduces a scalar to [0, r-1]: ((k mod r) + r) mod r.
//
// OP_MOD takes the sign of the DIVIDEND, so `k mod r` alone lands in (-r, r);
// the `+ r, mod r` normalises the negative half. One push of r covers both
// reductions — the same shape as emitScalarReduce in ec.go and
// cEmitScalarReduce in p256_p384.go, neither of whose numbers carry here (see
// EmitBN254G1ScalarMul for the BN254 interval bounds).
//
// Without it the ladder below is correct only while 2^255 <= k + 3r < 2^256.
// A scalar >= 2^256 - 3r (about 2.2902*r) sets bit 256, which the loop never
// reads, and one <= -r drops k' under 2^255, invalidating the accumulator seed;
// either way the ladder returns a DIFFERENT multiple of P rather than failing.
// In Groth16 the scalars are the caller-supplied PUBLIC INPUTS of
// vk_x = IC[0] + sum(IC[i] * pub_i), so the domain is attacker-chosen.
func bn254EmitScalarReduce(t *BN254Tracker, kName, resultName string) {
	t.pushBigInt("_r_red", bn254CurveR)
	t.rawBlock([]string{kName, "_r_red"}, resultName, func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_2DUP"})
		e(StackOp{Op: "opcode", Code: "OP_MOD"})
		e(StackOp{Op: "rot"})
		e(StackOp{Op: "drop"})
		e(StackOp{Op: "over"})
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
		e(StackOp{Op: "swap"})
		e(StackOp{Op: "opcode", Code: "OP_MOD"})
	})
}

// EmitBN254G1ScalarMul performs scalar multiplication P * k on BN254 G1.
// Stack in: [point, scalar] (scalar on top)
// Stack out: [result_point]
//
// ABORTS unless the point is on the curve or is the all-zero O
// (bn254EmitPointGate).
//
// Uses 255-iteration double-and-add with Jacobian coordinates.
// k' = k + 3*r guarantees bit 255 is set (r is the curve order).
//
// THE INTERVAL BOUNDS ARE BN254'S OWN — the secp256k1 / NIST numbers do NOT
// carry, because r is 254 bits here against 256 there:
//
//	r.bit_length  = 254        3r.bit_length  = 256
//	3r >= 2^255                4r-1 < 2^256
//
// so for k in [0, r-1] bit 255 of k' is always set and nothing above it ever
// is: seed the accumulator at bit 255, iterate bits 254..0, 255 iterations.
// (secp256k1 offsets by 3n with n 256 bits, giving a 258-bit 3n, a bit-257
// seed and 257 iterations.) Adding 3r preserves the point: 3r = 0 mod r.
//
// Everything here is conditioned on k in [0, r-1], which is why the reduce
// above runs first. Any change to the offset, the iteration count or the
// reduce invalidates the bounds and must redo them.
func EmitBN254G1ScalarMul(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"_pt", "_k"}, emit)
	t.PushPrimeCache()
	// Decompose to affine base point
	bn254DecomposePoint(t, "_pt", "ax", "ay")
	// R-141: the ladder's base point must be canonical.
	bn254EmitCoordCanonVerify(t, "ax", "ay")
	// F-0063: it must also be on the curve, or be O.
	bn254EmitPointGate(t, "ax", "ay")

	// Reduce first: the +3r trick below is only sound for k in [0, r-1], and
	// the scalar is caller input.
	t.toTop("_k")
	bn254EmitScalarReduce(t, "_k", "_kr")
	t.rename("_k")

	// k' = k + 3r: guarantees bit 255 is set.
	t.toTop("_k")
	t.pushBigInt("_r1", bn254CurveR)
	t.rawBlock([]string{"_k", "_r1"}, "_kr1", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
	})
	t.pushBigInt("_r2", bn254CurveR)
	t.rawBlock([]string{"_kr1", "_r2"}, "_kr2", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
	})
	t.pushBigInt("_r3", bn254CurveR)
	t.rawBlock([]string{"_kr2", "_r3"}, "_kr3", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_ADD"})
	})
	t.rename("_k")

	// Init accumulator = P (bit 255 of k+3r is always 1)
	t.copyToTop("ax", "jx")
	t.copyToTop("ay", "jy")
	t.pushInt("jz", 1)

	// 255 iterations: bits 254 down to 0
	for bit := 254; bit >= 0; bit-- {
		// Double accumulator
		bn254G1JacobianDouble(t)

		// Extract bit: (k >> bit) & 1, using OP_RSHIFTNUM / OP_2DIV
		t.copyToTop("_k", "_k_copy")
		if bit == 1 {
			// Single-bit shift: OP_2DIV (no push needed)
			t.rawBlock([]string{"_k_copy"}, "_shifted", func(e func(StackOp)) {
				e(StackOp{Op: "opcode", Code: "OP_2DIV"})
			})
		} else if bit > 1 {
			// Multi-bit shift: push shift amount, OP_RSHIFTNUM
			t.pushInt("_shift", int64(bit))
			t.rawBlock([]string{"_k_copy", "_shift"}, "_shifted", func(e func(StackOp)) {
				e(StackOp{Op: "opcode", Code: "OP_RSHIFTNUM"})
			})
		} else {
			t.rename("_shifted")
		}
		t.pushInt("_two", 2)
		t.rawBlock([]string{"_shifted", "_two"}, "_bit", func(e func(StackOp)) {
			e(StackOp{Op: "opcode", Code: "OP_MOD"})
		})

		// Move _bit to TOS and remove from tracker BEFORE generating add ops,
		// because OP_IF consumes _bit and the add ops run with _bit already gone.
		t.toTop("_bit")
		t.nm = t.nm[:len(t.nm)-1] // _bit consumed by IF
		var addOps []StackOp
		addEmit := func(op StackOp) { addOps = append(addOps, op) }
		// Only the LAST step can be handed accumulator == -base (k = 0 mod r);
		// see bn254BuildJacobianAddAffineInline for why the strict H == 0 AND
		// R == 0 test is paid there and nowhere else.
		bn254BuildJacobianAddAffineInline(addEmit, t, bit == 0)
		emit(StackOp{Op: "if", Then: addOps, Else: []StackOp{}})
	}

	// Convert Jacobian to affine
	bn254G1JacobianToAffine(t, "_rx", "_ry")

	// Clean up base point and scalar
	t.toTop("ax")
	t.drop()
	t.toTop("ay")
	t.drop()
	t.toTop("_k")
	t.drop()

	// Compose result
	bn254ComposePoint(t, "_rx", "_ry", "_result")
	t.PopPrimeCache()
}

// EmitBN254G1Negate negates a BN254 G1 point (x, p - y).
// Stack in: [point]
// Stack out: [negated_point]
func EmitBN254G1Negate(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"_pt"}, emit)
	t.PushPrimeCache()
	bn254G1Negate(t, "_pt", "_result")
	t.PopPrimeCache()
}

// EmitBN254G1OnCurve checks if point is on BN254 G1 (y^2 = x^3 + 3 mod p).
// Stack in: [point]
// Stack out: [boolean]
func EmitBN254G1OnCurve(emit func(StackOp)) {
	t := NewBN254Tracker([]string{"_pt"}, emit)
	t.PushPrimeCache()

	// R-141: width. `bn254G1OnCurve(G || 0xff)` returned TRUE -- the OP_SPLIT
	// at 32 inside the decomposer discarded the surplus byte. Clamp and
	// remember the width rather than abort, because this predicate must stay
	// TOTAL; the flag is ANDed into the result at the end. Same shape as
	// EmitEcOnCurve's CL-BUG-095 gate. Clamping here also means the aborting
	// verify now inside bn254DecomposePoint can never fire on this path.
	bn254EmitPointLengthGate(t, "_pt", 64, "_len_ok")

	bn254DecomposePoint(t, "_pt", "_x", "_y")

	// R-141: coordinate canonicity. The decomposer BIN2NUMs each coordinate as
	// an unsigned value that may be >= p, and every field operation below
	// silently reduces mod p, so a non-canonical ENCODING of a real point
	// passed. p is ~2^253.6 here, so x + p < 2^256 for EVERY x < p: unlike
	// secp256k1, the alias exists for every point on the curve. Measured with
	// G = (1, 2), before this gate: onCurve((1+p) || 2) and onCurve(1 || (2+p))
	// both returned 1. Reject it -- require x < p AND y < p -- and AND the
	// result in at the end so the predicate still returns a boolean.
	t.copyToTop("_x", "_x_lt")
	bn254PushFieldP(t, "_p_for_x")
	t.rawBlock([]string{"_x_lt", "_p_for_x"}, "_x_canon", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	})
	t.copyToTop("_y", "_y_lt")
	bn254PushFieldP(t, "_p_for_y")
	t.rawBlock([]string{"_y_lt", "_p_for_y"}, "_y_canon", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	})
	t.toTop("_x_canon")
	t.toTop("_y_canon")
	t.rawBlock([]string{"_x_canon", "_y_canon"}, "_canon", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
	})

	// lhs = y^2
	bn254FieldSqr(t, "_y", "_y2")

	// rhs = x^3 + 3
	t.copyToTop("_x", "_x_copy")
	bn254FieldSqr(t, "_x", "_x2")
	bn254FieldMul(t, "_x2", "_x_copy", "_x3")
	t.pushInt("_three", 3) // b = 3 for BN254
	bn254FieldAdd(t, "_x3", "_three", "_rhs")

	// Compare
	t.toTop("_y2")
	t.toTop("_rhs")
	t.rawBlock([]string{"_y2", "_rhs"}, "_curve_eq", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_EQUAL"})
	})

	// on-curve = right width AND canonical AND curve-equation
	t.toTop("_canon")
	t.toTop("_curve_eq")
	t.rawBlock([]string{"_canon", "_curve_eq"}, "_eq_ok", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
	})
	t.toTop("_len_ok")
	t.toTop("_eq_ok")
	t.rawBlock([]string{"_len_ok", "_eq_ok"}, "_result", func(e func(StackOp)) {
		e(StackOp{Op: "opcode", Code: "OP_BOOLAND"})
	})
	t.PopPrimeCache()
}
