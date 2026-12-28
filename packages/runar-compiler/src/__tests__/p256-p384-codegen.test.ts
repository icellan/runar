import { describe, it, expect } from 'vitest';
import {
  emitP256Add,
  emitP256Mul,
  emitP256MulGen,
  emitP256Negate,
  emitP256OnCurve,
  emitP256EncodeCompressed,
  emitVerifyECDSA_P256,
  emitP384Add,
  emitP384Mul,
  emitP384MulGen,
  emitP384Negate,
  emitP384OnCurve,
  emitP384EncodeCompressed,
  emitVerifyECDSA_P384,
} from '../passes/p256-p384-codegen.js';
import type { StackOp } from '../ir/index.js';

// ---------------------------------------------------------------------------
// Op-count goldens for the NIST P-256 / P-384 emitters (T-006).
//
// The p256-primitives / p256-wallet / p384-primitives / p384-wallet
// conformance fixtures exercise these builtins end-to-end across all 7 tiers,
// but the TS tier had no *localized* unit test pinning the emit output — a
// TS-side codegen regression would only surface as a whole-suite conformance
// hex mismatch. These goldens lock the exact size of each emitter's op TREE —
// `if` bodies included, see countOpTree — so a regression fails here, naming
// the emitter. They match the Go peer goldens in
// compilers/go/codegen/crypto_codegen_test.go (same constant templates).
// Update them only alongside a deliberate codegen change.
// ---------------------------------------------------------------------------

/**
 * Total number of StackOps in `ops`, INCLUDING the bodies of `if` ops.
 *
 * A flat `ops.length` cannot see inside a branch, so any emitter whose work
 * sits in an `if` body — the scalar ladders emit 257 / 385 conditional
 * additions, WOTS+ and SLH-DSA are almost entirely conditional — reports a
 * count that barely moves no matter what the branch contains. Adding +1.3 KB
 * of script inside the ladder's last step left the `p256Mul` / `p384Mul`
 * goldens byte-identical. Recursing is what makes the golden a gate.
 */
function countOpTree(ops: StackOp[]): number {
  let total = 0;
  for (const op of ops) {
    total++;
    if (op.op === 'if') {
      total += countOpTree(op.then);
      total += countOpTree(op.else ?? []);
    }
  }
  return total;
}

function countOps(fn: (emit: (op: StackOp) => void) => void): number {
  const ops: StackOp[] = [];
  fn((op: StackOp) => ops.push(op));
  return countOpTree(ops);
}

describe('NIST P-256 / P-384 codegen — op-count goldens (T-006)', () => {
  // Deltas from the P == -Q fix and the decompression guard, decomposed so a
  // future reader can tell a port bug from an expected move:
  //
  //   pNNNAdd            +21 ops — the (py == qy) conjunct and the notinf mask.
  //   verifyECDSA_P256   +85 ops = 52 + 33
  //   verifyECDSA_P384  +339 ops = 52 + 287
  //
  //   52 is curve-INDEPENDENT: 21 for the affine-add mask (verifyECDSA calls
  //   cAffineAdd once, for R1 + R2), plus the residue check, the x < p check,
  //   the altstack stash and the closing OP_BOOLAND. Both curves pay exactly
  //   52, which is what makes it structural.
  //
  //   The remainder is one op per SET BIT of (p+1)/4, minus the MSB that seeds
  //   the loop rather than stepping it: popcount is 34 on P-256 and 288 on
  //   P-384, giving 33 and 287. Cause: `_dk_y2_keep` now sits under `_dk_y2`
  //   for the whole of cFieldPow, pushing that loop's copyToTop(base) from
  //   depth 1 (a 1-op OP_OVER) to depth 2 (push + OP_PICK).
  //
  // In BYTES there are two figures, and they differ by 3 — do not treat either
  // as wrong. Emitting the primitive STANDALONE through emitMethod costs
  // +151 (P-256) / +437 (P-384). One call site inside a compiled contract costs
  // +148 / +434, because the peephole optimizer folds three more bytes at the
  // boundary with the surrounding contract code; that is what the p256-wallet
  // and p384-wallet golden deltas show. Either way it is +0.015% / +0.022% of a
  // 0.96 MB / 1.96 MB script, so the simple `_dk_y2_keep` placement was kept
  // over stashing the copy on the altstack to avoid the depth shift.
  //
  // See the Zig-divergence note in ec.test.ts: these are pre-peephole OP
  // counts, not bytes, and the Zig peer's goldens legitimately differ.
  //
  // Second move, the argument-validation fix (universal forgery — see
  // cEmitSigRangeGate and docs/audit/2026-08-ec-degenerate-cases.md):
  //
  //   verifyECDSA_P256  +58 ops
  //   verifyECDSA_P384  +58 ops
  //
  //   +58 is curve-INDEPENDENT because every added op is a fixed-shape gate,
  //   not a per-bit loop: 2 x 10 for the `_sig` / `_pk` length clamps, 1 for
  //   their OP_BOOLAND, 26 for the (r, s) range gate (2 x {OP_0NOTEQUAL, a
  //   copy, an n push, OP_LESSTHAN, OP_BOOLAND} plus roll/pick bookkeeping and
  //   the joining OP_BOOLAND), 8 for the SEC1 prefix test and its fold-in, and
  //   4 for collapsing the three verdicts into `_input_ok`. The two curves
  //   differ only in the SIZE of the constants pushed, which op counts cannot
  //   see. In bytes it is +225 (P-256) / +306 (P-384) standalone, the gap being
  //   the wider n pushes (2 x 48 vs 2 x 32 bytes) and the wider clamp pads
  //   (96 + 49 vs 64 + 33) — 0.023% / 0.015% of the whole script.
  // Third move, R-052 / CL-BUG-095 — the Point WIDTH gate. A P256Point is 64
  // bytes and a P384Point is 96, by definition, and NOTHING checked either, so
  // `p256OnCurve(G || 0xff)` returned TRUE and `pNNNEncodeCompressed` took its
  // parity bit from the caller's appended byte. Every delta is curve-
  // INDEPENDENT, which is what makes it a structural gate rather than a
  // per-bit loop — the two curves pay exactly the same:
  //
  //   pNNNAdd             +6  — two cDecomposePoint call sites, 3 ops each
  //                             (OP_SIZE, push 2*coordBytes, OP_NUMEQUALVERIFY).
  //   pNNNMul/MulGen/Negate +3 — one call site.
  //   pNNNOnCurve        +15  — 9 for the clamp-and-flag gate, 3 for the
  //                             cDecomposePoint gate, 1 for the OP_BOOLAND
  //                             folding `_len_ok` into the verdict, 2 for the
  //                             rolls. It CLAMPS rather than aborts because it
  //                             is the predicate contracts gate untrusted
  //                             points on; `false` is the right answer.
  //   verifyECDSA_PNNN   +12  — four internal cDecomposePoint call sites.
  //
  // pNNNEncodeCompressed stayed at 16 here: +3 for the gate, -3 because the fixed-
  // offset parity read (push coordBytes-1, OP_SPLIT, OP_NIP) replaces a 6-op
  // OP_SIZE/push/OP_SUB/OP_SPLIT/OP_SWAP/OP_DROP sequence. Net zero ops,
  // different bytes.
  // Fourth move, R-053 / CL-BUG-096 — the infinity-operand case of the affine
  // adder. Exactly +50 on pNNNAdd and on verifyECDSA_PNNN (which calls
  // cAffineAdd once, for R1 + R2), and +0 on everything else, because the
  // branch-free three-way select lives entirely inside cAffineAdd. It is +50
  // rather than +52 because it SUBSUMES the two standalone `notinf` OP_MULs it
  // replaces. Curve-INDEPENDENT again, for the same reason as the width gate:
  // it is a fixed-shape select, not a per-bit loop.
  const goldens: Array<[name: string, fn: (emit: (op: StackOp) => void) => void, expected: number]> = [
    // R-117, the COORDINATE-CANONICITY gate. pNNNAdd +18, pNNNMul +8, pNNNMulGen +8,
    // pNNNNegate +8 -- the same shape as secp256k1's, because cEmitCoordCanonVerify
    // is the same 8 ops (two picks, two pushes of p, two OP_LESSTHANs, OP_BOOLAND,
    // OP_VERIFY) and the Add gates two points. pNNNOnCurve and
    // pNNNEncodeCompressed are +0: the predicate must stay TOTAL. verifyECDSA_*
    // is +0 TOO, and that is the load-bearing part -- cEmitMul takes a
    // verifyCanonical flag that is FALSE on the ECDSA path, because
    // decompressPubKey and cEmitSigRangeGate have already decided attacker-chosen
    // bytes must return false from a total boolean builtin rather than abort.
    // N-252, the y = 0 tangent guard: pNNNAdd +12 (three picks + OP_SWAP OP_NOT OP_BOOLAND OP_BOOLAND OP_NOT OP_VERIFY); verifyECDSA_* +0, it does not take the guard.
    ['p256Add',               emitP256Add,                6749],
    // R-157, the pNNNMul ON-CURVE-OR-INFINITY gate: p256Mul 140047 -> 140620 (+573),
    // p256MulGen +573, p384Mul 211189 -> 211986 (+797), p384MulGen +797. Same shape as
    // secp256k1's, with each curve's own on-curve body; the two curves differ only
    // because their on-curve bodies do. pNNNAdd / pNNNNegate / pNNNOnCurve /
    // pNNNEncodeCompressed are +0, and so is verifyECDSA_pNNN — the gate is at the
    // PUBLIC pNNNMul entry point, NOT inside cEmitMul, because verifyECDSA shares that
    // ladder and must return false rather than abort on attacker-chosen bytes.
    ['p256Mul',               emitP256Mul,              140620],
    ['p256MulGen',            emitP256MulGen,           140622],
    ['p256Negate',            emitP256Negate,              956],
    ['p256OnCurve',           emitP256OnCurve,             574],
    // F-0044, the coordinate-canonicity gate: p256EncodeCompressed 16 -> 491 and
    // p384EncodeCompressed 16 -> 715 (a copy of the point is decomposed and gated).
    ['p256EncodeCompressed',  emitP256EncodeCompressed,    491],
    ['verifyECDSA_P256',      emitVerifyECDSA_P256,     297393],
    ['p384Add',               emitP384Add,               11555],
    ['p384Mul',               emitP384Mul,              211986],
    ['p384MulGen',            emitP384MulGen,           211988],
    ['p384Negate',            emitP384Negate,             1404],
    ['p384OnCurve',           emitP384OnCurve,             798],
    ['p384EncodeCompressed',  emitP384EncodeCompressed,    715],
    ['verifyECDSA_P384',      emitVerifyECDSA_P384,     453369],
  ];

  for (const [name, fn, expected] of goldens) {
    it(`${name} op count is ${expected}`, () => {
      expect(countOps(fn)).toBe(expected);
    });
  }

  it('every emitted op is well-formed (non-empty op kind)', () => {
    const ops: StackOp[] = [];
    emitP256Add((op: StackOp) => ops.push(op));
    expect(ops.length).toBeGreaterThan(0);
    for (const op of ops) {
      expect((op as { op: string }).op).toBeTruthy();
    }
  });
});
