/**
 * BN254 codegen — BN254 elliptic curve field arithmetic and G1 point operations
 * for Bitcoin Script.
 *
 * Follows the ec-codegen.ts pattern: self-contained module imported by
 * 05-stack-lower.ts. Uses a BN254Tracker (mirrors ECTracker) for named stack
 * state tracking.
 *
 * BN254 parameters:
 *   Field prime: p = 21888242871839275222246405745257275088696311157297823662689037894645226208583
 *   Curve order: r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
 *   Curve:       y^2 = x^3 + 3
 *   Generator:   G1 = (1, 2)
 *
 * Point representation: 64 bytes (x[32] || y[32], big-endian unsigned).
 * Internal arithmetic uses Jacobian coordinates for scalar multiplication.
 */

import type { StackOp } from '../ir/index.js';
import { assertArmsMatchDeclaredResult, emitPointLenVerify } from './ec-codegen.js';

// ===========================================================================
// Constants
// ===========================================================================

/** BN254 field prime p */
const BN254_P =
  0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47n;
/** p - 2, used for Fermat's little theorem modular inverse */
const BN254_P_MINUS_2 = BN254_P - 2n;
/** BN254 curve order r */
const BN254_R =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

// ===========================================================================
// BN254Tracker — named stack state tracker (mirrors ECTracker)
// ===========================================================================

export class BN254Tracker {
  nm: (string | null)[];
  _e: (op: StackOp) => void;
  primeCacheActive: boolean = false;

  constructor(init: (string | null)[], emit: (op: StackOp) => void) {
    this.nm = [...init];
    this._e = emit;
  }

  get depth(): number {
    return this.nm.length;
  }

  findDepth(name: string): number {
    for (let i = this.nm.length - 1; i >= 0; i--) {
      if (this.nm[i] === name) return this.nm.length - 1 - i;
    }
    throw new Error(
      `BN254Tracker: '${name}' not on stack [${this.nm.join(',')}]`,
    );
  }

  pushBytes(n: string, v: Uint8Array): void {
    this._e({ op: 'push', value: v });
    this.nm.push(n);
  }
  pushBigInt(n: string, v: bigint): void {
    this._e({ op: 'push', value: v });
    this.nm.push(n);
  }
  pushInt(n: string, v: bigint): void {
    this._e({ op: 'push', value: v });
    this.nm.push(n);
  }
  dup(n: string): void {
    this._e({ op: 'dup' });
    this.nm.push(n);
  }
  drop(): void {
    this._e({ op: 'drop' });
    this.nm.pop();
  }
  nip(): void {
    this._e({ op: 'nip' });
    const L = this.nm.length;
    if (L >= 2) this.nm.splice(L - 2, 1);
  }
  over(n: string): void {
    this._e({ op: 'over' });
    this.nm.push(n);
  }
  swap(): void {
    this._e({ op: 'swap' });
    const L = this.nm.length;
    if (L >= 2) {
      const t = this.nm[L - 1];
      this.nm[L - 1] = this.nm[L - 2]!;
      this.nm[L - 2] = t!;
    }
  }
  rot(): void {
    this._e({ op: 'rot' });
    const L = this.nm.length;
    if (L >= 3) {
      const r = this.nm.splice(L - 3, 1)[0]!;
      this.nm.push(r);
    }
  }
  op(code: string): void {
    this._e({ op: 'opcode', code });
  }
  roll(d: number): void {
    if (d === 0) return;
    if (d === 1) {
      this.swap();
      return;
    }
    if (d === 2) {
      this.rot();
      return;
    }
    this._e({ op: 'push', value: BigInt(d) });
    this.nm.push(null);
    this._e({ op: 'roll', depth: d });
    this.nm.pop();
    const idx = this.nm.length - 1 - d;
    const r = this.nm.splice(idx, 1)[0] ?? null;
    this.nm.push(r);
  }
  pick(d: number, n: string): void {
    if (d === 0) {
      this.dup(n);
      return;
    }
    if (d === 1) {
      this.over(n);
      return;
    }
    this._e({ op: 'push', value: BigInt(d) });
    this.nm.push(null);
    this._e({ op: 'pick', depth: d });
    this.nm.pop();
    this.nm.push(n);
  }
  toTop(name: string): void {
    this.roll(this.findDepth(name));
  }
  copyToTop(name: string, n?: string): void {
    this.pick(this.findDepth(name), n ?? name);
  }
  toAlt(): void {
    this.op('OP_TOALTSTACK');
    this.nm.pop();
  }
  fromAlt(n: string): void {
    this.op('OP_FROMALTSTACK');
    this.nm.push(n);
  }
  rename(n: string): void {
    if (this.nm.length > 0) this.nm[this.nm.length - 1] = n;
  }

  /** Emit raw opcodes tracking only net stack effect. */
  rawBlock(
    consume: string[],
    produce: string | null,
    fn: (e: (op: StackOp) => void) => void,
  ): void {
    for (let i = consume.length - 1; i >= 0; i--) this.nm.pop();
    fn(this._e);
    if (produce !== null) this.nm.push(produce);
  }

  /** Emit if/else with tracked stack effect. */
  emitIf(
    condName: string,
    thenFn: (e: (op: StackOp) => void) => void,
    elseFn: (e: (op: StackOp) => void) => void,
    resultName: string | null,
  ): void {
    this.toTop(condName);
    this.nm.pop(); // condition consumed
    const thenOps: StackOp[] = [];
    const elseOps: StackOp[] = [];
    thenFn((op) => thenOps.push(op));
    elseFn((op) => elseOps.push(op));
    this._e({ op: 'if', then: thenOps, else: elseOps });
    if (resultName !== null) this.nm.push(resultName);
  }

  /**
   * Push the BN254 field prime onto the alt-stack for caching. Subsequent
   * calls to bn254FieldMod (et al) use OP_FROMALTSTACK / OP_DUP / OP_TOALTSTACK
   * (3 bytes) to fetch the prime instead of re-pushing the 34-byte literal.
   */
  pushPrimeCache(): void {
    this.pushBigInt('_pcache_p', BN254_P);
    this.op('OP_TOALTSTACK');
    if (this.nm.length > 0) this.nm.pop();
    this.primeCacheActive = true;
  }

  /** Remove the cached field prime from the alt-stack. */
  popPrimeCache(): void {
    this.op('OP_FROMALTSTACK');
    this.nm.push('_pcache_cleanup');
    this.drop();
    this.primeCacheActive = false;
  }
}

// ===========================================================================
// Field arithmetic helpers
// ===========================================================================

/** Push the BN254 field prime p onto the stack. */
function bn254PushFieldP(t: BN254Tracker, name: string): void {
  t.pushBigInt(name, BN254_P);
}

/**
 * bn254FieldMod: reduce TOS mod p, ensuring non-negative result.
 * Pattern: (a % p + p) % p
 *
 * When primeCacheActive is true, the prime is fetched from the alt-stack
 * (OP_FROMALTSTACK / OP_DUP / OP_TOALTSTACK) instead of pushing the 34-byte
 * literal. Saves ~93 bytes per Fp mod reduction.
 */
export function bn254FieldMod(
  t: BN254Tracker,
  aName: string,
  resultName: string,
): void {
  t.toTop(aName);
  if (t.primeCacheActive) {
    t.rawBlock([aName], resultName, (e) => {
      e({ op: 'opcode', code: 'OP_FROMALTSTACK' });
      e({ op: 'dup' });
      e({ op: 'opcode', code: 'OP_TOALTSTACK' });
      // [a, p] -> TUCK -> [p, a, p]
      e({ op: 'opcode', code: 'OP_TUCK' });
      // [p, a, p] -> MOD -> [p, a%p]
      e({ op: 'opcode', code: 'OP_MOD' });
      // [p, a%p] -> OVER -> [p, a%p, p]
      e({ op: 'over' });
      // [p, a%p, p] -> ADD -> [p, a%p+p]
      e({ op: 'opcode', code: 'OP_ADD' });
      // [p, a%p+p] -> SWAP -> [a%p+p, p]
      e({ op: 'swap' });
      // [a%p+p, p] -> MOD -> [(a%p+p)%p]
      e({ op: 'opcode', code: 'OP_MOD' });
    });
  } else {
    bn254PushFieldP(t, '_fmod_p');
    t.rawBlock([aName, '_fmod_p'], resultName, (e) => {
      e({ op: 'opcode', code: 'OP_TUCK' });
      e({ op: 'opcode', code: 'OP_MOD' });
      e({ op: 'over' });
      e({ op: 'opcode', code: 'OP_ADD' });
      e({ op: 'swap' });
      e({ op: 'opcode', code: 'OP_MOD' });
    });
  }
}

/**
 * bn254FieldModPositive: reduce a non-negative value modulo p using a single
 * OP_MOD. Safe only when the input is guaranteed non-negative.
 */
export function bn254FieldModPositive(
  t: BN254Tracker,
  aName: string,
  resultName: string,
): void {
  t.toTop(aName);
  if (t.primeCacheActive) {
    t.rawBlock([aName], resultName, (e) => {
      e({ op: 'opcode', code: 'OP_FROMALTSTACK' });
      e({ op: 'dup' });
      e({ op: 'opcode', code: 'OP_TOALTSTACK' });
      e({ op: 'opcode', code: 'OP_MOD' });
    });
  } else {
    bn254PushFieldP(t, '_fmodp_p');
    t.rawBlock([aName, '_fmodp_p'], resultName, (e) => {
      e({ op: 'opcode', code: 'OP_MOD' });
    });
  }
}

/** bn254FieldAdd: (a + b) mod p (both operands non-negative → single-mod). */
export function bn254FieldAdd(
  t: BN254Tracker,
  aName: string,
  bName: string,
  resultName: string,
): void {
  t.toTop(aName);
  t.toTop(bName);
  t.rawBlock([aName, bName], '_fadd_sum', (e) => {
    e({ op: 'opcode', code: 'OP_ADD' });
  });
  bn254FieldModPositive(t, '_fadd_sum', resultName);
}

/** bn254FieldAddUnreduced: a + b without modular reduction. */
export function bn254FieldAddUnreduced(
  t: BN254Tracker,
  aName: string,
  bName: string,
  resultName: string,
): void {
  t.toTop(aName);
  t.toTop(bName);
  t.rawBlock([aName, bName], resultName, (e) => {
    e({ op: 'opcode', code: 'OP_ADD' });
  });
}

/** bn254FieldSubUnreduced: a - b without modular reduction (may be negative). */
export function bn254FieldSubUnreduced(
  t: BN254Tracker,
  aName: string,
  bName: string,
  resultName: string,
): void {
  t.toTop(aName);
  t.toTop(bName);
  t.rawBlock([aName, bName], resultName, (e) => {
    e({ op: 'opcode', code: 'OP_SUB' });
  });
}

/** bn254FieldMulUnreduced: a * b without modular reduction. */
export function bn254FieldMulUnreduced(
  t: BN254Tracker,
  aName: string,
  bName: string,
  resultName: string,
): void {
  t.toTop(aName);
  t.toTop(bName);
  t.rawBlock([aName, bName], resultName, (e) => {
    e({ op: 'opcode', code: 'OP_MUL' });
  });
}

/**
 * bn254FieldSub: (a - b) mod p (non-negative).
 * Computes (a - b + p) mod p. Single mod suffices since a - b + p > 0 for
 * a ≥ 0, b ∈ [0, p-1].
 */
export function bn254FieldSub(
  t: BN254Tracker,
  aName: string,
  bName: string,
  resultName: string,
): void {
  t.toTop(aName);
  t.toTop(bName);
  if (t.primeCacheActive) {
    t.rawBlock([aName, bName], resultName, (e) => {
      e({ op: 'opcode', code: 'OP_SUB' }); // [diff]
      e({ op: 'opcode', code: 'OP_FROMALTSTACK' });
      e({ op: 'dup' });
      e({ op: 'opcode', code: 'OP_TOALTSTACK' });
      // [diff, p] -> TUCK -> [p, diff, p]
      e({ op: 'opcode', code: 'OP_TUCK' });
      // [p, diff, p] -> ADD -> [p, diff+p]
      e({ op: 'opcode', code: 'OP_ADD' });
      // [p, diff+p] -> SWAP -> [diff+p, p]
      e({ op: 'swap' });
      // [diff+p, p] -> MOD -> [(diff+p)%p]
      e({ op: 'opcode', code: 'OP_MOD' });
    });
  } else {
    t.rawBlock([aName, bName], '_fsub_diff', (e) => {
      e({ op: 'opcode', code: 'OP_SUB' });
    });
    bn254FieldMod(t, '_fsub_diff', resultName);
  }
}

/** bn254FieldMul: (a * b) mod p (both operands non-negative). */
export function bn254FieldMul(
  t: BN254Tracker,
  aName: string,
  bName: string,
  resultName: string,
): void {
  t.toTop(aName);
  t.toTop(bName);
  t.rawBlock([aName, bName], '_fmul_prod', (e) => {
    e({ op: 'opcode', code: 'OP_MUL' });
  });
  bn254FieldModPositive(t, '_fmul_prod', resultName);
}

/** bn254FieldSqr: (a * a) mod p. */
export function bn254FieldSqr(
  t: BN254Tracker,
  aName: string,
  resultName: string,
): void {
  t.copyToTop(aName, '_fsqr_copy');
  bn254FieldMul(t, aName, '_fsqr_copy', resultName);
}

/**
 * bn254FieldNeg: (p - a) mod p.
 * a is a field element in [0, p-1] so p - a ∈ [1, p]. Final mod handles p.
 */
export function bn254FieldNeg(
  t: BN254Tracker,
  aName: string,
  resultName: string,
): void {
  t.toTop(aName);
  if (t.primeCacheActive) {
    t.rawBlock([aName], resultName, (e) => {
      // [a]
      e({ op: 'opcode', code: 'OP_FROMALTSTACK' });
      e({ op: 'dup' });
      e({ op: 'opcode', code: 'OP_TOALTSTACK' });
      // [a, p] -> DUP -> [a, p, p]
      e({ op: 'opcode', code: 'OP_DUP' });
      // [a, p, p] -> ROT -> [p, p, a]
      e({ op: 'rot' });
      // [p, p, a] -> SUB -> [p, p-a]
      e({ op: 'opcode', code: 'OP_SUB' });
      // [p, p-a] -> SWAP -> [p-a, p]
      e({ op: 'swap' });
      // [p-a, p] -> MOD -> [(p-a)%p]
      e({ op: 'opcode', code: 'OP_MOD' });
    });
  } else {
    bn254PushFieldP(t, '_fneg_p');
    t.rawBlock([aName, '_fneg_p'], resultName, (e) => {
      e({ op: 'opcode', code: 'OP_DUP' });
      e({ op: 'rot' });
      e({ op: 'opcode', code: 'OP_SUB' });
      e({ op: 'swap' });
      e({ op: 'opcode', code: 'OP_MOD' });
    });
  }
}

/**
 * bn254FieldMulConst: (a * c) mod p where c is a small constant.
 * Uses OP_2MUL for c=2.
 */
export function bn254FieldMulConst(
  t: BN254Tracker,
  aName: string,
  c: bigint,
  resultName: string,
): void {
  t.toTop(aName);
  t.rawBlock([aName], '_bn_mc', (e) => {
    if (c === 2n) {
      e({ op: 'opcode', code: 'OP_2MUL' });
    } else {
      e({ op: 'push', value: c });
      e({ op: 'opcode', code: 'OP_MUL' });
    }
  });
  bn254FieldModPositive(t, '_bn_mc', resultName);
}

/**
 * bn254FieldInv: a^(p-2) mod p via square-and-multiply (Fermat's little theorem).
 *
 * BN254 p is a 254-bit prime, so p-2 is also 254 bits with MSB at bit 253.
 * We handle the MSB by initializing result = a (equivalent to processing
 * bit 253 with an empty accumulator), then loop over bits 252 down to 0.
 * That gives 253 squarings plus one conditional multiply per set bit in
 * positions 252..0.
 */
export function bn254FieldInv(
  t: BN254Tracker,
  aName: string,
  resultName: string,
): void {
  // result = a implicitly handles bit 253 (the MSB of p-2, always set)
  t.copyToTop(aName, '_inv_r');

  // Process bits 252 down to 0 (253 iterations, one squaring each)
  for (let i = 252; i >= 0; i--) {
    // Always square
    bn254FieldSqr(t, '_inv_r', '_inv_r2');
    t.rename('_inv_r');

    // Multiply if bit is set
    if (((BN254_P_MINUS_2 >> BigInt(i)) & 1n) === 1n) {
      t.copyToTop(aName, '_inv_a');
      bn254FieldMul(t, '_inv_r', '_inv_a', '_inv_m');
      t.rename('_inv_r');
    }
  }

  // Clean up original input and rename result
  t.toTop(aName);
  t.drop();
  t.toTop('_inv_r');
  t.rename(resultName);
}

// ===========================================================================
// Point decompose / compose
// ===========================================================================

/**
 * Emit inline byte reversal for a 32-byte value on TOS.
 * After: reversed 32-byte value on TOS.
 */
function emitReverse32(e: (op: StackOp) => void): void {
  // Push empty accumulator, swap with data
  e({ op: 'opcode', code: 'OP_0' });
  e({ op: 'swap' });
  // 32 iterations: peel first byte, prepend to accumulator
  for (let i = 0; i < 32; i++) {
    // Stack: [accum, remaining]
    e({ op: 'push', value: 1n });
    e({ op: 'opcode', code: 'OP_SPLIT' });
    // Stack: [accum, byte0, rest]
    e({ op: 'rot' });
    // Stack: [byte0, rest, accum]
    e({ op: 'rot' });
    // Stack: [rest, accum, byte0]
    e({ op: 'swap' });
    // Stack: [rest, byte0, accum]
    e({ op: 'opcode', code: 'OP_CAT' });
    // Stack: [rest, byte0||accum]
    e({ op: 'swap' });
    // Stack: [byte0||accum, rest]
  }
  // Stack: [reversed, empty]
  e({ op: 'drop' });
}

/**
 * bn254DecomposePoint: decompose 64-byte Point → (x_num, y_num) on stack.
 * Consumes pointName, produces xName and yName.
 */
export function bn254DecomposePoint(
  t: BN254Tracker,
  pointName: string,
  xName: string,
  yName: string,
): void {
  t.toTop(pointName);
  // R-141: gate the WIDTH here, so every consumer that decomposes a BN254
  // Point inherits the check — the same placement CL-BUG-095 chose for
  // ecDecomposePoint, and for the same reason. Without it OP_SPLIT at 32
  // discards whatever follows byte 64, so `bn254G1OnCurve(G || 0xff)` returned
  // TRUE and every value builtin silently accepted a longer blob as the point
  // it prefixes. ABORTING form: emitBn254G1OnCurve must stay TOTAL, so it
  // clamps and flags the length BEFORE calling this, exactly as
  // emitEcOnCurve does.
  t.rawBlock([pointName], null, (e) => {
    emitPointLenVerify(e, 64);
    e({ op: 'push', value: 32n });
    e({ op: 'opcode', code: 'OP_SPLIT' });
  });
  // Manually track the two new items
  t.nm.push('_dp_xb');
  t.nm.push('_dp_yb');

  // Convert y_bytes (on top) to num
  // Reverse from BE to LE, append 0x00 sign byte to ensure unsigned, then BIN2NUM
  t.rawBlock(['_dp_yb'], yName, (e) => {
    emitReverse32(e);
    e({ op: 'push', value: new Uint8Array([0x00]) });
    e({ op: 'opcode', code: 'OP_CAT' });
    e({ op: 'opcode', code: 'OP_BIN2NUM' });
  });

  // Convert x_bytes to num
  t.toTop('_dp_xb');
  t.rawBlock(['_dp_xb'], xName, (e) => {
    emitReverse32(e);
    e({ op: 'push', value: new Uint8Array([0x00]) });
    e({ op: 'opcode', code: 'OP_CAT' });
    e({ op: 'opcode', code: 'OP_BIN2NUM' });
  });

  // Stack: [yName, xName] — swap to standard order [xName, yName]
  t.swap();
}

/**
 * bn254ComposePoint: compose (x_num, y_num) → 64-byte Point.
 * Consumes xName and yName, produces resultName.
 *
 * IMPORTANT: Callers must ensure x and y are valid field elements in [0, p-1].
 */
export function bn254ComposePoint(
  t: BN254Tracker,
  xName: string,
  yName: string,
  resultName: string,
): void {
  // Convert x to 32-byte big-endian
  t.toTop(xName);
  t.rawBlock([xName], '_cp_xb', (e) => {
    e({ op: 'push', value: 33n });
    e({ op: 'opcode', code: 'OP_NUM2BIN' });
    // Drop the sign byte (last byte) — split at 32, keep left
    e({ op: 'push', value: 32n });
    e({ op: 'opcode', code: 'OP_SPLIT' });
    e({ op: 'drop' });
    emitReverse32(e);
  });

  // Convert y to 32-byte big-endian
  t.toTop(yName);
  t.rawBlock([yName], '_cp_yb', (e) => {
    e({ op: 'push', value: 33n });
    e({ op: 'opcode', code: 'OP_NUM2BIN' });
    e({ op: 'push', value: 32n });
    e({ op: 'opcode', code: 'OP_SPLIT' });
    e({ op: 'drop' });
    emitReverse32(e);
  });

  // Cat: x_be || y_be (x is below y after the two toTop calls)
  t.toTop('_cp_xb');
  t.toTop('_cp_yb');
  t.rawBlock(['_cp_xb', '_cp_yb'], resultName, (e) => {
    e({ op: 'opcode', code: 'OP_CAT' });
  });
}

// ===========================================================================
// Affine point addition (for bn254G1Add) — unified slope formula
// ===========================================================================

/**
 * bn254G1AffineAdd: affine point addition on BN254 G1.
 * Expects px, py, qx, qy on tracker. Produces rx, ry. Consumes all four inputs.
 *
 * Uses the unified slope formula
 *
 *   s = (px^2 + px*qx + qx^2) / (py + qy)
 *
 * which works for both addition (P != Q) and doubling (P == Q) on y^2 = x^3 + b.
 * The standard chord formula s = (qy - py) / (qx - px) divides by zero when
 * P == Q; the unified form is algebraically equivalent for distinct points
 * and collapses to 3*px^2 / (2*py) when P == Q — the correct doubling slope.
 *
 * Every zero-denominator input (py + qy == 0) still fails here: P == -Q, and
 * the omega-partner pairs Q = (w*px, -py), (w^2*px, -py) with px != qx, where
 * the slope is 0/0 and the result is a wrong but ON-CURVE point (F-091).
 * emitBn254G1Add handles both in the builtin (infinity mask, omega abort); the
 * Groth16 MSM path shares this helper unguarded and its bytes must not move.
 */
export function bn254G1AffineAdd(t: BN254Tracker): void {
  // s_num = px^2 + px*qx + qx^2
  t.copyToTop('px', '_px_sq_in');
  bn254FieldSqr(t, '_px_sq_in', '_px_sq');
  t.copyToTop('px', '_px_m');
  t.copyToTop('qx', '_qx_m');
  bn254FieldMul(t, '_px_m', '_qx_m', '_px_qx');
  t.copyToTop('qx', '_qx_sq_in');
  bn254FieldSqr(t, '_qx_sq_in', '_qx_sq');
  bn254FieldAdd(t, '_px_sq', '_px_qx', '_s_num_tmp');
  bn254FieldAdd(t, '_s_num_tmp', '_qx_sq', '_s_num');

  // s_den = py + qy
  t.copyToTop('py', '_py_a');
  t.copyToTop('qy', '_qy_a');
  bn254FieldAdd(t, '_py_a', '_qy_a', '_s_den');

  // s = s_num / s_den mod p
  bn254FieldInv(t, '_s_den', '_s_den_inv');
  bn254FieldMul(t, '_s_num', '_s_den_inv', '_s');

  // rx = s^2 - px - qx mod p
  t.copyToTop('_s', '_s_keep');
  bn254FieldSqr(t, '_s', '_s2');
  t.copyToTop('px', '_px2');
  bn254FieldSub(t, '_s2', '_px2', '_rx1');
  t.copyToTop('qx', '_qx2');
  bn254FieldSub(t, '_rx1', '_qx2', 'rx');

  // ry = s * (px - rx) - py mod p
  t.copyToTop('px', '_px3');
  t.copyToTop('rx', '_rx2');
  bn254FieldSub(t, '_px3', '_rx2', '_px_rx');
  bn254FieldMul(t, '_s_keep', '_px_rx', '_s_px_rx');
  t.copyToTop('py', '_py2');
  bn254FieldSub(t, '_s_px_rx', '_py2', 'ry');

  // Clean up original points
  t.toTop('px');
  t.drop();
  t.toTop('py');
  t.drop();
  t.toTop('qx');
  t.drop();
  t.toTop('qy');
  t.drop();
}

// ===========================================================================
// Point at infinity for the bn254G1Add builtin
// ===========================================================================

/**
 * bn254G1InfinityFlag: computes `_notinf`, 0 exactly when P == -Q and 1
 * otherwise, from px/py/qx/qy WITHOUT consuming them. Call it before
 * bn254G1AffineAdd; apply the result with bn254G1MaskInfinity afterwards.
 *
 * P + (-P) is the point at infinity, which affine x||y cannot represent. This
 * codegen already has an encoding for O — the ALL-ZERO blob, which is what
 * bn254G1ScalarMul returns for k = 0 mod r and what secp256k1 (ecAffineAdd)
 * and both NIST curves (cAffineAdd) return for their own P + (-P).
 * bn254G1Add is a general contract-callable builtin, so it owes callers the
 * same answer rather than the off-curve blob the unified slope produces there
 * (py + qy == 0 and bn254FieldInv is Fermat, so inv(0) = 0). O is not on the
 * curve (0^2 != 0^3 + 3), so the documented assert(bn254G1OnCurve(r)) idiom
 * still rejects the result, and nothing here adds a failure channel to what is
 * a pure value-producing expression.
 *
 * THE PREDICATE IS px == qx AND py != qy, NOT a zero denominator. BN254 has
 * j-invariant 0 with p = 1 mod 3, so F_p holds a primitive cube root of unity
 * w and Q = (w*px, -py) is an ordinary point that also zeroes py + qy while
 * P + Q is an ordinary point, not O. Masking on the denominator would answer
 * "infinity" there: plausible and wrong — the exact failure mode 03f50d48
 * introduced on the NIST curves and f16790a9 had to undo. Testing px == qx
 * ALONE would be wrong in the other direction: it would swallow doubling.
 *
 * This is deliberately NOT inside bn254G1AffineAdd: the Groth16 MSM bind
 * shares that helper to accumulate vk_x against a witness-supplied point, and
 * keeps its fail-closed behaviour and its bytes unchanged.
 *
 * Byte-identical to `bn254G1InfinityFlag` in compilers/go/codegen/bn254.go.
 */
export function bn254G1InfinityFlag(t: BN254Tracker): void {
  t.copyToTop('px', '_inf_px');
  t.copyToTop('qx', '_inf_qx');
  t.rawBlock(['_inf_px', '_inf_qx'], '_xeq', (e) => {
    e({ op: 'opcode', code: 'OP_NUMEQUAL' });
  });
  t.copyToTop('py', '_inf_py');
  t.copyToTop('qy', '_inf_qy');
  t.rawBlock(['_inf_py', '_inf_qy'], '_yeq', (e) => {
    e({ op: 'opcode', code: 'OP_NUMEQUAL' });
  });
  // cond = xeq AND yeq: 1 when doubling.
  t.copyToTop('_xeq', '_xeq_c');
  t.toTop('_yeq');
  t.rawBlock(['_xeq_c', '_yeq'], '_cond', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLAND' });
  });
  // notinf = NOT(xeq - cond): xeq - cond is 1 exactly when px == qx and the
  // points are not equal, i.e. exactly the P == -Q case.
  t.toTop('_xeq');
  t.toTop('_cond');
  t.rawBlock(['_xeq', '_cond'], '_notinf', (e) => {
    e({ op: 'opcode', code: 'OP_SUB' });
    e({ op: 'opcode', code: 'OP_NOT' });
  });
}

/**
 * bn254G1OmegaCollisionVerify -- F-091: abort when py + qy == 0 mod p while
 * px != qx, reading px/py/qx/qy WITHOUT consuming them.
 *
 * That input is not P == -Q: it is the omega-partner pair Q = (w*px, -py) or
 * (w^2*px, -py), w a primitive cube root of unity. The unified slope is 0/0,
 * Fermat gives inv(0) = 0, and bn254G1AffineAdd returns (-(px+qx), -py) -- ON
 * the curve and NOT P + Q, so assert(bn254G1OnCurve(r)) cannot catch it. Fail
 * closed instead. The condition is (py + qy mod p != 0) OR (px == qx), so
 * general addition, doubling and P == -Q keep their answers. O + Q and Q + O
 * pass too (y == 0 only at O) and bn254G1SaveIdentitySum answers them. Builtin
 * entry point only: the Groth16 MSM path keeps its bytes.
 *
 * Byte-identical to `bn254G1OmegaCollisionVerify` in compilers/go/codegen/bn254.go.
 */
export function bn254G1OmegaCollisionVerify(t: BN254Tracker): void {
  t.copyToTop('px', '_om_px');
  t.copyToTop('qx', '_om_qx');
  t.rawBlock(['_om_px', '_om_qx'], '_om_xeq', (e) => {
    e({ op: 'opcode', code: 'OP_NUMEQUAL' });
  });
  t.copyToTop('py', '_om_py');
  t.copyToTop('qy', '_om_qy');
  bn254FieldAdd(t, '_om_py', '_om_qy', '_om_den');
  t.rawBlock(['_om_xeq', '_om_den'], null, (e) => {
    e({ op: 'opcode', code: 'OP_BOOLOR' });
    e({ op: 'opcode', code: 'OP_VERIFY' });
  });
}

/**
 * bn254G1MaskInfinity: zeroes rx and ry when `_notinf` is 0, consuming it.
 *
 * The mask is a bare OP_MUL with no reduction: rx, ry are already in [0, p)
 * and notinf is 0 or 1, so the product is canonical either way.
 */
export function bn254G1MaskInfinity(t: BN254Tracker): void {
  t.toTop('rx');
  t.copyToTop('_notinf', '_notinf_x');
  t.rawBlock(['rx', '_notinf_x'], 'rx', (e) => {
    e({ op: 'opcode', code: 'OP_MUL' });
  });
  t.toTop('ry');
  t.toTop('_notinf');
  t.rawBlock(['ry', '_notinf'], 'ry', (e) => {
    e({ op: 'opcode', code: 'OP_MUL' });
  });
}

/**
 * bn254G1SaveIdentitySum -- F-0084: the point at infinity as an OPERAND of the bn254G1Add builtin.
 * Reads px/py/qx/qy WITHOUT consuming them. Runs after the infinity flag and
 * before the affine add, which consumes them.
 *
 * O is the all-zero blob, and this codegen produces it itself (P + (-P), and
 * bn254G1ScalarMul for k = 0 mod r). The unified slope has no case for it: O + Q
 * gave a point that is not on the curve. The coordinates of O are 0, so when an
 * operand is O the plain integer sum (px + qx, py + qy) IS the other operand,
 * already in [0, p); O + O gives O.
 *
 * _bothfin = (px OR py) AND (qx OR qy); _idx and _idy hold that sum if
 * _bothfin is 0, else 0; _notinf is ANDed with _bothfin, so the infinity mask
 * drops the slope result and exactly one term is nonzero.
 *
 * Builtin entry point only: the Groth16 MSM path keeps its bytes.
 * Byte-identical to `bn254G1SaveIdentitySum` in compilers/go/codegen/bn254.go.
 */
export function bn254G1SaveIdentitySum(t: BN254Tracker): void {
  t.copyToTop('px', '_id_px');
  t.copyToTop('py', '_id_py');
  t.rawBlock(['_id_px', '_id_py'], '_pfin', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLOR' });
  });
  t.copyToTop('qx', '_id_qx');
  t.copyToTop('qy', '_id_qy');
  t.rawBlock(['_id_qx', '_id_qy'], '_qfin', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLOR' });
  });
  t.rawBlock(['_pfin', '_qfin'], '_bothfin', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLAND' });
  });

  for (const [pName, qName, resultName] of [['px', 'qx', '_idx'], ['py', 'qy', '_idy']] as const) {
    t.copyToTop(pName, '_id_p');
    t.copyToTop(qName, '_id_q');
    t.rawBlock(['_id_p', '_id_q'], '_id_sum', (e) => {
      e({ op: 'opcode', code: 'OP_ADD' });
    });
    t.copyToTop('_bothfin', '_id_bf');
    t.rawBlock(['_id_sum', '_id_bf'], resultName, (e) => {
      e({ op: 'opcode', code: 'OP_NOT' });
      e({ op: 'opcode', code: 'OP_MUL' });
    });
  }

  t.toTop('_notinf');
  t.toTop('_bothfin');
  t.rawBlock(['_notinf', '_bothfin'], '_notinf', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLAND' });
  });
}

/**
 * bn254G1AddIdentitySum: adds the values the identity sum saved to rx and ry, consuming them. Runs
 * after the infinity mask. No reduction: one term of each sum is 0 and the other
 * is in [0, p). Byte-identical to `bn254G1AddIdentitySum` in
 * compilers/go/codegen/bn254.go.
 */
export function bn254G1AddIdentitySum(t: BN254Tracker): void {
  t.toTop('rx');
  t.toTop('_idx');
  t.rawBlock(['rx', '_idx'], 'rx', (e) => {
    e({ op: 'opcode', code: 'OP_ADD' });
  });
  t.toTop('ry');
  t.toTop('_idy');
  t.rawBlock(['ry', '_idy'], 'ry', (e) => {
    e({ op: 'opcode', code: 'OP_ADD' });
  });
}

// ===========================================================================
// Jacobian point operations (for bn254G1ScalarMul)
// ===========================================================================

/**
 * bn254G1JacobianDouble: Jacobian point doubling (a=0 for BN254).
 * Expects jx, jy, jz on tracker. Replaces with updated values.
 *
 * Formulas (a=0 since y^2 = x^3 + b):
 *   A  = Y^2
 *   B  = 4*X*A
 *   C  = 8*A^2
 *   D  = 3*X^2
 *   X' = D^2 - 2*B
 *   Y' = D*(B - X') - C
 *   Z' = 2*Y*Z
 */
export function bn254G1JacobianDouble(t: BN254Tracker): void {
  // Save copies of jx, jy, jz for later use
  t.copyToTop('jy', '_jy_save');
  t.copyToTop('jx', '_jx_save');
  t.copyToTop('jz', '_jz_save');

  // A = jy^2
  bn254FieldSqr(t, 'jy', '_A');

  // B = 4 * jx * A
  t.copyToTop('_A', '_A_save');
  bn254FieldMul(t, 'jx', '_A', '_xA');
  t.pushInt('_four', 4n);
  bn254FieldMul(t, '_xA', '_four', '_B');

  // C = 8 * A^2
  bn254FieldSqr(t, '_A_save', '_A2');
  t.pushInt('_eight', 8n);
  bn254FieldMul(t, '_A2', '_eight', '_C');

  // D = 3 * X^2
  bn254FieldSqr(t, '_jx_save', '_x2');
  t.pushInt('_three', 3n);
  bn254FieldMul(t, '_x2', '_three', '_D');

  // nx = D^2 - 2*B
  t.copyToTop('_D', '_D_save');
  t.copyToTop('_B', '_B_save');
  bn254FieldSqr(t, '_D', '_D2');
  t.copyToTop('_B', '_B1');
  bn254FieldMulConst(t, '_B1', 2n, '_2B');
  bn254FieldSub(t, '_D2', '_2B', '_nx');

  // ny = D*(B - nx) - C
  t.copyToTop('_nx', '_nx_copy');
  bn254FieldSub(t, '_B_save', '_nx_copy', '_B_nx');
  bn254FieldMul(t, '_D_save', '_B_nx', '_D_B_nx');
  bn254FieldSub(t, '_D_B_nx', '_C', '_ny');

  // nz = 2 * Y * Z
  bn254FieldMul(t, '_jy_save', '_jz_save', '_yz');
  bn254FieldMulConst(t, '_yz', 2n, '_nz');

  // Clean up leftovers: _B and old jz
  t.toTop('_B');
  t.drop();
  t.toTop('jz');
  t.drop();
  t.toTop('_nx');
  t.rename('jx');
  t.toTop('_ny');
  t.rename('jy');
  t.toTop('_nz');
  t.rename('jz');
}

/**
 * bn254G1JacobianToAffine: convert Jacobian to affine coordinates.
 * Consumes jx, jy, jz; produces rxName, ryName.
 */
export function bn254G1JacobianToAffine(
  t: BN254Tracker,
  rxName: string,
  ryName: string,
): void {
  bn254FieldInv(t, 'jz', '_zinv');
  t.copyToTop('_zinv', '_zinv_keep');
  bn254FieldSqr(t, '_zinv', '_zinv2');
  t.copyToTop('_zinv2', '_zinv2_keep');
  bn254FieldMul(t, '_zinv_keep', '_zinv2', '_zinv3');
  bn254FieldMul(t, 'jx', '_zinv2_keep', rxName);
  bn254FieldMul(t, 'jy', '_zinv3', ryName);
}

// ===========================================================================
// Jacobian mixed addition (P_jacobian + Q_affine) — doubling-safe
// ===========================================================================

/**
 * bn254BuildJacobianAddAffineStandard: standard Jacobian mixed-add sequence,
 * assuming the doubling case has already been excluded by the caller.
 *
 * Consumes jx, jy, jz on the tracker (the affine base point ax, ay is read
 * via copy-to-top) and produces replacement jx, jy, jz.
 *
 * WARNING: fails (H = 0) when the Jacobian accumulator equals the affine
 * base point. Callers must guard; see bn254BuildJacobianAddAffineInline.
 */
function bn254BuildJacobianAddAffineStandard(it: BN254Tracker): void {
  // Save copies of values that get consumed but are needed later
  it.copyToTop('jz', '_jz_for_z1cu'); // consumed by Z1sq, needed for Z1cu
  it.copyToTop('jz', '_jz_for_z3'); // needed for Z3
  it.copyToTop('jy', '_jy_for_y3'); // consumed by R, needed for Y3
  it.copyToTop('jx', '_jx_for_u1h2'); // consumed by H, needed for U1H2

  // Z1sq = jz^2
  bn254FieldSqr(it, 'jz', '_Z1sq');

  // Z1cu = _jz_for_z1cu * Z1sq (copy Z1sq for U2)
  it.copyToTop('_Z1sq', '_Z1sq_for_u2');
  bn254FieldMul(it, '_jz_for_z1cu', '_Z1sq', '_Z1cu');

  // U2 = ax * Z1sq_for_u2
  it.copyToTop('ax', '_ax_c');
  bn254FieldMul(it, '_ax_c', '_Z1sq_for_u2', '_U2');

  // S2 = ay * Z1cu
  it.copyToTop('ay', '_ay_c');
  bn254FieldMul(it, '_ay_c', '_Z1cu', '_S2');

  // H = U2 - jx
  bn254FieldSub(it, '_U2', 'jx', '_H');

  // R = S2 - jy
  bn254FieldSub(it, '_S2', 'jy', '_R');

  // Save copies of H (consumed by H2 sqr, needed for H3 and Z3)
  it.copyToTop('_H', '_H_for_h3');
  it.copyToTop('_H', '_H_for_z3');

  // H2 = H^2
  bn254FieldSqr(it, '_H', '_H2');

  // Save H2 for U1H2
  it.copyToTop('_H2', '_H2_for_u1h2');

  // H3 = H_for_h3 * H2
  bn254FieldMul(it, '_H_for_h3', '_H2', '_H3');

  // U1H2 = _jx_for_u1h2 * H2_for_u1h2
  bn254FieldMul(it, '_jx_for_u1h2', '_H2_for_u1h2', '_U1H2');

  // Save R, U1H2, H3 for Y3 computation
  it.copyToTop('_R', '_R_for_y3');
  it.copyToTop('_U1H2', '_U1H2_for_y3');
  it.copyToTop('_H3', '_H3_for_y3');

  // X3 = R^2 - H3 - 2*U1H2
  bn254FieldSqr(it, '_R', '_R2');
  bn254FieldSub(it, '_R2', '_H3', '_x3_tmp');
  bn254FieldMulConst(it, '_U1H2', 2n, '_2U1H2');
  bn254FieldSub(it, '_x3_tmp', '_2U1H2', '_X3');

  // Y3 = R_for_y3*(U1H2_for_y3 - X3) - jy_for_y3*H3_for_y3
  it.copyToTop('_X3', '_X3_c');
  bn254FieldSub(it, '_U1H2_for_y3', '_X3_c', '_u_minus_x');
  bn254FieldMul(it, '_R_for_y3', '_u_minus_x', '_r_tmp');
  bn254FieldMul(it, '_jy_for_y3', '_H3_for_y3', '_jy_h3');
  bn254FieldSub(it, '_r_tmp', '_jy_h3', '_Y3');

  // Z3 = _jz_for_z3 * _H_for_z3
  bn254FieldMul(it, '_jz_for_z3', '_H_for_z3', '_Z3');

  // Rename results to jx/jy/jz
  it.toTop('_X3');
  it.rename('jx');
  it.toTop('_Y3');
  it.rename('jy');
  it.toTop('_Z3');
  it.rename('jz');
}

/**
 * bn254BuildJacobianAddAffineInline: doubling-safe Jacobian mixed-add wrapper
 * for use inside OP_IF. Uses an inner BN254Tracker to leverage the field
 * arithmetic helpers.
 *
 * Stack layout: [..., ax, ay, _k, jx, jy, jz]
 * After:        [..., ax, ay, _k, jx', jy', jz']
 *
 * The standard Jacobian mixed-add divides by H = ax*jz^2 - jx, which is 0 when
 * the accumulator's affine image equals the base point. To handle the doubling
 * case, we check H == 0 at runtime and delegate to Jacobian doubling when it
 * fires. The standard mixed-add runs otherwise.
 *
 * The negation case (H == 0 with R != 0, i.e. acc = -base) is
 * cryptographically unreachable for valid Groth16 inputs and not guarded.
 */
function bn254BuildJacobianAddAffineInline(
  e: (op: StackOp) => void,
  t: BN254Tracker,
  strict: boolean,
): void {
  // Create inner tracker with cloned stack state
  const it = new BN254Tracker([...t.nm], e);
  // Propagate prime cache state: the cached prime on the alt-stack is
  // accessible within OP_IF branches since alt-stack persists across
  // IF/ELSE/ENDIF boundaries.
  it.primeCacheActive = t.primeCacheActive;

  // ------------------------------------------------------------------
  // Doubling-case detection: H = ax*jz^2 - jx == 0 ?
  // ------------------------------------------------------------------
  // Compute U2 = ax * jz^2 without consuming jx, jy, or jz, then compare
  // against a fresh copy of jx. Consumes only the copies.
  it.copyToTop('jz', '_jz_chk_in');
  bn254FieldSqr(it, '_jz_chk_in', '_jz_chk_sq');
  if (strict) {
    // Z1sq is consumed by U2 below; keep a copy for Z1cu.
    it.copyToTop('_jz_chk_sq', '_jz_chk_sq_keep');
  }
  it.copyToTop('ax', '_ax_chk_copy');
  bn254FieldMul(it, '_ax_chk_copy', '_jz_chk_sq', '_u2_chk');
  it.copyToTop('jx', '_jx_chk_copy');
  it.rawBlock(['_u2_chk', '_jx_chk_copy'], '_h_is_zero', (emitInner) => {
    emitInner({ op: 'opcode', code: 'OP_NUMEQUAL' });
  });

  let condName = '_h_is_zero';
  if (strict) {
    // R = ay*jz^3 - jy == 0 ? Only H == 0 AND R == 0 means the two operands
    // are the SAME point; H == 0 with R != 0 means they are negatives, whose
    // sum is O - and the standard mixed-add already answers that correctly,
    // with Z3 = jz*H = 0 flowing through the Fermat inverse to the all-zero
    // point.
    it.copyToTop('jz', '_jz_chk_for_cu');
    bn254FieldMul(it, '_jz_chk_for_cu', '_jz_chk_sq_keep', '_z1cu_chk');
    it.copyToTop('ay', '_ay_chk_copy');
    bn254FieldMul(it, '_ay_chk_copy', '_z1cu_chk', '_s2_chk');
    it.copyToTop('jy', '_jy_chk_copy');
    it.rawBlock(['_s2_chk', '_jy_chk_copy'], '_r_is_zero', (emitInner) => {
      emitInner({ op: 'opcode', code: 'OP_NUMEQUAL' });
    });
    it.toTop('_h_is_zero');
    it.toTop('_r_is_zero');
    it.rawBlock(['_h_is_zero', '_r_is_zero'], '_dbl_cond', (emitInner) => {
      emitInner({ op: 'opcode', code: 'OP_BOOLAND' });
    });
    condName = '_dbl_cond';
  }

  // Move the condition to top so OP_IF can consume it.
  it.toTop(condName);
  it.nm.pop(); // consumed by IF

  // ------------------------------------------------------------------
  // Gather doubling-branch ops
  // ------------------------------------------------------------------
  const doublingOps: StackOp[] = [];
  const doublingEmit = (op: StackOp) => doublingOps.push(op);
  const doublingTracker = new BN254Tracker([...it.nm], doublingEmit);
  doublingTracker.primeCacheActive = it.primeCacheActive;
  bn254G1JacobianDouble(doublingTracker);

  // ------------------------------------------------------------------
  // Gather standard-add-branch ops
  // ------------------------------------------------------------------
  const addOps: StackOp[] = [];
  const addEmit = (op: StackOp) => addOps.push(op);
  const addTracker = new BN254Tracker([...it.nm], addEmit);
  addTracker.primeCacheActive = it.primeCacheActive;
  bn254BuildJacobianAddAffineStandard(addTracker);

  // Both branches leave (jx, jy, jz) replacing the originals with the
  // same stack layout.
  it._e({ op: 'if', then: doublingOps, else: addOps });
  it.nm = doublingTracker.nm;
}

// ===========================================================================
// G1 point negation
// ===========================================================================

/** bn254G1Negate: negate a point (x, p - y). */
export function bn254G1Negate(
  t: BN254Tracker,
  pointName: string,
  resultName: string,
): void {
  bn254DecomposePoint(t, pointName, '_nx', '_ny');
  // R-141: bn254ComposePoint below is documented as requiring [0, p-1] and
  // does not check, so without this the negation of a non-canonical point
  // re-emitted its x half verbatim — a value builtin PRODUCING a blob that is
  // not a point.
  bn254EmitCoordCanonVerify(t, '_nx', '_ny');
  // Use bn254FieldNeg which already handles prime caching
  bn254FieldNeg(t, '_ny', '_neg_y');
  bn254ComposePoint(t, '_nx', '_neg_y', resultName);
}

// ===========================================================================
// Public emit functions — entry points called from 05-stack-lower.ts
// ===========================================================================

/**
 * bn254EmitFieldCanonVerify — F-196: every operand of the five public BN254
 * scalar-field entry points must BE a field element, aborting form. Port of
 * Go's bn254EmitFieldCanonVerify (the R-119 gate for this field): before it,
 * bn254FieldAdd(-1, 0) returned -1 through the bare-OP_MOD reduction, and p
 * was accepted as a second spelling of 0. Emitted before pushPrimeCache.
 */
function bn254EmitFieldCanonVerify(t: BN254Tracker, ...names: string[]): void {
  for (const n of names) {
    t.copyToTop(n, '_bn_fcv');
    t.rawBlock(['_bn_fcv'], null, (e) => {
      e({ op: 'push', value: 0n });
      e({ op: 'push', value: BN254_P });
      e({ op: 'opcode', code: 'OP_WITHIN' });
      e({ op: 'opcode', code: 'OP_VERIFY' });
    });
  }
}

/**
 * emitBn254FieldAdd: BN254 field addition.
 * Stack in:  [..., a, b] (b on top)
 * Stack out: [..., (a + b) mod p]
 */
export function emitBn254FieldAdd(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['a', 'b'], emit);
  bn254EmitFieldCanonVerify(t, 'a', 'b');
  t.pushPrimeCache();
  bn254FieldAdd(t, 'a', 'b', 'result');
  t.popPrimeCache();
}

/**
 * emitBn254FieldSub: BN254 field subtraction.
 * Stack in:  [..., a, b] (b on top)
 * Stack out: [..., (a - b) mod p]
 */
export function emitBn254FieldSub(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['a', 'b'], emit);
  bn254EmitFieldCanonVerify(t, 'a', 'b');
  t.pushPrimeCache();
  bn254FieldSub(t, 'a', 'b', 'result');
  t.popPrimeCache();
}

/**
 * emitBn254FieldMul: BN254 field multiplication.
 * Stack in:  [..., a, b] (b on top)
 * Stack out: [..., (a * b) mod p]
 */
export function emitBn254FieldMul(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['a', 'b'], emit);
  bn254EmitFieldCanonVerify(t, 'a', 'b');
  t.pushPrimeCache();
  bn254FieldMul(t, 'a', 'b', 'result');
  t.popPrimeCache();
}

/**
 * emitBn254FieldInv: BN254 field multiplicative inverse.
 * Stack in:  [..., a]
 * Stack out: [..., a^(p-2) mod p]
 */
export function emitBn254FieldInv(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['a'], emit);
  bn254EmitFieldCanonVerify(t, 'a');
  t.pushPrimeCache();
  bn254FieldInv(t, 'a', 'result');
  t.popPrimeCache();
}

/**
 * emitBn254FieldNeg: BN254 field negation.
 * Stack in:  [..., a]
 * Stack out: [..., (p - a) mod p]
 */
export function emitBn254FieldNeg(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['a'], emit);
  bn254EmitFieldCanonVerify(t, 'a');
  t.pushPrimeCache();
  bn254FieldNeg(t, 'a', 'result');
  t.popPrimeCache();
}

/**
 * bn254EmitPointLengthGate — R-141, CLAMPING form, the BN254 twin of
 * `emitPointLengthGate` in ec-codegen.ts. Leaves [flag, clamped] on the
 * tracker. Used by `emitBn254G1OnCurve`, whose job is to answer "is this an
 * acceptable point?" over untrusted bytes: for a wrong-length blob the correct
 * answer is FALSE, not an aborted script.
 */
function bn254EmitPointLengthGate(t: BN254Tracker, name: string, want: number, flagName: string): void {
  t.toTop(name);
  t.rawBlock([name], null, (e) => {
    e({ op: 'opcode', code: 'OP_SIZE' });
    e({ op: 'push', value: BigInt(want) });
    e({ op: 'opcode', code: 'OP_NUMEQUAL' });
    e({ op: 'swap' });
    e({ op: 'push', value: new Uint8Array(want) });
    e({ op: 'opcode', code: 'OP_CAT' });
    e({ op: 'push', value: BigInt(want) });
    e({ op: 'opcode', code: 'OP_SPLIT' });
    e({ op: 'drop' });
  });
  t.nm.push(flagName);
  t.nm.push(name);
}

/**
 * bn254EmitCoordCanonVerify — R-141: a BN254 G1 Point's two coordinates must be
 * FIELD ELEMENTS, aborting form. The direct analogue of
 * `emitCoordCanonVerify` (R-117), with the placement decision re-derived for
 * this curve rather than copied.
 *
 * `bn254DecomposePoint` BIN2NUMs each half as an UNSIGNED integer, so any value
 * that fits 32 bytes is accepted. On BN254 that is wider than on secp256k1:
 * p is ~2^253.6, so `x + p < 2^256` for EVERY x < p — the alias exists for
 * every point on the curve, not just the small-x ones. Measured on the go-sdk
 * interpreter before this gate, with G = (1, 2):
 *
 *     bn254G1OnCurve(G)             -> 1
 *     bn254G1OnCurve((1+p) || 2)    -> 1
 *     bn254G1OnCurve(1 || (2+p))    -> 1
 *     bn254G1OnCurve(G || 0xff)     -> 1
 *
 * WHY THE VALUE BUILTINS ABORT. Unlike secp256k1's `affineAdd`, BN254's adder
 * is NOT fooled into a wrong answer by the alias — measured,
 * `bn254G1Add(G, (1+p)||2)` returns the correct 2G, because
 * `bn254G1InfinityFlag` reduces before it compares. The reason is different:
 * `bn254ComposePoint`'s own contract says callers must supply [0, p-1] and that
 * it does not check, and `bn254G1Negate` handed it the RAW decomposed x, so
 * `bn254G1Negate((1+p) || 2)` returned a blob whose x half is x + p — a value
 * builtin PRODUCING something that is not a point.
 *
 * Deliberately NOT folded into `bn254DecomposePoint`, for R-117's reason: that
 * helper also runs inside `emitBn254G1OnCurve`, which must return FALSE rather
 * than abort, and inside the Groth16 / pairing preambles, whose input-validation
 * policy lives in bn254_point_validation.go and is not this change's to move.
 */
function bn254EmitCoordCanonVerify(t: BN254Tracker, xName: string, yName: string): void {
  t.copyToTop(xName, '_cc_x');
  bn254PushFieldP(t, '_cc_px');
  t.rawBlock(['_cc_x', '_cc_px'], '_cc_xok', (e) => {
    e({ op: 'opcode', code: 'OP_LESSTHAN' });
  });
  t.copyToTop(yName, '_cc_y');
  bn254PushFieldP(t, '_cc_py');
  t.rawBlock(['_cc_y', '_cc_py'], '_cc_yok', (e) => {
    e({ op: 'opcode', code: 'OP_LESSTHAN' });
  });
  t.rawBlock(['_cc_xok', '_cc_yok'], null, (e) => {
    e({ op: 'opcode', code: 'OP_BOOLAND' });
    e({ op: 'opcode', code: 'OP_VERIFY' });
  });
}

/**
 * bn254EmitPointGate -- F-0063, the BN254 twin of the R-157 gate on ecMul: the base point of the
 * scalar ladder must be ON the curve or be the all-zero O. ABORTS otherwise.
 * Reads both coordinates WITHOUT consuming them.
 *
 * The ladder computes ((k mod r) + 3r)*P, and +3r is a no-op only when ord(P)
 * divides r. An off-curve P lies on another curve y^2 = x^3 + b', so the ladder
 * returned a different point, and for P = (x, 0) it returned O for every k. O is
 * exempt because the builtins produce it and it is not on the curve; k*O is O.
 *
 * The caller checks first that x and y are in [0, p), so x == 0 AND y == 0 is
 * exactly the all-zero blob.
 * Byte-identical to `bn254EmitPointGate` in compilers/go/codegen/bn254.go.
 */
function bn254EmitPointGate(t: BN254Tracker, xName: string, yName: string): void {
  // lhs = y^2
  t.copyToTop(yName, '_pg_y');
  bn254FieldSqr(t, '_pg_y', '_pg_y2');
  // rhs = x^3 + 3
  t.copyToTop(xName, '_pg_x');
  bn254FieldSqr(t, '_pg_x', '_pg_x2');
  t.copyToTop(xName, '_pg_xc');
  bn254FieldMul(t, '_pg_x2', '_pg_xc', '_pg_x3');
  t.pushInt('_pg_three', 3n);
  bn254FieldAdd(t, '_pg_x3', '_pg_three', '_pg_rhs');
  t.rawBlock(['_pg_y2', '_pg_rhs'], '_pg_on', (e) => {
    e({ op: 'opcode', code: 'OP_NUMEQUAL' });
  });
  // isO = NOT (x OR y)
  t.copyToTop(xName, '_pg_xz');
  t.copyToTop(yName, '_pg_yz');
  t.rawBlock(['_pg_xz', '_pg_yz'], '_pg_isO', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLOR' });
    e({ op: 'opcode', code: 'OP_NOT' });
  });
  t.rawBlock(['_pg_on', '_pg_isO'], null, (e) => {
    e({ op: 'opcode', code: 'OP_BOOLOR' });
    e({ op: 'opcode', code: 'OP_VERIFY' });
  });
}

/**
 * emitBn254G1Add: add two BN254 G1 points. The all-zero O is the identity.
 * Stack in:  [point_a, point_b] (b on top)
 * Stack out: [result_point]
 */
export function emitBn254G1Add(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['_pa', '_pb'], emit);
  t.pushPrimeCache();
  bn254DecomposePoint(t, '_pa', 'px', 'py');
  bn254DecomposePoint(t, '_pb', 'qx', 'qy');
  // R-141: both points must be canonical before anything consumes them.
  bn254EmitCoordCanonVerify(t, 'px', 'py');
  bn254EmitCoordCanonVerify(t, 'qx', 'qy');
  // F-091: the omega-partner 0/0 slope fails closed.
  bn254G1OmegaCollisionVerify(t);
  // The flag must be computed BEFORE the add: bn254G1AffineAdd consumes
  // px/py/qx/qy.
  bn254G1InfinityFlag(t);
  // F-0084: an operand that is O gives the other operand.
  bn254G1SaveIdentitySum(t);
  bn254G1AffineAdd(t);
  bn254G1MaskInfinity(t);
  bn254G1AddIdentitySum(t);
  bn254ComposePoint(t, 'rx', 'ry', '_result');
  t.popPrimeCache();
}

/**
 * bn254EmitScalarReduce reduces a scalar to [0, r-1]: ((k mod r) + r) mod r.
 *
 * OP_MOD takes the sign of the DIVIDEND, so `k mod r` alone lands in (-r, r);
 * the `+ r, mod r` normalises the negative half. One push of r covers both
 * reductions - the same shape as emitScalarReduce in ec-codegen.ts, whose
 * numbers do NOT carry here (see emitBn254G1ScalarMul for the BN254 interval
 * bounds).
 *
 * Without it the ladder below is correct only while 2^255 <= k + 3r < 2^256.
 * A scalar >= 2^256 - 3r (about 2.2902*r) sets bit 256, which the loop never
 * reads, and one <= 2^255 - 3r drops k' under 2^255, invalidating the
 * accumulator seed; either way the ladder returns a DIFFERENT multiple of P
 * rather than failing. In Groth16 the scalars are the caller-supplied PUBLIC
 * INPUTS of vk_x = IC[0] + sum(IC[i] * pub_i), so the domain is
 * attacker-chosen.
 */
function bn254EmitScalarReduce(t: BN254Tracker, kName: string, resultName: string): void {
  t.pushBigInt('_r_red', BN254_R);
  t.rawBlock([kName, '_r_red'], resultName, (e) => {
    e({ op: 'opcode', code: 'OP_2DUP' });
    e({ op: 'opcode', code: 'OP_MOD' });
    e({ op: 'rot' });
    e({ op: 'drop' });
    e({ op: 'over' });
    e({ op: 'opcode', code: 'OP_ADD' });
    e({ op: 'swap' });
    e({ op: 'opcode', code: 'OP_MOD' });
  });
}

/**
 * emitBn254G1ScalarMul: scalar multiplication P * k on BN254 G1.
 * Stack in:  [point, scalar] (scalar on top)
 * Stack out: [result_point]
 *
 * ABORTS unless the point is on the curve or is the all-zero O.
 *
 * Uses 255-iteration MSB-first double-and-add with Jacobian coordinates.
 * k' = k + 3r ensures bit 255 is always set (r is the curve order).
 */
export function emitBn254G1ScalarMul(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['_pt', '_k'], emit);
  t.pushPrimeCache();
  // Decompose to affine base point
  bn254DecomposePoint(t, '_pt', 'ax', 'ay');
  // R-141: the ladder's base point must be canonical.
  bn254EmitCoordCanonVerify(t, 'ax', 'ay');
  // F-0063: it must also be on the curve, or be O.
  bn254EmitPointGate(t, 'ax', 'ay');

  // Reduce first: the +3r trick below is only sound for k in [0, r-1], and
  // the scalar is caller input.
  t.toTop('_k');
  bn254EmitScalarReduce(t, '_k', '_kr');
  t.rename('_k');

  // k' = k + 3r: guarantees bit 255 is set.
  // k ∈ [0, r-1], so k+3r ∈ [3r, 4r-1]. Since 3r >= 2^255, bit 255
  // is always 1. Adding 3r (≡ 0 mod r) preserves the EC point: k*G = (k+3r)*G.
  t.toTop('_k');
  t.pushBigInt('_r1', BN254_R);
  t.rawBlock(['_k', '_r1'], '_kr1', (e) => {
    e({ op: 'opcode', code: 'OP_ADD' });
  });
  t.pushBigInt('_r2', BN254_R);
  t.rawBlock(['_kr1', '_r2'], '_kr2', (e) => {
    e({ op: 'opcode', code: 'OP_ADD' });
  });
  t.pushBigInt('_r3', BN254_R);
  t.rawBlock(['_kr2', '_r3'], '_kr3', (e) => {
    e({ op: 'opcode', code: 'OP_ADD' });
  });
  t.rename('_k');

  // Init accumulator = P (bit 255 of k+3r is always 1)
  t.copyToTop('ax', 'jx');
  t.copyToTop('ay', 'jy');
  t.pushInt('jz', 1n);

  // 255 iterations: bits 254 down to 0
  for (let bit = 254; bit >= 0; bit--) {
    // Double accumulator
    bn254G1JacobianDouble(t);

    // Extract bit: (k >> bit) & 1, using OP_RSHIFTNUM / OP_2DIV
    t.copyToTop('_k', '_k_copy');
    if (bit === 1) {
      // Single-bit shift: OP_2DIV (no push needed)
      t.rawBlock(['_k_copy'], '_shifted', (e) => {
        e({ op: 'opcode', code: 'OP_2DIV' });
      });
    } else if (bit > 1) {
      // Multi-bit shift: push shift amount, OP_RSHIFTNUM
      t.pushInt('_shift', BigInt(bit));
      t.rawBlock(['_k_copy', '_shift'], '_shifted', (e) => {
        e({ op: 'opcode', code: 'OP_RSHIFTNUM' });
      });
    } else {
      t.rename('_shifted');
    }
    t.pushInt('_two', 2n);
    t.rawBlock(['_shifted', '_two'], '_bit', (e) => {
      e({ op: 'opcode', code: 'OP_MOD' });
    });

    // Move _bit to TOS and remove from tracker BEFORE generating add ops,
    // because OP_IF consumes _bit and the add ops run with _bit already gone.
    t.toTop('_bit');
    t.nm.pop(); // _bit consumed by IF
    const addOps: StackOp[] = [];
    const addEmit = (op: StackOp) => addOps.push(op);
    // Only the LAST step can be handed accumulator == -base (k = 0 mod r);
    // see bn254BuildJacobianAddAffineInline for why the strict H == 0 AND
    // R == 0 test is paid there and nowhere else.
    bn254BuildJacobianAddAffineInline(addEmit, t, bit === 0);
    assertArmsMatchDeclaredResult(addOps, [], null);
    emit({ op: 'if', then: addOps, else: [] });
  }

  // Convert Jacobian to affine
  bn254G1JacobianToAffine(t, '_rx', '_ry');

  // Clean up base point and scalar
  t.toTop('ax');
  t.drop();
  t.toTop('ay');
  t.drop();
  t.toTop('_k');
  t.drop();

  // Compose result
  bn254ComposePoint(t, '_rx', '_ry', '_result');
  t.popPrimeCache();
}

/**
 * emitBn254G1Negate: negate a BN254 G1 point (x, p - y).
 * Stack in:  [point]
 * Stack out: [negated_point]
 */
export function emitBn254G1Negate(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['_pt'], emit);
  t.pushPrimeCache();
  bn254G1Negate(t, '_pt', '_result');
  t.popPrimeCache();
}

/**
 * emitBn254G1OnCurve: check if point is on BN254 G1 (y^2 = x^3 + 3 mod p).
 * Stack in:  [point]
 * Stack out: [boolean]
 */
export function emitBn254G1OnCurve(emit: (op: StackOp) => void): void {
  const t = new BN254Tracker(['_pt'], emit);
  t.pushPrimeCache();

  // R-141: width. `bn254G1OnCurve(G || 0xff)` returned TRUE — the OP_SPLIT at
  // 32 inside the decomposer discarded the surplus byte. Clamp and remember the
  // width rather than abort, because this predicate must stay TOTAL; the flag
  // is ANDed into the result at the end. Same shape as emitEcOnCurve's
  // CL-BUG-095 gate, and it also means the aborting verify now inside
  // bn254DecomposePoint can never fire on this path.
  bn254EmitPointLengthGate(t, '_pt', 64, '_len_ok');

  bn254DecomposePoint(t, '_pt', '_x', '_y');

  // R-141: coordinate canonicity. The decomposer BIN2NUMs each coordinate as an
  // unsigned value that may be >= p, and every field operation below silently
  // reduces mod p, so a non-canonical ENCODING of a real point passed. p is
  // ~2^253.6 here, so x + p < 2^256 for EVERY x < p: unlike secp256k1, the
  // alias exists for every point on the curve. Reject it — require x < p AND
  // y < p — and AND the result in at the end so the predicate still returns a
  // boolean.
  t.copyToTop('_x', '_x_lt');
  bn254PushFieldP(t, '_p_for_x');
  t.rawBlock(['_x_lt', '_p_for_x'], '_x_canon', (e) => {
    e({ op: 'opcode', code: 'OP_LESSTHAN' });
  });
  t.copyToTop('_y', '_y_lt');
  bn254PushFieldP(t, '_p_for_y');
  t.rawBlock(['_y_lt', '_p_for_y'], '_y_canon', (e) => {
    e({ op: 'opcode', code: 'OP_LESSTHAN' });
  });
  t.toTop('_x_canon');
  t.toTop('_y_canon');
  t.rawBlock(['_x_canon', '_y_canon'], '_canon', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLAND' });
  });

  // lhs = y^2
  bn254FieldSqr(t, '_y', '_y2');

  // rhs = x^3 + 3
  t.copyToTop('_x', '_x_copy');
  bn254FieldSqr(t, '_x', '_x2');
  bn254FieldMul(t, '_x2', '_x_copy', '_x3');
  t.pushInt('_three', 3n); // b = 3 for BN254
  bn254FieldAdd(t, '_x3', '_three', '_rhs');

  // Compare
  t.toTop('_y2');
  t.toTop('_rhs');
  t.rawBlock(['_y2', '_rhs'], '_curve_eq', (e) => {
    e({ op: 'opcode', code: 'OP_EQUAL' });
  });

  // on-curve = right width AND canonical AND curve-equation
  t.toTop('_canon');
  t.toTop('_curve_eq');
  t.rawBlock(['_canon', '_curve_eq'], '_eq_ok', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLAND' });
  });
  t.toTop('_len_ok');
  t.toTop('_eq_ok');
  t.rawBlock(['_len_ok', '_eq_ok'], '_result', (e) => {
    e({ op: 'opcode', code: 'OP_BOOLAND' });
  });
  t.popPrimeCache();
}
