import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { StackOp } from '../ir/stack-ir.js';

// F-0963 (CL-GAP-204) — the conditional add of every scalar-multiplication
// ladder goes through the arm-depth check of R-285. The check used to run only
// in `emitIf`, which no codegen calls: the ladders emit the `if` themselves. A
// tracker model that differs from the emitted opcodes gives a wrong locking
// script, not an error, so each step must be checked.
//
// What this does NOT prove: that the ladders of the other six compilers are
// checked. They have no such check. Their bytes are compared with TypeScript's.

const seen = vi.hoisted(() => ({ calls: 0, failAt: -1 }));
vi.mock('../passes/stack-op-effects.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../passes/stack-op-effects.js')>();
  return {
    ...real,
    stackDelta: (ops: readonly StackOp[]) => {
      const n = real.stackDelta(ops);
      return seen.calls++ === seen.failAt ? n + 1 : n;
    },
  };
});

const { emitEcMul } = await import('../passes/ec-codegen.js');
const { emitP256Mul, emitP384Mul } = await import('../passes/p256-p384-codegen.js');
const { emitBn254G1ScalarMul } = await import('../passes/bn254-codegen.js');

const LADDERS: [string, (emit: (op: StackOp) => void) => void, number][] = [
  ['secp256k1', emitEcMul, 257],
  ['P-256', emitP256Mul, 257],
  ['P-384', emitP384Mul, 385],
  ['BN254 G1', emitBn254G1ScalarMul, 255],
];

describe('F-0963: the scalar-multiplication ladders check their arms', () => {
  beforeEach(() => {
    seen.calls = 0;
    seen.failAt = -1;
  });

  for (const [name, emitMul, steps] of LADDERS) {
    it(`${name}: both arms of all ${steps} steps`, () => {
      const ops: StackOp[] = [];
      emitMul((op) => ops.push(op));
      expect(ops.filter((op) => op.op === 'if' && op.then.length > 20)).toHaveLength(steps);
      expect(seen.calls).toBe(2 * steps);
    });

    it(`${name}: a step whose arm leaves another item is refused`, () => {
      seen.failAt = 2 * (steps - 1);
      expect(() => emitMul(() => {})).toThrow(/branch arms leave different stack depths/);
    });
  }
});
