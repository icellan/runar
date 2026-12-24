// INTERPRETER-ONLY: spendability covered by conformance/witnesses/real-crypto/math-demo.json
// (real deploy->call->@bsv/sdk Spend on THIS source, with a pinned expectedState).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'MathDemo.runar.ts'), 'utf8');

describe('MathDemo', () => {
  // --- safediv ---
  describe('divideBy (safediv)', () => {
    it('divides value evenly', () => {
      const c = TestContract.fromSource(source, { value: 100n });
      const r = c.call('divideBy', { divisor: 5n });
      expect(r.success).toBe(true);
      expect(c.state.value).toBe(20n);
    });

    it('truncates toward zero', () => {
      const c = TestContract.fromSource(source, { value: 7n });
      c.call('divideBy', { divisor: 2n });
      expect(c.state.value).toBe(3n);
    });

    it('rejects division by zero', () => {
      const c = TestContract.fromSource(source, { value: 10n });
      const r = c.call('divideBy', { divisor: 0n });
      expect(r.success).toBe(false);
      // F-1262: success === false alone also accepts any unrelated failure. The
      // interpreter names the safediv guard, and the refused call leaves the value alone.
      expect(r.error).toBe('safediv: division by zero');
      expect(c.state.value).toBe(10n);
    });
  });

  // --- percentOf ---
  describe('withdrawWithFee (percentOf)', () => {
    it('deducts amount plus fee in basis points', () => {
      const c = TestContract.fromSource(source, { value: 10000n });
      // Withdraw 1000 with 500 bps (5%) fee → fee = 50, total = 1050
      const r = c.call('withdrawWithFee', { amount: 1000n, feeBps: 500n });
      expect(r.success).toBe(true);
      expect(c.state.value).toBe(8950n);
    });

    it('rejects if insufficient balance', () => {
      const c = TestContract.fromSource(source, { value: 100n });
      const r = c.call('withdrawWithFee', { amount: 100n, feeBps: 1000n });
      expect(r.success).toBe(false);
      // F-1262: the amount alone (100) fits the balance (100); only the 10 fee
      // (1000 bps) pushes the total to 110, so the balance assertion is what refuses.
      expect(r.error).toBe('assert failed');
      expect(c.state.value).toBe(100n);
      // neighbouring valid call through the same harness: 90 + 9 = 99 <= 100
      expect(c.call('withdrawWithFee', { amount: 90n, feeBps: 1000n }).success).toBe(true);
      expect(c.state.value).toBe(1n);
    });

    it('handles zero fee', () => {
      const c = TestContract.fromSource(source, { value: 1000n });
      const r = c.call('withdrawWithFee', { amount: 500n, feeBps: 0n });
      expect(r.success).toBe(true);
      expect(c.state.value).toBe(500n);
    });
  });

  // --- clamp ---
  describe('clampValue (clamp)', () => {
    it('clamps value below minimum up to lo', () => {
      const c = TestContract.fromSource(source, { value: 3n });
      c.call('clampValue', { lo: 10n, hi: 100n });
      expect(c.state.value).toBe(10n);
    });

    it('clamps value above maximum down to hi', () => {
      const c = TestContract.fromSource(source, { value: 200n });
      c.call('clampValue', { lo: 10n, hi: 100n });
      expect(c.state.value).toBe(100n);
    });

    it('leaves value in range unchanged', () => {
      const c = TestContract.fromSource(source, { value: 50n });
      c.call('clampValue', { lo: 10n, hi: 100n });
      expect(c.state.value).toBe(50n);
    });
  });

  // --- sign ---
  describe('normalize (sign)', () => {
    it('returns 1 for positive', () => {
      const c = TestContract.fromSource(source, { value: 42n });
      c.call('normalize');
      expect(c.state.value).toBe(1n);
    });

    it('returns -1 for negative', () => {
      const c = TestContract.fromSource(source, { value: -7n });
      c.call('normalize');
      expect(c.state.value).toBe(-1n);
    });

    it('returns 0 for zero', () => {
      const c = TestContract.fromSource(source, { value: 0n });
      c.call('normalize');
      expect(c.state.value).toBe(0n);
    });
  });

  // --- pow ---
  //
  // READ THIS BEFORE ADDING A CASE HERE. `TestContract` runs the INTERPRETER,
  // not the compiled script -- the same distinction that hid R-169's `sqrt`
  // half, and its `pow` half too. The emitted script unrolls 32 conditional
  // multiplies, so it computed base^min(exp, 32) and returned that CLAMPED
  // value with no error for any larger exponent, while the interpreter every
  // assertion below drives was exact. Every exponent this block originally
  // pinned (0, 1, 5, 10) is inside the clamp, which is exactly why a green
  // suite proved nothing.
  //
  // Coverage of the EMITTED SCRIPT lives in
  // `packages/runar-compiler/src/__tests__/r169-pow-exponent-domain.test.ts`
  // (executed on ScriptVM against JavaScript's own BigInt `**`) and in
  // `conformance/witnesses/real-crypto/math-demo.json` (real secp256k1 spends,
  // with the past-bound rows at base 1 and 0 -- the only bases where the clamp
  // is invisible to the covenant's own state check). A case added here does
  // NOT cover the script.
  describe('exponentiate (pow)', () => {
    it('computes 2^10 = 1024', () => {
      const c = TestContract.fromSource(source, { value: 2n });
      c.call('exponentiate', { exp: 10n });
      expect(c.state.value).toBe(1024n);
    });

    it('computes x^0 = 1', () => {
      const c = TestContract.fromSource(source, { value: 99n });
      c.call('exponentiate', { exp: 0n });
      expect(c.state.value).toBe(1n);
    });

    it('computes x^1 = x', () => {
      const c = TestContract.fromSource(source, { value: 7n });
      c.call('exponentiate', { exp: 1n });
      expect(c.state.value).toBe(7n);
    });

    it('computes 3^5 = 243', () => {
      const c = TestContract.fromSource(source, { value: 3n });
      c.call('exponentiate', { exp: 5n });
      expect(c.state.value).toBe(243n);
    });

    it('REFUSES an exponent past 32 rather than returning value^32', () => {
      // The third implementation of the same builtin. The script aborts on
      // `OP_DUP <0> <33> OP_WITHIN OP_VERIFY` and the constant folder declines
      // to fold; the interpreter must refuse on the same boundary or `pow`
      // means different things depending on which one you ask.
      //
      // `call` REPORTS failure, it does not throw -- and the reason is checked,
      // not just the boolean. Asserting only `success === false` would be
      // satisfied by any unrelated failure (a bad arg name, a missing method),
      // and "state unchanged" alone would be satisfied by a no-op.
      for (const exp of [33n, 40n, 257n]) {
        const c = TestContract.fromSource(source, { value: 2n });
        const r = c.call('exponentiate', { exp });
        expect(r.success, `pow(2, ${exp}) must be refused`).toBe(false);
        expect(r.error).toMatch(/pow: exponent outside the supported domain/);
        expect(c.state.value).toBe(2n);
      }
    });

    it('REFUSES a negative exponent', () => {
      // Before R-169 the script returned 1 here (no round takes its branch),
      // the folder declined and the interpreter threw -- one builtin, three
      // different answers. All three now refuse.
      for (const exp of [-1n, -32n]) {
        const c = TestContract.fromSource(source, { value: 2n });
        const r = c.call('exponentiate', { exp });
        expect(r.success, `pow(2, ${exp}) must be refused`).toBe(false);
        expect(r.error).toMatch(/pow: negative exponent/);
        expect(c.state.value).toBe(2n);
      }
    });

    it('CONTROL: exp = 32, the boundary, still works', () => {
      // An over-strict guard (`exp < 32`) reddens this while leaving every
      // refusal above green.
      const c = TestContract.fromSource(source, { value: 2n });
      c.call('exponentiate', { exp: 32n });
      expect(c.state.value).toBe(4294967296n);
    });
  });

  // --- sqrt ---
  //
  // READ THIS BEFORE ADDING A CASE HERE. `TestContract` runs the INTERPRETER,
  // not the compiled script. For most of this file that distinction does not
  // matter; for `sqrt` it hid a real defect for the life of the builtin (R-169).
  // The emitted script ran 16 unconditional Newton rounds with no convergence
  // break and returned 3 for sqrt(8), 8 for sqrt(63) and 15280627 for
  // sqrt(10^12), while the interpreter -- which every assertion below drives --
  // was correct the whole time. Note that the four values this block originally
  // pinned (100, 0, 10, 1000000) are ALL values where the broken script happened
  // to agree, which is exactly why a green suite proved nothing.
  //
  // Coverage of the EMITTED SCRIPT lives in
  // `packages/runar-compiler/src/__tests__/r169-sqrt-newton-convergence.test.ts`
  // (executed on ScriptVM against `s*s <= n < (s+1)^2`) and in
  // `conformance/witnesses/real-crypto/math-demo.json` (real secp256k1 spends
  // with pinned expectedState). A case added here does NOT cover the script.
  describe('squareRoot (sqrt)', () => {
    it('computes sqrt(99) = 9 — a value the emitted script got wrong (R-169)', () => {
      const c = TestContract.fromSource(source, { value: 99n });
      c.call('squareRoot');
      expect(c.state.value).toBe(9n);
    });

    it('computes sqrt(100) = 10', () => {
      const c = TestContract.fromSource(source, { value: 100n });
      c.call('squareRoot');
      expect(c.state.value).toBe(10n);
    });

    it('computes sqrt(0) = 0', () => {
      const c = TestContract.fromSource(source, { value: 0n });
      c.call('squareRoot');
      expect(c.state.value).toBe(0n);
    });

    it('computes floor sqrt of non-perfect square', () => {
      const c = TestContract.fromSource(source, { value: 10n });
      c.call('squareRoot');
      expect(c.state.value).toBe(3n);
    });

    it('computes sqrt(1000000) = 1000', () => {
      const c = TestContract.fromSource(source, { value: 1000000n });
      c.call('squareRoot');
      expect(c.state.value).toBe(1000n);
    });
  });

  // --- gcd ---
  describe('reduceGcd (gcd)', () => {
    it('computes gcd(12, 8) = 4', () => {
      const c = TestContract.fromSource(source, { value: 12n });
      c.call('reduceGcd', { other: 8n });
      expect(c.state.value).toBe(4n);
    });

    it('computes gcd(7, 13) = 1 (coprime)', () => {
      const c = TestContract.fromSource(source, { value: 7n });
      c.call('reduceGcd', { other: 13n });
      expect(c.state.value).toBe(1n);
    });

    it('computes gcd(0, 5) = 5', () => {
      const c = TestContract.fromSource(source, { value: 0n });
      c.call('reduceGcd', { other: 5n });
      expect(c.state.value).toBe(5n);
    });
  });

  // --- mulDiv ---
  describe('scaleByRatio (mulDiv)', () => {
    it('computes (1000 * 3) / 4 = 750', () => {
      const c = TestContract.fromSource(source, { value: 1000n });
      c.call('scaleByRatio', { numerator: 3n, denominator: 4n });
      expect(c.state.value).toBe(750n);
    });

    it('handles large intermediate products', () => {
      const c = TestContract.fromSource(source, { value: 1000000n });
      c.call('scaleByRatio', { numerator: 999999n, denominator: 1000000n });
      // (1000000 * 999999) / 1000000 = 999999
      expect(c.state.value).toBe(999999n);
    });
  });

  // --- log2 ---
  describe('computeLog2 (log2)', () => {
    it('computes log2(1) = 0', () => {
      const c = TestContract.fromSource(source, { value: 1n });
      c.call('computeLog2');
      expect(c.state.value).toBe(0n);
    });

    it('computes log2(1024) = 10', () => {
      const c = TestContract.fromSource(source, { value: 1024n });
      c.call('computeLog2');
      expect(c.state.value).toBe(10n);
    });

    it('computes floor log2 for non-powers', () => {
      const c = TestContract.fromSource(source, { value: 100n });
      c.call('computeLog2');
      // floor(log2(100)) = 6
      expect(c.state.value).toBe(6n);
    });
  });

  // --- composition ---
  describe('composing multiple math operations', () => {
    it('chains operations correctly', () => {
      const c = TestContract.fromSource(source, { value: 10000n });
      // Withdraw 2000 with 250 bps (2.5%) fee → fee=50, total=2050 → 7950
      c.call('withdrawWithFee', { amount: 2000n, feeBps: 250n });
      expect(c.state.value).toBe(7950n);
      // Divide by 3 → 2650
      c.call('divideBy', { divisor: 3n });
      expect(c.state.value).toBe(2650n);
      // Clamp to [0, 2000] → 2000
      c.call('clampValue', { lo: 0n, hi: 2000n });
      expect(c.state.value).toBe(2000n);
    });
  });
});
