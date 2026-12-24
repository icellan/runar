/**
 * F-0880 (CL-GAP-083) — EC algebraic-optimizer rewrites on degenerate scalars,
 * checked by EXECUTION, not by reading the rewritten ANF.
 *
 * The optimizer fuses `ecAdd(ecMulGen(k1), ecMulGen(k2))` into
 * `ecMulGen(k1 + k2 mod n)` (rule 10), `ecMul(ecMul(p, k1), k2)` into
 * `ecMul(p, k1 * k2 mod n)` (rule 9) and the same-point `ecAdd(ecMul(p, k1),
 * ecMul(p, k2))` into `ecMul(p, k1 + k2 mod n)` (rule 11). The suites only ever
 * used scalars 3 and 5, plus one `(n-1) * 2` fold, so the cases where the sum
 * or product wraps to 0 or 1 (identity, generator), where k1 == k2 (a
 * doubling), and where the rewrite changes the script's SIZE but must not
 * change its VERDICT were never executed.
 *
 * Every row compiles the same source twice, optimizer on and off, executes both
 * locking scripts on the real @bsv/sdk Spend through ScriptVM, and requires:
 *   - the optimizer-on script is strictly SHORTER (the rewrite fired, so the
 *     row is not comparing a script with itself);
 *   - both accept when the asserted point is the mathematically correct one,
 *     and both reject when it is not (a wrong point must not pass because the
 *     rewrite fused the wrong scalar).
 *
 * Does not prove: runtime (non-constant) scalars (the rules decline them),
 * fold-off byte parity across tiers (conformance), or the other six tiers'
 * optimizers, which have their own rewrite-value tests.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { ScriptVM } from '../index.js';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const mod = (a: bigint, m: bigint) => ((a % m) + m) % m;
function inv(a: bigint, m: bigint): bigint {
  let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0, m);
}
type Pt = [bigint, bigint] | null;
function add(a: Pt, b: Pt): Pt {
  if (!a) return b;
  if (!b) return a;
  if (a[0] === b[0]) {
    if (mod(a[1] + b[1], P) === 0n) return null;
    const s = mod(3n * a[0] * a[0] * inv(2n * a[1], P), P);
    const x = mod(s * s - 2n * a[0], P);
    return [x, mod(s * (a[0] - x) - a[1], P)];
  }
  const s = mod((b[1] - a[1]) * inv(b[0] - a[0], P), P);
  const x = mod(s * s - a[0] - b[0], P);
  return [x, mod(s * (a[0] - x) - a[1], P)];
}
function mul(k: bigint, base: Pt = [GX, GY]): Pt {
  k = mod(k, N);
  let acc: Pt = null;
  for (let i = 255; i >= 0; i--) {
    acc = add(acc, acc);
    if ((k >> BigInt(i)) & 1n) acc = add(acc, base);
  }
  return acc;
}
const hex32 = (n: bigint) => n.toString(16).padStart(64, '0');
const point = (p: Pt) => (p ? hex32(p[0]) + hex32(p[1]) : '00'.repeat(64));

const WRONG = point(mul(7n));

interface Row {
  name: string;
  /** statements before the assert (rule 11 needs ONE shared point binding) */
  pre?: string;
  /** body expression of the asserted point */
  expr: string;
  expected: string;
}

const ROWS: Row[] = [
  {
    name: 'rule 10, k1 + k2 = n (the audit probe: (n-1)G + 1G is the identity)',
    expr: `ecAdd(ecMulGen(${N - 1n}n), ecMulGen(1n))`,
    expected: point(null),
  },
  {
    name: 'rule 10, k1 + k2 = n with neither scalar 1 (the sum wraps to ecMulGen(0))',
    expr: `ecAdd(ecMulGen(${N - 5n}n), ecMulGen(5n))`,
    expected: point(null),
  },
  {
    name: 'rule 10, k1 + k2 = n + 1 (the sum wraps to the generator)',
    expr: `ecAdd(ecMulGen(${N - 1n}n), ecMulGen(2n))`,
    expected: point(mul(1n)),
  },
  {
    name: 'rule 10, k1 == k2 (a doubling of the generator multiple)',
    expr: `ecAdd(ecMulGen(5n), ecMulGen(5n))`,
    expected: point(mul(10n)),
  },
  {
    name: 'rule 9, k1 * k2 wraps past n (k1 = n - 1, k2 = 2)',
    expr: `ecMul(ecMul(ecMulGen(9n), ${N - 1n}n), 2n)`,
    expected: point(mul(9n * (N - 2n))),
  },
  {
    name: 'rule 9, k1 * k2 = 0 (mod n) (k1 = n)',
    expr: `ecMul(ecMul(ecMulGen(9n), ${N}n), 3n)`,
    expected: point(null),
  },
  {
    name: 'rule 11, same point, k1 + k2 = n (the sum wraps to ecMul(p, 0))',
    pre: 'const q = ecMulGen(9n);',
    expr: `ecAdd(ecMul(q, ${N - 5n}n), ecMul(q, 5n))`,
    expected: point(null),
  },
  {
    name: 'rule 11, same point, k1 == k2',
    pre: 'const q = ecMulGen(9n);',
    expr: `ecAdd(ecMul(q, 5n), ecMul(q, 5n))`,
    expected: point(mul(90n)),
  },
];

function source(row: Row, expected: string): string {
  return `class E extends SmartContract {
  constructor() { super(); }
  public m() {
    ${row.pre ?? ''}
    assert(${row.expr} === toByteString('${expected}'));
  }
}
`;
}

function lockingHex(src: string, disableEcOptimizer: boolean): string {
  const r = compile(src, { fileName: 'E.runar.ts', disableEcOptimizer });
  expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
  return r.scriptHex!;
}

function accepts(locking: string): boolean {
  const r = new ScriptVM().execute(new Uint8Array(0), Uint8Array.from(Buffer.from(locking, 'hex')));
  return r.success;
}

describe('F-0880: EC optimizer rewrites on degenerate scalars, by execution', () => {
  for (const row of ROWS) {
    it(row.name, () => {
      const good = source(row, row.expected);
      const optimized = lockingHex(good, false);
      const unoptimized = lockingHex(good, true);
      expect(optimized.length, 'the rewrite must have fired and shrunk the script').toBeLessThan(unoptimized.length);

      expect(accepts(unoptimized), 'unoptimized script rejects the correct point').toBe(true);
      expect(accepts(optimized), 'optimized script rejects the correct point').toBe(true);

      // Control: the SAME shape asserting a wrong point is rejected by both,
      // so neither script is accepting vacuously.
      const bad = source(row, row.expected === WRONG ? point(mul(8n)) : WRONG);
      expect(accepts(lockingHex(bad, true)), 'unoptimized script accepts a wrong point').toBe(false);
      expect(accepts(lockingHex(bad, false)), 'optimized script accepts a wrong point').toBe(false);
    }, 120_000);
  }
});
