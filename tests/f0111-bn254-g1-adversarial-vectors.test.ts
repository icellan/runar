/**
 * F-0111 (CL-GAP-475 / AG-BUG-066, adversarial-point half): the BN254 G1
 * research vectors had no adversarial points.
 *
 * Before this item `tests/vectors/bn254_g1.json` held 80 vectors: 25 adds of
 * the form iG + jG with i, j in 1..5, and 55 scalar multiplications, every one
 * of them with base point G. F-0102 widened the scalars; it did not touch the
 * points. So no vector:
 *   - added two points that are not small multiples of G, or doubled one via add;
 *   - multiplied any base other than G, or used a scalar >= r (or r - 1);
 *   - produced the point at infinity O (64 zero bytes): P + (-P), k*P for
 *     k = 0 mod r;
 *   - fed bn254G1OnCurve an off-curve point (wrong y, or a small-order point
 *     on another j = 0 curve y^2 = x^3 + b', the invalid-curve attack shape);
 *   - fed bn254G1Add the F-091 omega-partner pair it is documented to refuse.
 *
 * G1 has cofactor 1, so there are no small-subgroup points ON the curve to
 * vector; the small-order points here are deliberately OFF it.
 *
 * On-curve, non-identity cases are appended to bn254_g1.json, whose consumer
 * (packages/runar-go/bn254_vectors_test.go TestBN254G1_OnCurve) asserts that
 * every point in that file is on the curve. Everything involving O or an
 * off-curve point lives in bn254_g1_adversarial.json instead, with its own
 * consumer (TestBN254G1_Adversarial_GnarkVectors).
 *
 * Deliberately NOT in either file:
 *   - any O operand to add (O + O, O + Q, Q + O: F-0084, a deferred user
 *     decision). For Q != O the native Bn254G1Add answers Q while the compiled
 *     script returns an off-curve value; O + O agrees today only because the
 *     script's Fermat inverse gives inv(0) = 0. A vector here would encode one
 *     branch of that decision.
 *   - Non-canonical encodings such as (1 + p, 2). The script's R-141 gate
 *     rejects them; the native Bn254G1OnCurve reduces mod p and accepts. Same
 *     reason: reported as a finding, not vectored.
 *
 * What this proves: both files carry each adversarial class above, and every
 * expected value in them (old and new) agrees with an independent bigint
 * affine implementation written here, not gnark-crypto and not the Go mock.
 * What it does NOT prove: that the native Go or the compiled script handles
 * them -- the Go consumers prove that -- nor anything about G2.
 */

import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const vectorsDir = resolve(dirname(fileURLToPath(import.meta.url)), 'vectors');
const P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

type Pt = { x: bigint; y: bigint } | null; // null = O

const mod = (a: bigint, m: bigint = P): bigint => ((a % m) + m) % m;
function inv(a: bigint): bigint {
  let [r0, r1] = [mod(a), P];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new Error('not invertible');
  return mod(s0);
}
function add(a: Pt, b: Pt): Pt {
  if (a === null) return b;
  if (b === null) return a;
  if (a.x === b.x) {
    if (mod(a.y + b.y) === 0n) return null;
    const s = mod(3n * a.x * a.x * inv(2n * a.y));
    const x = mod(s * s - 2n * a.x);
    return { x, y: mod(s * (a.x - x) - a.y) };
  }
  const s = mod((b.y - a.y) * inv(b.x - a.x));
  const x = mod(s * s - a.x - b.x);
  return { x, y: mod(s * (a.x - x) - a.y) };
}
function mul(p: Pt, k: bigint): Pt {
  let acc: Pt = null;
  let d = p;
  for (let e = k; e > 0n; e >>= 1n) {
    if (e & 1n) acc = add(acc, d);
    d = add(d, d);
  }
  return acc;
}
const onCurve = (x: bigint, y: bigint): boolean => mod(y * y) === mod(x * x * x + 3n);

const h = (s: string): bigint => BigInt('0x' + s);
const pt = (x: string, y: string): Pt => (h(x) === 0n && h(y) === 0n ? null : { x: h(x), y: h(y) });
const same = (a: Pt, b: Pt): boolean => (a === null ? b === null : b !== null && a.x === b.x && a.y === b.y);

interface G1Vec {
  op: string;
  ax: string;
  ay: string;
  bx?: string;
  by?: string;
  scalar?: string;
  expected_x?: string;
  expected_y?: string;
  expected_on_curve?: boolean;
  expect_abort?: boolean;
  description: string;
}
const load = (name: string): G1Vec[] =>
  (JSON.parse(readFileSync(resolve(vectorsDir, name), 'utf8')) as { vectors: G1Vec[] }).vectors;

const G: Pt = { x: 1n, y: 2n };
const smallMultipleX = new Set<bigint>();
for (let k = 1n, q: Pt = G; k <= 10n; k++, q = add(q, G)) smallMultipleX.add(q!.x);
const isWide = (x: string): boolean => !smallMultipleX.has(h(x));

describe('F-0111: bn254_g1.json carries adversarial on-curve cases', () => {
  const vecs = load('bn254_g1.json');
  const adds = vecs.filter((v) => v.op === 'add');
  const sms = vecs.filter((v) => v.op === 'scalar_mul');

  it('adds of two points that are not small multiples of G', () => {
    const n = adds.filter((v) => isWide(v.ax) && isWide(v.bx!) && v.ax !== v.bx).length;
    expect(n, `${n} wide-point adds`).toBeGreaterThanOrEqual(5);
  });

  it('doubling via add of a point that is not a small multiple of G', () => {
    const n = adds.filter((v) => isWide(v.ax) && v.ax === v.bx && v.ay === v.by).length;
    expect(n, `${n} wide P+P adds`).toBeGreaterThanOrEqual(3);
  });

  it('scalar_mul with a base other than G, and scalars r - 1 and >= r', () => {
    const nonG = sms.filter((v) => !(h(v.ax) === 1n && h(v.ay) === 2n));
    expect(nonG.length, 'non-G bases').toBeGreaterThanOrEqual(3);
    expect(sms.filter((v) => h(v.scalar!) === R - 1n).length, 'scalar r - 1').toBeGreaterThanOrEqual(1);
    expect(sms.filter((v) => h(v.scalar!) > R).length, 'scalar > r').toBeGreaterThanOrEqual(2);
  });

  it('every point is on the curve and not O (the existing consumer requires it)', () => {
    for (const v of vecs) {
      expect(onCurve(h(v.ax), h(v.ay)), `${v.description}: A`).toBe(true);
      expect(onCurve(h(v.expected_x!), h(v.expected_y!)), `${v.description}: expected`).toBe(true);
    }
  });

  it('every expected value matches an independent bigint implementation', () => {
    for (const v of vecs) {
      const a = pt(v.ax, v.ay);
      const got = v.op === 'add' ? add(a, pt(v.bx!, v.by!)) : mul(a, h(v.scalar!));
      expect(same(got, pt(v.expected_x!, v.expected_y!)), v.description).toBe(true);
    }
  });
});

describe('F-0111: bn254_g1_adversarial.json carries identity and off-curve cases', () => {
  const file = resolve(vectorsDir, 'bn254_g1_adversarial.json');

  it('exists', () => {
    expect(existsSync(file), `${file} missing`).toBe(true);
  });

  const vecs = existsSync(file) ? load('bn254_g1_adversarial.json') : [];
  const isO = (x?: string, y?: string): boolean => x !== undefined && h(x) === 0n && h(y!) === 0n;
  const adds = vecs.filter((v) => v.op === 'add' && !v.expect_abort);
  const sms = vecs.filter((v) => v.op === 'scalar_mul');
  const oc = vecs.filter((v) => v.op === 'on_curve');

  it('P + (-P) = O, for G and for a point that is not a small multiple of G', () => {
    const neg = adds.filter(
      (v) => !isO(v.ax, v.ay) && h(v.ax) === h(v.bx!) && mod(h(v.ay) + h(v.by!)) === 0n && isO(v.expected_x, v.expected_y),
    );
    expect(neg.some((v) => !isWide(v.ax)), 'G + (-G)').toBe(true);
    expect(neg.some((v) => isWide(v.ax)), 'wide P + (-P)').toBe(true);
  });

  it('no add has an O operand (O + O, O + Q, Q + O all wait on F-0084)', () => {
    // F-0084 is an undecided user choice between identity handling in the
    // script and refusing O operands in the mock. Any O-operand vector pins
    // one branch of it (O + O only "works" in the script via inv(0) = 0), so
    // none is checked in until that decision is made.
    const withO = vecs.filter((v) => v.op === 'add' && (isO(v.ax, v.ay) || isO(v.bx, v.by)));
    expect(withO.map((v) => v.description)).toEqual([]);
  });

  it('k * P = O for k = 0, k = r and k = 2r', () => {
    for (const k of [0n, R, 2n * R]) {
      expect(
        sms.some((v) => h(v.scalar!) === k && !isO(v.ax, v.ay) && isO(v.expected_x, v.expected_y)),
        `k = ${k}`,
      ).toBe(true);
    }
  });

  it('on_curve: O, wrong y, and small-order points on other j = 0 curves are rejected; controls accepted', () => {
    const rej = oc.filter((v) => v.expected_on_curve === false);
    expect(rej.some((v) => isO(v.ax, v.ay)), 'O').toBe(true);
    // 2-torsion on y^2 = x^3 + b' with b' != 3: y = 0, x^3 != -3.
    expect(rej.some((v) => h(v.ay) === 0n && h(v.ax) !== 0n), 'order-2 invalid-curve point').toBe(true);
    // 3-torsion on y^2 = x^3 + b' with b' != 3: x = 0, y^2 != 3.
    expect(rej.some((v) => h(v.ax) === 0n && h(v.ay) !== 0n), 'order-3 invalid-curve point').toBe(true);
    // Right x (a real point's x) with the wrong y.
    expect(
      rej.some((v) => h(v.ax) !== 0n && h(v.ay) !== 0n && isWide(v.ax) && mod(h(v.ax) ** 3n + 3n) !== 0n),
      'wrong-y point',
    ).toBe(true);
    expect(oc.filter((v) => v.expected_on_curve === true).length, 'accept controls').toBeGreaterThanOrEqual(2);
  });

  it('the F-091 omega-partner pair is a documented abort', () => {
    const ab = vecs.filter((v) => v.op === 'add' && v.expect_abort === true);
    expect(ab.length).toBeGreaterThanOrEqual(2);
    for (const v of ab) {
      expect(h(v.ax) !== h(v.bx!) && mod(h(v.ay) + h(v.by!)) === 0n, v.description).toBe(true);
      expect(onCurve(h(v.ax), h(v.ay)) && onCurve(h(v.bx!), h(v.by!)), v.description).toBe(true);
    }
  });

  it('every expected value matches an independent bigint implementation', () => {
    for (const v of vecs) {
      for (const c of [v.ax, v.ay, v.bx, v.by, v.expected_x, v.expected_y]) {
        if (c !== undefined) expect(h(c) < P, `${v.description}: non-canonical coordinate`).toBe(true);
      }
      if (v.op === 'on_curve') {
        // O is rejected by contract (native and script evaluate y^2 = x^3 + 3 directly).
        expect(onCurve(h(v.ax), h(v.ay)), v.description).toBe(v.expected_on_curve);
      } else if (v.op === 'add' && v.expect_abort) {
        expect(v.expected_x, v.description).toBeUndefined();
      } else {
        const a = pt(v.ax, v.ay);
        const got = v.op === 'add' ? add(a, pt(v.bx!, v.by!)) : mul(a, h(v.scalar!));
        expect(same(got, pt(v.expected_x!, v.expected_y!)), v.description).toBe(true);
      }
    }
  });
});
