/**
 * F-0291 (AG-BUG-059 part 5): the BN254 pairing-vector gate checked G2 points
 * only for canonical limbs, accepted the point at infinity anywhere, and took
 * a class label (`bilinear:k=6`) on trust. A corpus whose G2 points were junk,
 * or whose e(O, Q) was recorded as something other than 1, passed.
 *
 * Every case below starts from the checked-in tests/vectors/bn254_pairing.json
 * and changes one thing.
 *
 * Proves: the gate refuses an off-twist G2 point, a point on the twist but
 * outside the order-r subgroup, a pairing with an infinity operand that is not
 * recorded as 1, a live single pairing recorded as 1, a class whose points do
 * not multiply to its label, and an all-zero corpus; and the checked-in file
 * passes unchanged.
 * Does not prove: that expected_gt is the pairing of the points. The gate does
 * not compute a pairing; the values are tied together only by bilinearity.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { checkInvariants } from '../conformance/scripts/check-bn254-pairing-invariants.mjs';

const FILE = resolve(__dirname, 'vectors/bn254_pairing.json');
interface Vec { op: string; g1_points: string[]; g2_points: string[]; group?: string; expected_gt: string[]; is_one: boolean; description: string }
const load = (): { vectors: Vec[] } => JSON.parse(readFileSync(FILE, 'utf8'));
const hex = (n: bigint) => n.toString(16).padStart(64, '0');
const ZERO = '0'.repeat(64);
/** x = 1 on y^2 = x^3 + 3/(9 + i); r times this point is not infinity. */
const OUT_OF_SUBGROUP = [
  hex(1n), ZERO,
  '2869111d5381f072f8e2728fdb825a51aadd70e52c9830e9ab4b871c0531f1bb',
  '0d1271953ed9ea0836846e70a1934187998c7f790cb4d7511b7f8da82de048a4',
];
const check = (mutate: (v: Vec[]) => void): string => {
  const doc = load();
  mutate(doc.vectors);
  return checkInvariants(doc).violations.join('\n');
};
/** A product vector carries no class label, so only the point checks can see it. */
const product = (v: Vec[]) => v.find((x) => x.op === 'product_pairing' && !x.is_one)!;
const identityOf = (v: Vec[]) => v.find((x) => x.is_one)!.expected_gt;

describe('F-0291: BN254 pairing vectors are checked as curve points', () => {
  it('the checked-in file passes', () => {
    expect(check(() => {})).toBe('');
  });

  it('refuses a G2 point that is canonical but off the twist', () => {
    expect(check((v) => { product(v).g2_points.splice(0, 4, hex(5n), hex(6n), hex(7n), hex(8n)); }))
      .toMatch(/g2_points term 0 is not on the twist/);
  });

  it('refuses a G2 point on the twist but outside the order-r subgroup', () => {
    expect(check((v) => { product(v).g2_points.splice(0, 4, ...OUT_OF_SUBGROUP); }))
      .toMatch(/g2_points term 0 is not in the order-r subgroup/);
  });

  it('refuses e(O, Q) recorded as something other than 1', () => {
    expect(check((v) => { v.find((x) => x.group === 'bilinear:k=35')!.g1_points = [ZERO, ZERO]; }))
      .toMatch(/every term has an infinity operand/);
  });

  it('refuses a live single pairing recorded as 1', () => {
    expect(check((v) => {
      const x = v.find((y) => y.op === 'single_pairing' && !y.group)!;
      x.g1_points = [...v[0]!.g1_points];
      x.g2_points = [...v[0]!.g2_points];
      x.expected_gt = identityOf(v);
    })).toMatch(/exactly one live term/);
  });

  it('refuses a class whose points do not multiply to its label', () => {
    expect(check((v) => { for (const x of v) if (x.group === 'bilinear:k=35') x.group = 'bilinear:k=36'; }))
      .toMatch(/group "bilinear:k=36".*do not multiply to 36/);
  });

  it('refuses an all-zero corpus', () => {
    expect(check((v) => {
      for (const x of v) {
        x.g1_points = x.g1_points.map(() => ZERO);
        x.g2_points = x.g2_points.map(() => ZERO);
      }
    })).toMatch(/every term has an infinity operand/);
  });
});
