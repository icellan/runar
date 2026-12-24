import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0430 (CL-BUG-185) — an `asm()` body array element that is not an opcode
 * identifier or `push(...)` is refused by every tier.
 *
 * The defect was Zig-only: `encodeAsmArrayBody` in
 * compilers/zig/src/passes/parse_ts.zig skipped any non-identifier element
 * without a diagnostic, and read two elements with no `,` between them as if
 * the comma were there. The audit probe AsmSkip
 *
 *   asm({ body: [OP_1, 5, OP_VERIFY, OP_1], in_arity: 0, out_arity: 1 });
 *
 * compiled in Zig to `516951` (the `5` dropped), while ts, go, rust, python,
 * ruby and java refuse it with "asm() body array element must be an opcode
 * identifier (e.g. OP_DUP) or a push(<literal>) call". The other dropped
 * shapes measured at HEAD 9f4469fe7 (stale local Zig binary): `-5`, `'ab'`,
 * `(OP_2)` (Zig emitted the OP_2 and dropped the parentheses), `OP_2 + 1`
 * (Zig dropped `+ 1`), and the missing comma `[OP_1 OP_VERIFY, OP_1]`.
 *
 * The rule. Every tier refuses each row below, fold ON and fold OFF. The
 * element rows carry the six tiers' shared prefix in every tier (the text
 * after "; got" differs per tier and is not pinned). Zig's own sentence for
 * the missing comma, `expected ',' or ']' in asm() body array, got '<tok>'`,
 * is pinned for Zig only; the other tiers refuse that row with their own
 * syntax errors.
 *
 * What this proves: no tier compiles a body array whose elements it did not
 * all encode, on the `.runar.ts` surface; the controls (a trailing comma, and
 * `push(5)`) still compile to one hex in all seven tiers.
 * What it does NOT prove: other surfaces' asm() spellings (only the
 * `.runar.ts` array body exists in the Zig tier's parser); spend behaviour
 * (refused shapes have no script).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const ELEMENT = 'asm() body array element must be an opcode identifier (e.g. OP_DUP) or a push(<literal>) call';

const src = (body: string) => `import { UnsafeSmartContract, asm } from 'runar-lang';
class AsmSkip extends UnsafeSmartContract {
  constructor() { super(); }
  public unlock() {
    asm({ body: ${body}, in_arity: 0, out_arity: 1 });
  }
}
`;

const BAD: { name: string; body: string; zigOnly?: string }[] = [
  { name: 'audit probe AsmSkip [OP_1, 5, OP_VERIFY, OP_1] (verbatim)', body: '[OP_1, 5, OP_VERIFY, OP_1]' },
  { name: 'negative number [OP_1, -5, OP_1]', body: '[OP_1, -5, OP_1]' },
  { name: "string [OP_1, 'ab', OP_1]", body: "[OP_1, 'ab', OP_1]" },
  { name: 'parenthesised opcode [OP_1, (OP_2), OP_1]', body: '[OP_1, (OP_2), OP_1]' },
  { name: 'missing comma [OP_1 OP_VERIFY, OP_1]', body: '[OP_1 OP_VERIFY, OP_1]', zigOnly: "expected ',' or ']' in asm() body array, got 'OP_VERIFY'" },
  { name: 'trailing operator [OP_1, OP_2 + 1]', body: '[OP_1, OP_2 + 1]', zigOnly: "expected ',' or ']' in asm() body array, got '+'" },
];

const CONTROLS: { name: string; body: string; hex: string }[] = [
  { name: 'trailing comma [OP_1, OP_VERIFY, OP_1,]', body: '[OP_1, OP_VERIFY, OP_1,]', hex: '516951' },
  { name: 'push(5) [OP_1, push(5)]', body: '[OP_1, push(5)]', hex: '5155' },
];

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0430-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'AsmSkip.runar.ts');
  writeFileSync(path, text);
  return path;
}

describe('F-0430: an asm() body array element that is not an opcode or push(...) is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(src(c.body));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        // Element rows: the shared prefix in every tier. Separator rows: Zig's
        // sentence in Zig, any refusal elsewhere.
        const want = c.zigOnly ? (tier.id === 'zig' ? c.zigOnly : '') : ELEMENT;
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of CONTROLS) {
    it(`control compiles to one hex in all seven tiers: ${c.name}`, () => {
      const path = write(src(c.body));
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          if (want === '') want = hex;
          got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
        expect(want, `fold ${off ? 'off' : 'on'}`).toBe(c.hex);
      }
    }, 900_000);
  }
});
