import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge, type Tier } from './tier-harness.js';

/**
 * F-0218: `.runar.ts` without semicolons. TypeScript allows no line break
 * between an operand and a postfix `++` / `--`, nor between `return` and its
 * value, so `this.last = a⏎++this.uses` is two statements. Python, Ruby, Zig
 * and Java dropped line breaks and parsed `this.last = a++` followed by a bare
 * `this.uses`: the state increment disappeared, and a "max 3 uses" covenant
 * accepted a continuation that still said 3. The same four compiled a helper's
 * `return⏎a + 1n` as `return a + 1n`.
 *
 * Proves: in every tier a semicolon-free source compiles to the hex of the same
 * source written with semicolons, which is one hex across the tiers, and
 * `return⏎expr` is refused in a helper.
 * Does not prove: other automatic-semicolon rules, or anything on chain. A
 * comment holding the line break has no row, because Go's grammar refuses that
 * source (the per-tier F-0218 tests cover it).
 *
 * Locally the Zig rows use whatever zig-out binary is on disk.
 */

const contract = (body: string, helper = '') => `import { SmartContract, assert } from 'runar-lang'
class Asi extends SmartContract {
  constructor() { super() }
${helper}  public go(a: bigint) {
${body}
  }
}
`;

const USES = (sep: string) => `import { StatefulSmartContract, assert } from 'runar-lang'
class Uses extends StatefulSmartContract {
  last: bigint
  uses: bigint
  constructor(last: bigint, uses: bigint) {
    super(last, uses)
    this.last = last
    this.uses = uses
  }
  public use(a: bigint) {
    this.last = a${sep}
    ++this.uses${sep}
    assert(this.uses <= 3n)
  }
}
`;

const LOCAL = (op: string, sep: string) => contract(
  `    let x = 0n${sep}\n    let y = 5n${sep}\n    x = a${sep}\n    ${op}y${sep}\n    assert(x + y == 7n)${sep}`,
);

/** [name, semicolon-free source, the same source with semicolons] */
const PAIRS: [string, string, string][] = [
  ['a use counter: ++this.uses after an assignment', USES(''), USES(';')],
  ['++local after an assignment', LOCAL('++', ''), LOCAL('++', ';')],
  ['--local after an assignment', LOCAL('--', ''), LOCAL('--', ';')],
  [
    'postfix ++ on the operand line still binds to it',
    contract('    let x = a\n    x++\n    assert(x == 7n)'),
    contract('    let x = a;\n    x++;\n    assert(x == 7n);'),
  ],
];

/** `return⏎value`: the value is a separate statement, so the helper returns nothing. */
const REFUSED: [string, string][] = [
  ['a helper with a declared return type', contract('    assert(this.f(a) == 7n)', '  private f(a: bigint): bigint {\n    return\n    a + 1n\n  }\n')],
  ['a helper with no declared return type', contract('    this.f(a)\n    assert(a > 0n)', '  private f(a: bigint) {\n    return\n    assert(a > 1n)\n  }\n')],
];

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0218-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function write(src: string): string {
  const path = join(mkdtempSync(join(dir, 'c-')), 'Asi.runar.ts');
  writeFileSync(path, src);
  return path;
}
const hex = (t: Tier, path: string): string => {
  const j = judge(t, path);
  return j.verdict === 'accepted' ? compileHex(t, path) : `REFUSED: ${j.diag.slice(-300)}`;
};
const each = (f: (t: Tier) => string): Record<string, string> => Object.fromEntries(TIERS.map((t) => [t.id, f(t)]));

describe('F-0218: a line break ends the statement before `++`, `--` and after `return`', () => {
  it('has the TS tier and at least one peer', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
  });

  for (const [name, bare, semi] of PAIRS) {
    it(name, () => {
      const [b, s] = [write(bare), write(semi)];
      const want = hex(TIERS.find((t) => t.id === 'ts')!, s);
      expect(want).toMatch(/^[0-9a-f]+$/);
      expect(each((t) => hex(t, s))).toEqual(each(() => want));
      expect(each((t) => hex(t, b))).toEqual(each(() => want));
    }, 900_000);
  }

  for (const [name, src] of REFUSED) {
    it(`refuses return⏎value in ${name}`, () => {
      const path = write(src);
      const got = each((t) => (judge(t, path).verdict === 'rejected' ? 'refused' : `ACCEPTED: ${compileHex(t, path)}`));
      expect(got).toEqual(each(() => 'refused'));
    }, 900_000);
  }
});
