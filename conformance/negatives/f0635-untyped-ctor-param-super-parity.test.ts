import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0635 (CL-BUG-406) — on the .runar.py and .runar.rb surfaces, a
 * constructor that takes parameters and does not call super() is refused by
 * every tier, even when one of its parameters is untyped.
 *
 * The defect was Zig-only: validate.zig switched to Zig constructor mode
 * (no super() requirement) whenever any constructor parameter had no
 * spelled type, whatever the source format. Measured at HEAD e97a9684b
 * (stale local Zig binary): the audit probe PyNoSuper compiled in Zig to
 * `0000939c` and the Ruby probe RbNoSuper to `009c`; ts, go, rust, python,
 * ruby and java refuse both with "... must call super() as its first
 * statement" (rust adds a type-annotation error).
 *
 * What this proves: every tier refuses both probes with a sentence
 * containing "must call super()", fold ON and fold OFF; the control (typed
 * parameters plus super()) compiles to `0000939c` in all seven tiers.
 * What it does NOT prove: an untyped .runar.py constructor parameter WITH
 * super() (ts and rust refuse it, the other five accept: a separate split).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const RULE = 'must call super()';

const py = (sig: string, sup: string) => `from runar import SmartContract, Bigint, public, assert_

class PyNoSuper(SmartContract):
    a: Bigint
    b: Bigint

    def __init__(self, ${sig}):
${sup}        self.a = a
        self.b = b

    @public
    def unlock(self, x: Bigint):
        assert_(x == self.a + self.b)
`;

const RB_NO_SUPER = `require 'runar'

class RbNoSuper < Runar::SmartContract
  prop :a, Bigint

  def initialize(x)
    @a = x
  end

  runar_public y: Bigint
  def unlock(y)
    assert y == @a
  end
end
`;

const BAD: { name: string; file: string; text: string }[] = [
  { name: 'audit probe PyNoSuper: def __init__(self, a: Bigint, b) without super()', file: 'PyNoSuper.runar.py', text: py('a: Bigint, b', '') },
  { name: 'RbNoSuper: def initialize(x) (x names no property) without super', file: 'RbNoSuper.runar.rb', text: RB_NO_SUPER },
];

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0635-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(file: string, text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, file);
  writeFileSync(path, text);
  return path;
}

describe('F-0635: an untyped constructor parameter does not lift the super() requirement on .runar.py / .runar.rb', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.file, c.text);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(RULE)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: typed parameters with super()', () => {
    const path = write('PyNoSuper.runar.py', py('a: Bigint, b: Bigint', '        super().__init__(a, b)\n'));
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
      expect(want, `fold ${off ? 'off' : 'on'}`).toBe('0000939c');
    }
  }, 900_000);
});
