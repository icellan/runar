import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0554 (CL-BUG-191) — `.runar.py` name conversion of a non-dunder name
 * with a leading double underscore (`__x` -> `X`).
 *
 * The defect was Zig-only: parse_python.zig skipped the empty first part of
 * `__x`, converting it to `x`; the six other tiers write the empty first part
 * and capitalise the rest, giving `X`. Measured at HEAD e97a9684b (stale
 * local Zig binary): PyDunderX (`__x` and `X` in one method) compiled in Zig
 * to `7c8b7c007b7c9c77` while ts, go, rust, python, ruby and java refuse
 * "identifier collision: 'X' and '__x' both convert to 'X'"; PyDunderBuiltin
 * (`__sha256(a)`) compiled in Zig to `a80087` (a call to sha256) while the
 * six refuse the unknown function 'Sha256'.
 *
 * What this proves: every tier refuses both probes with those diagnostics,
 * fold ON and fold OFF; the control PyDunderX2 (no collision) compiles to
 * `8b009c` in all seven tiers.
 * What it does NOT prove: other leading/trailing-underscore shapes, which
 * already agreed (`___b` -> `B`, `c__d` -> `cD`, `e__` -> `e`, `_g` -> `g`,
 * measured through the ABI of all seven tiers).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const bigintContract = (name: string, body: string) => `from runar import SmartContract, Bigint, public, assert_

class ${name}(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    @public
    def unlock(self, a: Bigint, b: Bigint):
${body}
        assert_(__x == self.k)
`;

const BUILTIN = `from runar import SmartContract, ByteString, public, assert_, sha256

class PyDunderBuiltin(SmartContract):
    k: ByteString

    def __init__(self, k: ByteString):
        super().__init__(k)
        self.k = k

    @public
    def unlock(self, a: ByteString):
        assert_(__sha256(a) == self.k)
`;

const BAD: { name: string; file: string; text: string; want: RegExp }[] = [
  {
    name: 'audit probe PyDunderX: `__x` and `X` collide',
    file: 'PyDunderX.runar.py',
    text: bigintContract('PyDunderX', '        __x: Bigint = a + 1\n        X: Bigint = b'),
    want: /identifier collision: 'X' and '__x' both convert to 'X'/,
  },
  {
    name: 'audit probe PyDunderBuiltin: `__sha256(a)` is the unknown function Sha256',
    file: 'PyDunderBuiltin.runar.py',
    text: BUILTIN,
    want: /unknown function 'Sha256'/i,
  },
];

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0554-'));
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

describe('F-0554: `__x` converts to `X` in every tier', () => {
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
              ? c.want.test(r.diag)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: PyDunderX2 (`__x` alone)', () => {
    const path = write('PyDunderX2.runar.py', bigintContract('PyDunderX2', '        __x: Bigint = a + 1'));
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
      expect(want.length, `fold ${off ? 'off' : 'on'}`).toBeGreaterThan(0);
    }
  }, 900_000);
});
