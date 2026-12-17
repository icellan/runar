import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0362 (CX-BUG-145) — `>>` closing two nested .runar.java type-argument
// lists.
//
// The defect was Go-only and diagnostic-only: the Go lexer emits one shift
// token for `>>` and its type parser, local-declaration lookahead and
// array-creation type scan recognised only a single `>`, so the adjacent and
// the spaced spelling of a nested FixedArray produced different diagnostics
// (fixed in compilers/go/frontend/parser_java.go, pinned by
// f0362_java_nested_generic_close_test.go).
//
// In the Rúnar Java subset the only generic type is FixedArray<T, N>, whose
// last argument is an integer literal, so `>>` never closes a VALID type.
// Measured at HEAD 7c1b229b1 and after the fix, every tier refuses both
// spellings below; this file pins that no tier accepts either spelling (so the
// Go change cannot have opened a path), and that `>>` as a right shift in an
// expression still compiles to one hex everywhere.
//
// What it does NOT prove: identical diagnostics across spellings in tiers
// other than Go (several still word them differently); anything on chain.
//
// Locally the Zig rows run against the stale Zig binary; Zig was not changed
// for this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0362-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Gen.runar.java');
  writeFileSync(path, text);
  return path;
}

const java = (field: string, local: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.FixedArray;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Gen extends SmartContract {
    ${field}

    @Public
    void unlock(BigInteger a) {
        ${local}
        assertThat((a >> 1) == 0);
    }
}
`;

const OK = '@Readonly FixedArray<FixedArray<BigInteger, 2>, 2> arr;';
const BAD: { name: string; text: string }[] = [
  { name: 'field FixedArray<FixedArray<BigInteger, 2>> (adjacent)', text: java('@Readonly FixedArray<FixedArray<BigInteger, 2>> arr;', '') },
  { name: 'field FixedArray<FixedArray<BigInteger, 2> > (spaced)', text: java('@Readonly FixedArray<FixedArray<BigInteger, 2> > arr;', '') },
  { name: 'local FixedArray<FixedArray<BigInteger, 2>> b (adjacent)', text: java(OK, 'FixedArray<FixedArray<BigInteger, 2>> b = this.arr;') },
  { name: 'local FixedArray<FixedArray<BigInteger, 2> > b (spaced)', text: java(OK, 'FixedArray<FixedArray<BigInteger, 2> > b = this.arr;') },
  { name: 'triple FixedArray<...<BigInteger, 2>>> (adjacent)', text: java('@Readonly FixedArray<FixedArray<FixedArray<BigInteger, 2>>> arr;', '') },
];

describe('F-0362: neither spelling of a nested-generic close is accepted by any tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          got[key] = judge(t, path).verdict === 'rejected' ? 'rejected' : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control: `>>` as a right shift compiles to one hex in all seven tiers', () => {
    const path = write(java('', ''));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(want, `fold ${off ? 'off' : 'on'}`).toBe('519991');
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
