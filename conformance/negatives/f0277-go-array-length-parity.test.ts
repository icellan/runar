import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0277 (CX-BUG-052) — in `.runar.go`, an array type's length means what Go
// says it means.
//
// The defect (Go tier only). The Go tier decoded a fixed-array length with
// decimal strconv.Atoi and discarded the error. `[010]runar.Bigint` (octal,
// 8 in Go) became length 10, so a ten-element initializer compiled in the
// Go tier (547c9c) while the other six refused it; `[0x3]`, `[0o3]`,
// `[0b11]` and `[1_0]` became length 0 and were refused, while the other six
// compiled them. A slice or a named / computed length lost the array wrapper
// and typed as the element (refused later, for an unrelated-looking reason).
// The Python and Java tiers also typed a slice as its element, and there a
// slice used as a scalar compiled: a readonly `B []runar.Bigint` compared
// with a bigint (007c9c), or a parameter `x []runar.Bigint` (009c).
//
// The rule. A length is an integer literal decoded with Go's rules (the same
// decoder every tier uses for integer expressions); a slice type or any other
// length expression is refused. The Go tier now says "slice type '<T>' is not
// supported in .runar.go source; use a fixed-length array [N]T" (so do the
// Python and Java tiers for a slice; the type is quoted, which N-338 requires)
// and "array length must be an integer literal in .runar.go source (a named or
// computed length is not supported)"; the other tiers refuse these in their
// own words, so the refusal rows compare the verdict only.
//
// What this proves, per tier, fold ON and fold OFF: every legal Go spelling
// of a length compiles to the hex of the decimal spelling, one value across
// all seven tiers; an octal length with a decimal-sized initializer, a slice
// property or parameter used as a scalar, a slice property that is indexed,
// and named / computed lengths are refused by all seven.
// What it does NOT prove: a shared diagnostic sentence; lengths beyond the
// small values exercised here.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0277-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'A.runar.go');
  writeFileSync(path, text);
  return path;
}

const go = (typ: string, init: string, decl = '') => `package contract

import runar "github.com/icellan/runar/packages/runar-go"
${decl}
type A struct {
\trunar.SmartContract
\tB ${typ}runar.Bigint \`runar:"readonly"\`
}

func (c *A) init() {
\tc.B = ${init}
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(c.B[0] + c.B[2] == x)
}
`;

const scalarSlice = (field: string, sig: string, body: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\t${field} \`runar:"readonly"\`
}

func (c *A) Unlock(${sig}) {
\t${body}
}
`;

const three = '[3]runar.Bigint{1, 2, 3}';
const eight = '[8]runar.Bigint{1, 2, 3, 4, 5, 6, 7, 8}';
const ten = '[10]runar.Bigint{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}';

const BAD: Array<{ name: string; text: string }> = [
  { name: 'octal [010] with a ten-element initializer', text: go('[010]', ten) },
  { name: 'slice type (indexed)', text: go('[]', three) },
  { name: 'slice property used as a scalar', text: scalarSlice('B []runar.Bigint', 'x runar.Bigint', 'runar.Assert(c.B == x)') },
  { name: 'slice parameter used as a scalar', text: scalarSlice('K runar.Bigint', 'x []runar.Bigint', 'runar.Assert(x == c.K)') },
  { name: 'named length [N]', text: go('[N]', three, '\nconst N = 3\n') },
  { name: 'computed length [1+2]', text: go('[1+2]', three) },
];

const SAME: Array<{ name: string; text: string; control: string }> = [
  { name: 'hex length [0x3]', text: go('[0x3]', three), control: go('[3]', three) },
  { name: 'octal length [0o3]', text: go('[0o3]', three), control: go('[3]', three) },
  { name: 'binary length [0b11]', text: go('[0b11]', three), control: go('[3]', three) },
  { name: 'legacy octal length [010]', text: go('[010]', eight), control: go('[8]', eight) },
  { name: 'underscore length [1_0]', text: go('[1_0]', ten), control: go('[10]', ten) },
];

describe('F-0277: a .runar.go array length means what Go says', () => {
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
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? 'rejected'
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of SAME) {
    it(`compiles to one hex across tiers: ${c.name}`, () => {
      const path = write(c.text);
      const control = write(c.control);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          const ref = compileHex(t, control);
          if (want === '') want = ref;
          got[tier.id] =
            r.verdict === 'accepted'
              ? compileHex(t, path) === want
                ? 'same'
                : `differs: ${compileHex(t, path)}`
              : `refused: ${r.diag.slice(-200)}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
