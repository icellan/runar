import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0749 (CX-BUG-060) — malformed `.runar.go` call arguments are refused in
// every tier, and a wrong-arity type conversion never becomes a constant.
//
// Probing the reviewer's Rust-tier shapes in all seven tiers (pre-fix):
//   - `c.add(x x)` compiled (767c93009c) in ts, rust and ruby; Go says
//     "missing ',' in argument list", as do go, python, zig and java.
//   - `c.add(, x, x)` and `c.add(x,, x)` compiled in rust only.
//   - `c.add(x, x +)` was refused everywhere, in rust only for the arity
//     after the incomplete argument had been dropped.
//   - `runar.Int(x, x) == c.K` and `runar.Int() == c.K` compiled in python
//     and java to 00009c77, a script that never reads K: both tiers replaced
//     a wrong-arity conversion with the literal 0 and said nothing.
// Now: ts, rust and ruby require the `,` (Go's sentence); rust also refuses a
// leading or repeated `,` and an argument that does not parse at the
// offending token; rust, python and java report "runar.<Name>() expects
// exactly 1 argument, got N" on a wrong-arity conversion.
//
// Round 2 (review): Go inserts a `;` after the last argument when `)` is on a
// later line, so `c.add(\n x,\n x\n)` needs a trailing `,` (gofmt: "missing
// ',' before newline in argument list"). Go, Python and Java refused it; TS,
// Rust, Ruby and Zig accepted it (767c93009c). Those four now report that
// sentence at the `)`; the multi-line call with a trailing `,` is a control.
//
// Round 3 (review): the TS and Ruby conversion (`runar.Int(...)`,
// `runar.Bool(...)`) and BigintBig-helper forms parsed their arguments by
// hand, so `runar.Int(\n x\n)` compiled there and the valid `runar.Int(\n
// x,\n)` was refused; they now use the shared call-argument loop and then
// check the count. The Python and Java lexers did not treat a line break
// inside a general comment as a line break, so `c.add(x, x /* a\nb */)`
// compiled there; they now insert the `;` after such a comment.
//
// What this proves, per tier, fold ON and fold OFF: every shape above is
// refused by a diagnostic (not a crash), and `c.add(x, x)`, its Go
// trailing-comma spelling `c.add(x, x,)` and `runar.Int(x) == c.K` compile
// to one hex across the seven tiers (controls).
// What it does NOT prove: a shared sentence (verdict only), or separator
// handling in brace / bracket literals.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0749-'));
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

const src = (stmt: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) add(a runar.Bigint, b runar.Bigint) runar.Bigint {
\treturn a + b
}

func (c *A) Unlock(x runar.Bigint) {
\t${stmt}
}
`;

const BAD = [
  'runar.Assert(c.add(x x) == c.K)',
  'runar.Assert(c.add(, x, x) == c.K)',
  'runar.Assert(c.add(x,, x) == c.K)',
  'runar.Assert(c.add(x, x +) == c.K)',
  'runar.Assert(runar.Int(x, x) == c.K)',
  'runar.Assert(runar.Int() == c.K)',
  'runar.Assert(runar.Bigint(x, x) == c.K)',
  // Round 2 (review): `)` on a later line than the last argument.
  'runar.Assert(c.add(\n\t\tx,\n\t\tx\n\t) == c.K)',
  // Round 3 (review): the conversion and BigintBig forms (TS and Ruby
  // compiled these, dc2b14), and a line break inside a general comment before
  // `)` (Python and Java compiled it, 2d552d).
  'runar.Assert(runar.Int(\n\t\tx\n\t) == c.K)',
  'runar.Assert(runar.Bool(\n\t\tx == c.K\n\t))',
  'runar.Assert(runar.BigintBigEqual(\n\t\tx,\n\t\tc.K\n\t))',
  'runar.Assert(c.add(x, x /* a\nb */) == c.K)',
];

const CONTROLS = [
  [
    'runar.Assert(c.add(x, x) == c.K)',
    'runar.Assert(c.add(x, x,) == c.K)',
    'runar.Assert(c.add(\n\t\tx,\n\t\tx,\n\t) == c.K)',
  ],
  // Round 3: the trailing-comma spellings TS and Ruby refused.
  ['runar.Assert(runar.Int(x) == c.K)', 'runar.Assert(runar.Int(\n\t\tx,\n\t) == c.K)'],
  ['runar.Assert(runar.BigintBigEqual(x, c.K))', 'runar.Assert(runar.BigintBigEqual(\n\t\tx,\n\t\tc.K,\n\t))'],
];

describe('F-0749: malformed .runar.go call arguments are refused in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const group of CONTROLS) {
    it(`control compiles to one hex across tiers: ${group.join(' / ')}`, () => {
      const paths = group.map((s) => write(src(s)));
      for (const off of [false, true]) {
        const hexes = TIERS.flatMap((tier) => paths.map((p) => compileHex(off ? foldOff(tier) : tier, p)));
        expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
      }
    }, 900_000);
  }

  for (const stmt of BAD) {
    it(`refused: ${stmt}`, () => {
      const path = write(src(stmt));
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
              ? CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : 'rejected'
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
