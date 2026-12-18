import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0747 (CX-BUG-051) — a `.runar.go` subexpression that does not convert
// (here a unary `+`, which no tier supports) is refused, in every tier, and
// never leaves a hole in the AST.
//
// The defect (Go tier only). The Go tier's converter returned nil for a unary
// `+` with no diagnostic, and the return, index and member constructors
// wrapped the nil child. `return +i` became a bare `return`: in a void
// helper the contract COMPILED (7600a069009c) with the `+i` silently gone,
// while the other six tiers refused the `+` at parse time. In a value-returning
// helper the contract was refused only by the type checker, for an unrelated-
// looking reason. The Go tier now reports "unsupported expression at
// <file>:<line>:<col>" at the subexpression that failed.
//
// What this proves, per tier, fold ON and fold OFF: the four shapes are
// refused by a diagnostic (not a crash), and the control (`return c.B[i]`)
// compiles to one hex in all seven.
// What it does NOT prove: a shared sentence (verdict only), or every
// unsupported Go expression kind (CompositeLit of a struct, a float literal):
// those reach the same convertChild path when they are the operand of a
// return, index, member or unary expression, but no row pins them.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0747-'));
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

const helper = (body: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tB [3]runar.Bigint \`runar:"readonly"\`
}

func (c *A) init() {
\tc.B = [3]runar.Bigint{1, 2, 3}
}

func (c *A) pick(i runar.Bigint) runar.Bigint {
\t${body}
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(c.pick(x) == 2)
}
`;

const voidHelper = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) chk(i runar.Bigint) {
\trunar.Assert(i > 0)
\treturn +i
}

func (c *A) Unlock(x runar.Bigint) {
\tc.chk(x)
\trunar.Assert(x == c.K)
}
`;

const BAD = [
  { name: 'return c.B[+i]', text: helper('return c.B[+i]') },
  { name: 'return +i (value helper)', text: helper('return +i') },
  { name: 'return (+i).X', text: helper('return (+i).X') },
  { name: 'return +i in a void helper (compiled in Go pre-fix)', text: voidHelper },
];

describe('F-0747: a .runar.go subexpression that does not convert is refused in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('control: return c.B[i] compiles to one hex across tiers', () => {
    const path = write(helper('return c.B[i]'));
    for (const off of [false, true]) {
      const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
      expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
    }
  }, 900_000);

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
