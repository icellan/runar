import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0275 (CX-BUG-047) — in `.runar.go`, an `if` branch never disappears.
//
// The defect (Go tier only). The Go tier converts `else if` by recursing
// into the nested IfStmt and installs the branch only when that succeeds.
// A condition that failed to convert WITHOUT its own diagnostic (unary `+`
// is returned as nil silently) therefore left the else block nil — the same
// representation as no else at all — so
//
//     if a > 10 { runar.Assert(a == c.K) } else if +a == 0 { runar.Assert(false) }
//
// compiled in the Go tier (765aa06376009d6800a0) with the `assert(false)`
// branch gone; the other six tiers refuse the `+` at parse time. The
// `if <init>; <cond>` half of the item was already fixed by F-0014 in the Go
// tier; every tier refuses it (rows below).
//
// The rule: an `if` / `else if` / `if <init>; ...` that cannot be represented
// is refused. The diagnostics differ per tier (each refuses the offending
// token in its own words; the Go tier now says "unsupported Go statement at
// <file>:<line>:<col> — not valid in Rúnar contract" at the `else if`), so
// this gate compares the verdict only.
//
// What this proves, per tier, fold ON and fold OFF: the audit shape and both
// if-initializer placements are refused in all seven tiers; a plain
// `else if` compiles to one hex across all seven (vacuity guard).
// What it does NOT prove: a shared diagnostic sentence; other expression
// kinds the Go tier converts to nil silently (only unary `+` is exercised).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0275-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'E.runar.go');
  writeFileSync(path, text);
  return path;
}

const go = (head: string, elseIf: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type E struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *E) Unlock(a runar.Bigint) {
\tif ${head} {
\t\trunar.Assert(a == c.K)
\t} else if ${elseIf} {
\t\trunar.Assert(false)
\t}
\trunar.Assert(a > 0)
}
`;

const BAD: Array<{ name: string; text: string }> = [
  { name: 'else if +a == 0 (audit shape)', text: go('a > 10', '+a == 0') },
  { name: 'else if with an initializer', text: go('a > 10', 'x := a; x == 0') },
  { name: 'if with an initializer', text: go('x := a; x > 10', 'a == 0') },
];

const SAME: Array<{ name: string; text: string; control: string }> = [
  { name: 'plain else if', text: go('a > 10', 'a == 0'), control: go('a > 10', 'a == 0') },
];

describe('F-0275: a .runar.go if branch is never dropped', () => {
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
