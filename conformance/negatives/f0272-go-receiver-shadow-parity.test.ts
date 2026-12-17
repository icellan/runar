import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0272 (CX-BUG-039; also the shadowing half of F-0279 / CX-BUG-054) — in
// `.runar.go`, a binding that shadows the method receiver is refused.
//
// The defect. Every tier's Go-surface parser resolves `<x>.Field` against ONE
// method-wide receiver name, with no lexical scope. A local declared inside a
// branch with the receiver's name therefore lost its identity:
//
//     func (c *Shadow) Unlock(a runar.Bigint) {
//         if a > 0 { c := a + 1; runar.Assert(c.K == 2) }
//         ...
//
// compiled in all seven tiers (to 7600a063768b00529d670068007b9c77) as
// `assert(this.k == 2)`, although `c.K` names a field of a bigint, which
// native Go refuses. TS, Python, Zig, Ruby and Java compared the receiver
// after camelCase conversion, so a local spelled `C` was rewritten the same
// way.
//
// The rule, the same in all seven tiers. A parameter, `var`, `const`, `:=`
// (also as a `for` initializer) binding whose camelCase name equals the
// receiver's is refused at the binding with the shared sentence
// "'<name>' shadows the method receiver '<recv>' (names are compared after
// camelCase conversion); shadowing the receiver is not supported in .runar.go
// source, rename it". Native Go already refuses a parameter or a top-level
// body binding spelled exactly like the receiver; only nested shadowing (and
// a different-case spelling) is newly refused. The F-0279 assertion asked
// that such a selector stay a member access on the local; this gate refuses
// the binding instead, which also rules out the misbinding.
//
// What this proves, per tier, fold ON and fold OFF:
//   - every binding form above that can spell the receiver is refused with
//     the shared sentence, so no tier emits a script that reads a contract
//     property through a shadowing local;
//   - the same contract with the binding renamed, and a free function whose
//     parameter is spelled like an earlier method's receiver, compile to one
//     hex value across all seven tiers (vacuity guard: the rule is not a
//     blanket refusal of the shapes).
// Round 2 (review): a NAMED RESULT is a binding too. `func (c *P) pick(x
// runar.Bigint) (C runar.Bigint) { return C.K }` compiled in Python and Java
// (and, by reading, Zig) as a read of the contract property (76007b9c77);
// the Go tier accepted `(a, C runar.Bigint)` without the diagnostic. Go,
// Rust, Python, Java and Zig now check named results like parameters. TS and
// Ruby do not parse named results at all and refuse them with a parse error,
// so those rows compare the verdict only.
// What it does NOT prove:
//   - anything about the unnamed pointer receiver `(*T)` (F-0279; separate);
//   - range / multi-name `:=` forms: only the Go tier accepts them at all;
//   - spend behaviour (the refused shapes have no script).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const MSG = (name: string) =>
  `'${name}' shadows the method receiver 'c' (names are compared after camelCase conversion); ` +
  'shadowing the receiver is not supported in .runar.go source, rename it';

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0272-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Shadow.runar.go');
  writeFileSync(path, text);
  return path;
}

const go = (sig: string, body: string, tail = '') => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Shadow struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *Shadow) Unlock(${sig}) {
${body}
\trunar.Assert(c.K == a)
}
${tail}`;

const BAD: Array<{ name: string; text: string; bound: string }> = [
  { name: 'audit shape: branch-local := then c.K', text: go('a runar.Bigint', '\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}'), bound: 'c' },
  { name: 'branch-local := without a selector', text: go('a runar.Bigint', '\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c == 2)\n\t}'), bound: 'c' },
  { name: 'case-folded := C then C.K', text: go('a runar.Bigint', '\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C.K == 2)\n\t}'), bound: 'C' },
  { name: 'branch-local var', text: go('a runar.Bigint', '\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c == 2)\n\t}'), bound: 'c' },
  { name: 'for initializer', text: go('a runar.Bigint', '\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(a == a)\n\t}'), bound: 'c' },
  { name: 'parameter spelled C', text: go('a runar.Bigint, C runar.Bigint', '\trunar.Assert(C == 2)'), bound: 'C' },
];

const named = (results: string, body: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *P) Unlock(a runar.Bigint) {
\trunar.Assert(c.pick(a) == a)
}

func (c *P) pick(x runar.Bigint) ${results} {
\t${body}
}
`;

/** Refused by every tier; TS and Ruby with a parse error, so verdict only. */
const REFUSED: Array<{ name: string; text: string }> = [
  { name: 'named result C, returning C.K (review shape)', text: named('(C runar.Bigint)', 'return C.K') },
  { name: 'named result C, unused', text: named('(C runar.Bigint)', 'return x') },
  { name: 'grouped named results (a, C)', text: named('(a, C runar.Bigint)', 'return x') },
];

const SAME: Array<{ name: string; text: string; control: string }> = [
  {
    name: 'renamed branch local',
    text: go('a runar.Bigint', '\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}'),
    control: go('a runar.Bigint', '\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}'),
  },
  {
    name: "free function parameter spelled like the receiver",
    text: go('a runar.Bigint', '\trunar.Assert(helper(a) == 2)', '\nfunc helper(c runar.Bigint) runar.Bigint {\n\treturn c + 1\n}\n'),
    control: go('a runar.Bigint', '\trunar.Assert(helper(a) == 2)', '\nfunc helper(y runar.Bigint) runar.Bigint {\n\treturn y + 1\n}\n'),
  },
];

describe('F-0272: a .runar.go binding never shadows the method receiver', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused at the binding: ${c.name}`, () => {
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
              ? r.diag.includes(MSG(c.bound))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of REFUSED) {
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
          got[key] = r.verdict === 'rejected' ? 'rejected' : `ACCEPTED: ${compileHex(t, path)}`;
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
