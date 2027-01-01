import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// F-0319 (CL-BUG-083, AG-BUG-078) — `++` / `--` on a `const` local is refused
// wherever it is written in a .runar.ts method, not only as a whole statement.
//
// The defect, in all seven tiers: the const-reassignment pass (N-342) looked at
// `x++;` but never inside an expression, so `const s = x; const y = s++;`
// compiled to a script that advances the constant.
//
// What this proves, per tier:
//   - `++` / `--` on a const local inside a declaration initializer, an
//     assignment's right side or index, an if condition, an if / else / loop
//     body, a return value, a call argument (built-in and private method), a
//     unary or binary operand, parentheses and an array index is refused once,
//     with N-342's sentence at the enclosing statement;
//   - the same program with `let` compiles, to one hex in all seven tiers, except
//     `s++ + 1n;`, which every tier refuses as a value without effect (F-0717);
//   - an inner `let` that shadows an outer const stays incrementable.
// What it does NOT prove: positions every tier already refuses for another
// reason (ternary arms, a loop header's start and bound, FixedArray locals);
// parameters and properties; surfaces other than .runar.ts (.runar.rs and
// .runar.zig have no `++` expression).
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0319-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'P.runar.ts');
  writeFileSync(path, text);
  return path;
}

/** `body` starts on line 14; one statement per line. */
const contract = (body: string) => `import { StatefulSmartContract, assert, abs, FixedArray } from 'runar-lang';

class P extends StatefulSmartContract {
  a: FixedArray<bigint, 2> = [0n, 0n];
  t: bigint;

  constructor(t: bigint) { super(t); this.t = t; }

  private h(v: bigint): bigint {
    return v + 1n;
  }

  public u(x: bigint) {
${body}
  }
}
`;

/** [name, the statements, the 1-based line of the statement that writes `s`]. `KW` is const or let. */
const CASES: [string, string, number][] = [
  ['declaration initializer', 'KW s: bigint = x;\nconst y: bigint = s++;\nthis.t = y + s;', 15],
  ['let initializer, prefix --', 'KW s: bigint = x;\nlet y: bigint = --s;\nthis.t = y + s;', 15],
  ['assignment right side', 'KW s: bigint = x;\nthis.t = s++;', 15],
  ['assert', 'KW s: bigint = x;\nassert(s++ === 5n);\nthis.t = s;', 15],
  ['right operand', 'KW s: bigint = x;\nassert(5n === s--);\nthis.t = s;', 15],
  ['&& operand', 'KW s: bigint = x;\nassert(s++ > 1n && s === 7n);\nthis.t = s;', 15],
  ['if condition', 'KW s: bigint = x;\nif (s++ > 3n) {\n  this.t = s;\n}', 15],
  ['if body', 'KW s: bigint = x;\nif (x > 3n) {\n  this.t = s++;\n}', 16],
  ['else body', 'KW s: bigint = x;\nif (x > 3n) {\n  this.t = 1n;\n} else {\n  this.t = s--;\n}', 18],
  ['loop body', 'KW s: bigint = x;\nfor (let i: bigint = 0n; i < 2n; i++) {\n  this.t = this.t + s++;\n}', 16],
  ['built-in argument', 'KW s: bigint = x;\nthis.t = abs(s++);', 15],
  ['private method argument', 'KW s: bigint = x;\nthis.t = this.h(s++);', 15],
  ['unary operand', 'KW s: bigint = x;\nthis.t = -(s++);', 15],
  ['parenthesised target', 'KW s: bigint = x;\nthis.t = (s)++;', 15],
  ['operand of an expression statement', 'KW s: bigint = x;\ns++ + 1n;\nthis.t = s;', 15],
  ['array index read', 'KW s: bigint = x;\nthis.t = this.a[s++];', 15],
  ['array index write', 'KW s: bigint = x;\nthis.a[s++] = 5n;', 15],
];

const RETURN = (kw: string) =>
  contract('this.t = this.h(x);').replace('    return v + 1n;', `    ${kw} s: bigint = v;\n    return s++;`);

const SHADOW = contract(
  'const s: bigint = 1n;\nif (x > 0n) {\n  let s: bigint = x;\n  this.t = s++;\n}\nassert(s === 1n);',
);

const PROGRAMS: [string, (kw: string) => string, number][] = [
  ...CASES.map(([name, body, line]): [string, (kw: string) => string, number] => [
    name,
    (kw) => contract(body.replace('KW', kw)),
    line,
  ]),
  ['return value', RETURN, 11],
];

/** Its `let` form is refused too, by F-0717's sentence at the same statement. */
const NO_EFFECT_CASE = 'operand of an expression statement';
const NO_EFFECT = 'expression value has no effect; assert it or remove it';

const SENTENCE = "Cannot assign to 's' because it is a constant.";
const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

function hexes(path: string): Record<string, string> {
  const got: Record<string, string> = {};
  for (const tier of TIERS) got[tier.id] = compileHex(tier, path);
  return got;
}

/** 'refused' for each tier that says `sentence` once, at `line`. */
function refusals(path: string, sentence: string, line: number): Record<string, string> {
  const got: Record<string, string> = {};
  for (const tier of TIERS) {
    const r = judge(tier, path);
    if (r.verdict !== 'rejected') {
      got[tier.id] = 'ACCEPTED';
      continue;
    }
    const hits = r.diag.split('\n').filter((l) => l.includes(sentence));
    got[tier.id] =
      hits.length === 1 && hits[0]!.includes(`P.runar.ts:${line}:`)
        ? 'refused'
        : `refused with wrong diagnostic: ${r.diag.slice(-300)}`;
  }
  return got;
}

describe('F-0319: ++ / -- on a const local inside an expression is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, program, line] of PROGRAMS) {
    it(name, () => {
      const control = write(program('let'));
      if (name === NO_EFFECT_CASE) {
        expect(refusals(control, NO_EFFECT, line)).toEqual(all('refused'));
      } else {
        const controls = hexes(control);
        expect(controls).toEqual(all(controls.ts!));
      }

      expect(refusals(write(program('const')), SENTENCE, line)).toEqual(all('refused'));
    }, 900_000);
  }

  it('an inner let that shadows an outer const stays incrementable', () => {
    const got = hexes(write(SHADOW));
    expect(got).toEqual(all(got.ts!));
  }, 900_000);
});
