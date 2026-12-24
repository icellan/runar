import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// X-0029 (follow-up of F-0186) — in `.runar.rb`, the keyword `or` / `and`
// never continues the argument of a command-form `assert`.
//
// The defect. Ruby binds `or` / `and` looser than a command call, so
// `assert a == @k or b` is `(assert a == @k) or b`: native Ruby asserts only
// `a == @k` and raises when a != k whatever b is. Every tier parsed `assert`
// and then one whole expression in which `or` / `and` were synonyms of
// `||` / `&&`, so the statement compiled to assert((a == k) || b). At HEAD
// 88c55b2ab the two-parameter probe (a: Bigint, b: Boolean) compiled in all
// seven tiers to `767600877c51879b697c009c63517768`; on @bsv/sdk `Spend`
// (packages/runar-testing ScriptVM) with k = 0, a = 5, b = 1 it is ACCEPTED,
// so whoever controls b spends without satisfying a == k. `and` is the
// mirror image: stricter than native (a spend the contract's own Ruby tests
// accept is rejected on chain). The spaced form `assert (a == @k) or b` read
// the same way in TS, Rust, Python, Ruby and Java; Go and Zig refused it.
//
// The rule, the same in all seven tiers. While the argument of a command-form
// assert (no `(` directly after `assert`) is parsed, a keyword `or` / `and`
// at parenthesis/bracket depth 0 of that argument is refused with the
// shared sentence "Unsupported statement starting with '<or|and>'" located at
// that keyword as `<file>:<line>:<column>: ` (1-based line, 0-based column).
// This is the sentence and position the F-0186 rule already prints for
// `assert(x) or y`, so one sentence covers both forms. Go and Zig read any
// `(` after `assert` as call parentheses, so their spaced form reaches the
// F-0186 trailing-token check instead and prints the same text.
//
// Inside parentheses or brackets the keywords keep their whole-expression
// meaning (`assert (a == @k or b)` asserts the disjunction natively too), as
// do `||` / `&&` in the command form and the adjacent call `assert(...)`.
// `or` / `and` outside an assert argument (an `if` condition, for example)
// are parsed as before; this rule does not touch them.
//
// What this proves, per tier, fold ON and fold OFF:
//   - every refused shape below (bare and spaced command form, chained
//     `or` / `and`, a keyword after `||` / `&&`, after `not`, in or after a
//     ternary arm, inside `if` / `unless` bodies and before a same-line
//     `end`) is rejected with the shared sentence at the keyword, so no tier
//     can emit a script whose assertion is weaker (or stricter) than the one
//     native Ruby evaluates;
//   - the kept shapes compile to the hex of their explicitly parenthesised
//     `||` / `&&` controls, one value across all seven tiers, so the refusal
//     does not leak into parenthesised arguments, the adjacent call form, or
//     the statement after an assert.
// What it does NOT prove:
//   - `x = a == @k or b` (and other non-assert statements). Native Ruby
//     assigns `a == @k` there, the tiers assign the disjunction; and mixed
//     keywords (`b or d and e`: natively `(b or d) and e`, in the tiers
//     `b || (d && e)`). Both are separate open items, not encoded here;
//   - `assert(a == @k or b)`: native Ruby 4.0.10 rejects it as a syntax error
//     (`or` is not allowed in a parenthesised call argument); the tiers keep
//     compiling it to the whole disjunction, as the item requires. Pinned
//     below only for byte stability;
//   - spend behaviour of the refused shapes (they have no script) or of the
//     kept ones beyond byte equality with their control.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const MSG = (tok: string) => `Unsupported statement starting with '${tok}'`;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'x0029-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

/** The method body starts on line 13, indented four spaces. */
const rb = (body: string) => `require 'runar'

class T < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Bigint, b: Boolean, d: Boolean, e: Boolean
  def unlock(a, b, d, e)
    ${body}
  end
end
`;

interface Bad {
  name: string;
  text: string;
  /** `line:column` of the refused keyword (1-based line, 0-based column). */
  at: string;
  tok: string;
}

/** A one-line body on line 13; the refused keyword is the first ` <tok> `. */
const line13 = (body: string, tok: 'or' | 'and'): Bad => ({
  name: body,
  text: rb(body),
  at: `13:${4 + body.indexOf(` ${tok} `) + 1}`,
  tok,
});

const BAD: Bad[] = [
  line13('assert a == @k or b', 'or'),
  line13('assert a == @k and b', 'and'),
  line13('assert (a == @k) or b', 'or'),
  line13('assert (a == @k) and b', 'and'),
  line13('assert a == @k or b or d', 'or'),
  line13('assert a == @k and b or d', 'and'),
  line13('assert b or a == @k', 'or'),
  line13('assert not b or a == @k', 'or'),
  line13('assert a == @k || b or d', 'or'),
  line13('assert a == @k && b and d', 'and'),
  line13('assert d ? a == @k : e or b', 'or'),
  // Not valid Ruby (`or` in a ternary arm); the tiers compiled it.
  line13('assert d ? e or b : a == @k', 'or'),
  // The shape test_parser_ruby_edges.rb pinned as compiling.
  line13('assert (b and d) or (a == @k)', 'or'),
  line13('assert a == @k or b if d', 'or'),
  {
    name: 'inside an if body',
    text: rb('if d\n      assert a == @k or b\n    end'),
    at: '14:21',
    tok: 'or',
  },
  {
    name: 'inside an if body, before a same-line end',
    text: rb('if d\n      assert a == @k or b end'),
    at: '14:21',
    tok: 'or',
  },
  {
    name: 'inside an unless body',
    text: rb('unless d\n      assert a == @k and b\n    end'),
    at: '14:21',
    tok: 'and',
  },
];

interface Same {
  name: string;
  text: string;
  control: string;
}

const CONTROL_OR = rb('assert((a == @k) || b)');
const CONTROL_AND = rb('assert((a == @k) && b)');

const SAME: Same[] = [
  { name: 'assert (a == @k or b) (keyword inside parentheses)', text: rb('assert (a == @k or b)'), control: CONTROL_OR },
  { name: 'assert(a == @k or b) (adjacent call)', text: rb('assert(a == @k or b)'), control: CONTROL_OR },
  { name: 'assert a == @k || b', text: rb('assert a == @k || b'), control: CONTROL_OR },
  { name: 'assert a == @k && b', text: rb('assert a == @k && b'), control: CONTROL_AND },
  {
    name: 'assert a == @k || (b and d) (keyword at depth 1)',
    text: rb('assert a == @k || (b and d)'),
    control: rb('assert((a == @k) || (b && d))'),
  },
  {
    name: 'assert d ? (e or b) : a == @k (keyword at depth 1 in a ternary arm)',
    text: rb('assert d ? (e or b) : a == @k'),
    control: rb('assert(d ? (e || b) : (a == @k))'),
  },
  {
    // A single keyword only: mixed `or` / `and` (`b or d and e`) is
    // `(b or d) and e` natively but `b || (d && e)` in every tier, a separate
    // open item that this row must not pin.
    name: 'the statement after a command-form assert keeps `or`',
    text: rb('assert a == @k\n    if b or d\n      assert e\n    end\n    assert d'),
    control: rb('assert(a == @k)\n    if b || d\n      assert(e)\n    end\n    assert(d)'),
  },
];

describe('X-0029: keyword or/and never continues a command-form assert argument (.runar.rb)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused at the keyword: ${c.name}`, () => {
      const path = write(c.text, 'T.runar.rb');
      const want = `T.runar.rb:${c.at}: ${MSG(c.tok)}`;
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
              ? r.diag.includes(want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of SAME) {
    it(`compiles to the control's hex: ${c.name}`, () => {
      const path = write(c.text, 'T.runar.rb');
      const control = write(c.control, 'T.runar.rb');
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const ref = compileHex(t, control);
          if (want === '') want = ref;
          expect(ref, `${tier.id} control agrees with the first tier (fold ${off ? 'off' : 'on'})`).toBe(want);
          const r = judge(t, path);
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
