import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// X-0030 (follow-up of X-0029 / F-0186) — in `.runar.rb`, a keyword `or` /
// `and` / `not` is refused wherever the tiers' reading of it can differ from
// Ruby's.
//
// The defect. Ruby gives `or` / `and` EQUAL precedence (left-associative)
// below `=`, `?:`, `||` and `&&`, and gives `not` an operand that runs up to
// the next `or` / `and`. Every tier parsed them as synonyms of `||` / `&&` /
// `!` at those operators' levels, so four shapes compiled a different
// condition from the one native Ruby (4.0.10) evaluates:
//   (a)  `x = b or d` then `assert x`: Ruby assigns x = b; the tiers assigned
//        b || d. On @bsv/sdk Spend (packages/runar-testing ScriptVM) the
//        HEAD script ACCEPTS b=0, d=1, which native Ruby rejects;
//   (b)  `assert (b or d and e)`: Ruby `(b or d) and e`, tiers `b || (d && e)`;
//        HEAD ACCEPTS b=1, d=1, e=0 (and b=1, d=0, e=0);
//   (b') `assert (b or d ? e : b)`: Ruby `b or (d ? e : b)`, tiers
//        `(b || d) ? e : b`; HEAD REJECTS b=1, d=1, e=0, which Ruby accepts
//        (funds stranded; other operands make it weaker);
//   (d)  `assert not b || d`: Ruby `not (b || d)`, tiers `(!b) || d`; HEAD
//        ACCEPTS b=1, d=1. No `or` / `and` involved.
//
// The rule, the same in all seven tiers (checkKeywordMix and peers). Each
// statement-level expression is scanned once it is parsed, per
// parenthesis/bracket group (a `,` starts a new group):
//   R1  an assignment right-hand side (local, ivar, index, member, compound)
//       may not hold an `or` / `and` at its depth 0;
//   R2  an `and` to the right of an `or` in one group is refused (`b and d
//       or e` is left-associative either way and stays);
//   R3  an `or` / `and` in a group that also holds `||`, `&&` or `?` is
//       refused at the group's first keyword;
//   R4  a `not` followed in its group by `||`, `&&` or `?` before the next
//       `or` / `and` is refused at the `not`.
// And three shapes that Ruby itself answers with a SyntaxError, which every
// tier compiled:
//   R5  an `or` / `and` directly in call parentheses (`assert(b or d)`; the
//       spaced `assert (b or d)` is Ruby and stays), in `[...]`, or in a
//       `return` value;
//   R6  a `not` right after `||`, `&&`, `?`, `:`, `,` or the `[` of an array
//       literal, unless `(` touches it (`b || not(d)` is Ruby and stays);
//   R7  a second `==` / `!=` in one comparison. (Ruby 4.0.10's parser takes a
//       chain that mixes `==` and `!=` in some positions, such as
//       `x = b == d != e`; its older parser and Ruby 2.6 refuse it. It is
//       refused here everywhere.)
// And one more shape that Ruby reads differently:
//   R8  a `not` whose `(` touches it must end its operand at the matching `)`.
//       Ruby reads `not(x) == y` as `(!x) == y`; the tiers read it as
//       `!(x == y)`. On Bigints, where Ruby's `!x` is always false, the two
//       disagree. The spaced `not (x) == y` is `!(x == y)` in Ruby and stays.
// The earliest offending token is reported with the X-0029 sentence
// "Unsupported statement starting with '<tok>'" at `<file>:<line>:<col>`
// (1-based line, 0-based column). A command-form assert argument that
// X-0029 already refuses at a depth-0 keyword gets only that diagnostic.
//
// What this proves, per tier, fold ON and fold OFF:
//   - every refused shape below has no script in any tier and carries the
//     shared sentence at the stated token;
//   - the kept shapes (a single-kind keyword chain in a condition or in
//     parentheses, `and ... or`, `not b == d`, `not b or d`, a keyword
//     inside parentheses on an assignment right-hand side or a spaced call,
//     `not(d)` after `||`, a bare `not`)
//     compile to the hex of their explicitly written `||` / `&&` / `!`
//     controls, one value across all seven tiers.
// What it does NOT prove:
//   - that every other shape Ruby rejects is refused here;
//   - over-refusals are not pinned as such: some refused shapes mean the same
//     in Ruby and in the tiers (`not(b) || d`, `b or d || e`); refusing them
//     is the price of one simple rule;
//   - spend behaviour of the kept shapes beyond byte equality with their
//     control.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const MSG = (tok: string) => `Unsupported statement starting with '${tok}'`;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'x0030-'));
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

/** Stateless; the method body starts on line 13, indented four spaces. */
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

/** Stateful; `step` starts on line 15 and `helper`'s body on line 22. */
const st = (body: string, helper = 'b') => `require 'runar'

class T < Runar::StatefulSmartContract
  prop :v, Boolean
  prop :n, Bigint

  def initialize(v, n)
    super(v, n)
    @v = v
    @n = n
  end

  runar_public a: Bigint, b: Boolean, d: Boolean, e: Boolean
  def step(a, b, d, e)
    ${body}
  end

  private

  params b: Boolean, d: Boolean, e: Boolean
  def helper(b, d, e)
    ${helper}
  end
end
`;

interface Bad {
  name: string;
  text: string;
  /** `line:column` of the refused token (1-based line, 0-based column). */
  at: string;
  tok: string;
}

/** A one-line stateless body on line 13; the refused token is the first `<tok> ` after `from`. */
const line13 = (body: string, tok: 'or' | 'and' | 'not' | '==' | '!=', from = 0): Bad => ({
  name: body,
  text: rb(body),
  at: `13:${4 + body.indexOf(`${tok} `, from)}`,
  tok,
});

const BAD: Bad[] = [
  // (a) assignment right-hand side (R1)
  { name: '(a) x = a == @k or b; assert x', text: rb('x = a == @k or b\n    assert x'), at: '13:16', tok: 'or' },
  { name: '(a) x = a == @k and b; assert x', text: rb('x = a == @k and b\n    assert x'), at: '13:16', tok: 'and' },
  { name: '(a) reassignment', text: rb('x = false\n    x = a == @k or b\n    assert x'), at: '14:16', tok: 'or' },
  { name: '(a) compound', text: rb('x = a\n    x += a == 0 or b ? 1 : 2\n    assert x == 0'), at: '14:16', tok: 'or' },
  { name: '(a) (b or d) and e on a right-hand side', text: rb('x = (b or d) and e\n    assert x'), at: '13:17', tok: 'and' },
  { name: '(a) ivar', text: st('@v = a == @n or b'), at: '15:17', tok: 'or' },
  { name: '(a) ivar compound', text: st('@n += a == 0 or b ? 1 : 2'), at: '15:17', tok: 'or' },
  // (b) mixed keywords (R2) and keyword beside || / && (R3)
  line13('assert (b or d and e)', 'and'),
  line13('assert (b || d and e)', 'and'),
  line13('assert (b and d || e)', 'and'),
  line13('assert (b or d || e)', 'or'),
  line13('assert a == @k || (b or d and e)', 'and'),
  {
    name: '(b) if condition',
    text: rb('if b or d and e\n      assert e\n    end\n    assert d'),
    at: '13:14',
    tok: 'and',
  },
  { name: '(b) unless condition', text: st('unless b or d and e\n      @n = 1\n    end'), at: '15:18', tok: 'and' },
  {
    name: '(b) elsif condition',
    text: st('if b\n      @n = 1\n    elsif d or e and b\n      @n = 2\n    end'),
    at: '17:17',
    tok: 'and',
  },
  { name: '(b) implicit return of a helper', text: st('assert helper(b, d, e)', 'b or d and e'), at: '22:11', tok: 'and' },
  // (b') keyword beside ?: (R3)
  line13('assert (b or d ? e : b)', 'or'),
  line13('assert (e ? b : d or e)', 'or'),
  // (d) not beside || / && / ?: (R4)
  line13('assert not b || d', 'not'),
  line13('assert (not b && d)', 'not'),
  line13('assert (not b ? d : e)', 'not'),
  { name: '(d) x = not b || d', text: rb('x = not b || d\n    assert x'), at: '13:8', tok: 'not' },
  { name: '(d) if not b || d', text: st('if not b || d\n      @n = 1\n    end'), at: '15:7', tok: 'not' },
  { name: '(d) helper body', text: st('assert helper(b, d, e)', 'not b || d'), at: '22:4', tok: 'not' },
  { name: '(d) return', text: st('assert helper(b, d, e)', 'return not b || d'), at: '22:11', tok: 'not' },
  { name: '(d) call argument', text: st('assert helper(not b || d, d, e)'), at: '15:18', tok: 'not' },
  { name: '(d) ivar ternary', text: st('@v = not b ? d : e'), at: '15:9', tok: 'not' },
  // R5: a keyword where Ruby takes no or / and
  line13('assert(b or d)', 'or'),
  line13('assert(b and d)', 'and'),
  line13('assert(not b or d)', 'or'),
  line13('assert bool(b or d)', 'or'),
  line13('assert (bool(b and d) or e)', 'and'),
  { name: '(R5) second call argument', text: st('assert helper(b, d or e, e)'), at: '15:23', tok: 'or' },
  { name: '(R5) return', text: st('assert helper(b, d, e)', 'return b or d'), at: '22:13', tok: 'or' },
  { name: '(R5) return with not', text: st('assert helper(b, d, e)', 'return not b and d'), at: '22:17', tok: 'and' },
  { name: '(R5) super argument', text: rb('assert b').replace('super(k)', 'super(k or k)'), at: '7:12', tok: 'or' },
  { name: '(R5) array element', text: rb('x = [b or d, e]\n    assert x[0]'), at: '13:11', tok: 'or' },
  { name: '(R5) index', text: rb('x = [b, d]\n    assert x[b or d]'), at: '14:15', tok: 'or' },
  // R6: a bare not after an operator
  line13('assert b || not d', 'not'),
  line13('assert b && not d', 'not'),
  line13('assert b || not (d)', 'not'),
  line13('assert b ? not d : e', 'not'),
  line13('assert b ? d : not e', 'not'),
  { name: '(R6) second call argument', text: st('assert helper(b, not d, e)'), at: '15:21', tok: 'not' },
  { name: '(R6) array element', text: rb('x = [not b, d]\n    assert x[0]'), at: '13:9', tok: 'not' },
  // R7: chained == / !=
  line13('assert b == d == e', '==', 12),
  line13('assert(b != d != e)', '!=', 12),
  line13('assert (b == d != e)', '!='),
  line13('assert b || d == e == b', '==', 19),
  { name: '(R7) if condition', text: rb('if b == d == e\n      assert e\n    end\n    assert d'), at: '13:14', tok: '==' },
  { name: '(R7) right-hand side', text: rb('x = b == d != e\n    assert x'), at: '13:15', tok: '!=' },
  // R8: an operator after not(...)
  { name: '(R8) assert not(x) == y', text: rb('x = a\n    y = @k\n    assert not(x) == y'), at: '15:11', tok: 'not' },
  { name: '(R8) assert b || not(x) == y', text: rb('x = a\n    y = @k\n    assert b || not(x) == y'), at: '15:16', tok: 'not' },
  { name: '(R8) assert(b && not(d) != e)', text: rb('assert(b && not(d) != e)'), at: '13:16', tok: 'not' },
  { name: '(R8) assert b ? not(a) < @k : e', text: rb('assert b ? not(a) < @k : e'), at: '13:15', tok: 'not' },
  { name: '(R8) arithmetic', text: rb('assert not(a) + 1 == @k'), at: '13:11', tok: 'not' },
  { name: '(R8) if condition', text: rb('if not(a) == @k\n      assert e\n    end\n    assert d'), at: '13:7', tok: 'not' },
  { name: '(R8) right-hand side', text: rb('x = not(b) == d\n    assert x'), at: '13:8', tok: 'not' },
  { name: '(R8) array element', text: rb('x = [not(b) == d, e]\n    assert x[0]'), at: '13:9', tok: 'not' },
  // X-0029 keeps its single diagnostic for a depth-0 keyword in a command-form
  // assert (already refused before X-0030; a regression row, not a red one).
  line13('assert not b || d or e', 'or'),
];

interface Same {
  name: string;
  text: string;
  control: string;
}

const SAME: Same[] = [
  {
    name: 'single-kind or in an if condition',
    text: rb('if b or d\n      assert e\n    end\n    assert d'),
    control: rb('if b || d\n      assert(e)\n    end\n    assert(d)'),
  },
  {
    name: 'and before or in an if condition',
    text: rb('if b and d or e\n      assert e\n    end\n    assert d'),
    control: rb('if (b && d) || e\n      assert(e)\n    end\n    assert(d)'),
  },
  { name: 'assert (b and d and e)', text: rb('assert (b and d and e)'), control: rb('assert((b && d) && e)') },
  { name: 'assert (not b == d)', text: rb('assert (not b == d)'), control: rb('assert(!(b == d))') },
  { name: 'assert (not b or d)', text: rb('assert (not b or d)'), control: rb('assert((!b) || d)') },
  { name: 'assert (b or d), spaced', text: rb('assert (b or d)'), control: rb('assert(b || d)') },
  { name: 'assert((b or d))', text: rb('assert((b or d))'), control: rb('assert(b || d)') },
  { name: 'assert b || not(d)', text: rb('assert b || not(d)'), control: rb('assert(b || !d)') },
  { name: 'assert b ? not(d) : e', text: rb('assert b ? not(d) : e'), control: rb('assert(b ? !d : e)') },
  { name: 'assert not (b) == d, spaced', text: rb('assert not (b) == d'), control: rb('assert(!(b == d))') },
  { name: 'x = (not(b)) == d', text: rb('x = (not(b)) == d\n    assert x'), control: rb('x = ((!b) == d)\n    assert(x)') },
  { name: 'assert (not(b) or d)', text: rb('assert (not(b) or d)'), control: rb('assert(!b || d)') },
  { name: 'assert(not b)', text: rb('assert(not b)'), control: rb('assert(!b)') },
  { name: 'x = (b == d) == e', text: rb('x = (b == d) == e\n    assert x'), control: rb('x = ((b == d) == e)\n    assert(x)') },
  { name: 'b == d on both sides of ||', text: rb('assert b == d || d == e'), control: rb('assert((b == d) || (d == e))') },
  { name: 'return (b or d)', text: st('assert helper(b, d, e)', 'return (b or d)'), control: st('assert helper(b, d, e)', 'return b || d') },
  { name: 'assert not b', text: rb('assert not b'), control: rb('assert(!b)') },
  { name: 'x = not b', text: rb('x = not b\n    assert x'), control: rb('x = !b\n    assert(x)') },
  { name: 'x = (b or d)', text: rb('x = (b or d)\n    assert x'), control: rb('x = (b || d)\n    assert(x)') },
  { name: '@v = (b or d)', text: st('@v = (b or d)'), control: st('@v = (b || d)') },
  {
    name: 'helper returns b and d or e',
    text: st('assert helper(b, d, e)', 'b and d or e'),
    control: st('assert helper(b, d, e)', '(b && d) || e'),
  },
  {
    name: 'helper returns not b or d',
    text: st('assert helper(b, d, e)', 'not b or d'),
    control: st('assert helper(b, d, e)', '(!b) || d'),
  },
];

describe('X-0030: keyword or/and/not refused where their Ruby precedence differs (.runar.rb)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused at the token: ${c.name}`, () => {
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
