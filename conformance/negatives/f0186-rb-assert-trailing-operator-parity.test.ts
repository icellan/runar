import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0186 (CL-BUG-164) — in `.runar.rb`, a token after `assert(...)` on the
// same line never becomes part of the asserted condition.
//
// The defect. In Ruby, `assert(a == @k) || b` is the call `assert(a == @k)`
// followed by `|| b` applied to its return value: `assert` raises when
// a != k whatever b is. The TS, Rust, Python, Ruby and Java tiers parsed
// `assert` and then one whole expression, so the parentheses were just the
// first operand and the statement compiled to assert((a == k) || b). The
// audit probe AParOr below compiled at HEAD 68c758e1a in those five tiers
// to `767600877c51879b697c009c63517768`; spent on bitcoin-sv with a=5, b=1
// (k=0) it was ACCEPTED, while native Ruby raises. Go and Zig refused the
// probe only because their statement loop met `||` as the start of a new
// statement; they still compiled `assert(a == @k) - c` (as `assert(a == k)`
// then a discarded `-c`) and every tier compiled `assert(a == @k) if b` as
// an assert followed by a block `if` that swallowed the next lines.
//
// The rule, the same in all seven tiers. `assert` IMMEDIATELY followed by
// `(` (no whitespace) is a call: its argument is that parenthesised
// expression and nothing else. After the argument of any `assert` statement
// the line must end (a comment, or a block closer `end` / `else` / `elsif`,
// may follow). Any other token there is refused
// with the shared sentence "Unsupported statement starting with '<token>'"
// located at that token as `<file>:<line>:<column>: ` (1-based line, 0-based
// column) — the text and position Go already printed for the probe.
// `assert x || y` is a Ruby command call whose argument IS the whole
// expression; it keeps compiling to that in every tier.
//
// The spaced form `assert (x) || y` is left as it was, split: TS, Rust,
// Python, Ruby and Java read it as a command call over the whole expression
// (Ruby's reading), Go and Zig read the `(` as call parentheses and so
// refuse the trailing `||`. Unifying it either way is a user decision (see
// "does NOT prove"), so this gate does not encode it.
//
// What this proves, per tier, fold ON and fold OFF:
//   - the probe and every trailing-token shape after an adjacent `assert(...)`
//     (logical, comparison, arithmetic, bitwise, ternary, modifier if/unless,
//     a second statement on the line, a line-broken `||`) is refused at the
//     trailing token with the shared sentence, so no tier can emit a script
//     whose assertion is weaker than `assert(a == k)`;
//   - a modifier `if` after a command-form assert is refused the same way;
//   - shapes that were always valid (a trailing comment, an argument split
//     over lines, the bare command form, a block closer `end` / `else` right
//     after the argument) compile to the hex of the explicitly parenthesised
//     or line-broken control, one value across all seven tiers.
// What it does NOT prove:
//   - the bare/spaced command form followed by keyword `or` / `and`
//     (`assert a == @k or b`, `assert (x) or y`). Ruby binds those looser
//     than the command call, so only the left side is asserted natively,
//     while the tiers assert the whole expression (all seven for the bare
//     form; all but Go and Zig for the spaced form). That residual is NOT
//     fixed here (compilers/ruby/test/test_parser_ruby_edges.rb pins the
//     whole-expression reading of `assert (b and c) or (not @a)`) and is
//     deliberately not encoded as expected behaviour;
//   - anything about the spaced form `assert (x) <op> y` (split, see above);
//   - spend behaviour of the refused shapes (they have no script) or of the
//     accepted ones beyond byte equality with their control.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const MSG = (tok: string) => `Unsupported statement starting with '${tok}'`;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0186-'));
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

/** The method body sits on line 13, indented four spaces. */
const rb = (name: string, body: string) => `require 'runar'

class ${name} < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Bigint, b: Boolean, c: Bigint
  def unlock(a, b, c)
    ${body}
  end
end
`;

/** Verbatim audit probe AParOr.runar.rb (passE/E-QUEUE RB-ASSERTFOLD). */
const APAROR = `require 'runar'

class AParOr < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Bigint, b: Boolean
  def unlock(a, b)
    assert(a == @k) || b
  end
end
`;

interface Bad {
  name: string;
  text: string;
  /**
   * `line:column` of the refused token (1-based line, 0-based column), or
   * null when the token starts a new line: that refusal comes from each
   * tier's generic statement loop, whose Rust and Python diagnostics carry
   * no location, so only the sentence is compared.
   */
  at: string | null;
  tok: string;
}

/** `    assert(a == @k) ` is 20 characters, so the trailing token is at 13:20. */
const trailing = (rest: string, tok: string): Bad => ({
  name: `assert(a == @k) ${rest}`,
  text: rb('T', `assert(a == @k) ${rest}`),
  at: '13:20',
  tok,
});

const BAD: Bad[] = [
  { name: 'audit probe AParOr (verbatim)', text: APAROR, at: '13:20', tok: '||' },
  trailing('or b', 'or'),
  trailing('&& b', '&&'),
  trailing('and b', 'and'),
  trailing('== b', '=='),
  trailing('!= b', '!='),
  trailing('< c', '<'),
  trailing('+ c', '+'),
  trailing('- c', '-'),
  trailing('-c', '-'),
  trailing('* c', '*'),
  trailing('| b', '|'),
  trailing('& b', '&'),
  trailing('^ b', '^'),
  trailing('? b : true', '?'),
  trailing('if b', 'if'),
  trailing('unless b', 'unless'),
  trailing('and assert(b)', 'and'),
  trailing('assert(b)', 'assert'),
  trailing('!b', '!'),
  trailing('not b', 'not'),
  trailing('x = 1', 'x'),
  // The token's source text, the same in every tier: an instance variable
  // without its `@`, a string literal without its quotes.
  trailing('@k', 'k'),
  trailing('"abcd"', 'abcd'),
  trailing("'ab'", 'ab'),
  {
    name: 'assert(a == @k) if b, then a block-if body and end',
    text: rb('T', 'assert(a == @k) if b\n      assert(c == 2)\n    end'),
    at: '13:20',
    tok: 'if',
  },
  {
    name: 'assert(a == @k), then || b on the next line',
    text: rb('T', 'assert(a == @k)\n    || b'),
    at: null,
    tok: '||',
  },
  { name: 'assert a == @k if b (command form, modifier if)', text: rb('T', 'assert a == @k if b'), at: '13:19', tok: 'if' },
  { name: 'assert (a == @k) if b (spaced form, modifier if)', text: rb('T', 'assert (a == @k) if b'), at: '13:21', tok: 'if' },
];

interface Same {
  name: string;
  text: string;
  control: string;
}

const CONTROL = rb('T', 'assert(a == @k)');
const CONTROL_OR = rb('T', 'assert((a == @k) || b)');

const SAME: Same[] = [
  { name: 'assert(a == @k) followed by a comment', text: rb('T', 'assert(a == @k) # || b'), control: CONTROL },
  { name: 'assert(a == @k) with trailing spaces', text: rb('T', 'assert(a == @k)   '), control: CONTROL },
  { name: 'adjacent call split over lines', text: rb('T', 'assert(\n      a == @k\n    )'), control: CONTROL },
  { name: 'command form: assert a == @k', text: rb('T', 'assert a == @k'), control: CONTROL },
  { name: 'command form: assert a == @k || b (whole expression)', text: rb('T', 'assert a == @k || b'), control: CONTROL_OR },
  {
    name: 'a block closer on the same line: if b / assert(a == @k) end',
    text: rb('T', 'if b\n      assert(a == @k) end\n    assert(c == 2)'),
    control: rb('T', 'if b\n      assert(a == @k)\n    end\n    assert(c == 2)'),
  },
  {
    name: 'block closers on the same line: assert(...) else / assert(...) end',
    text: rb('T', 'if b\n      assert(a == @k) else\n      assert(a == 1) end'),
    control: rb('T', 'if b\n      assert(a == @k)\n    else\n      assert(a == 1)\n    end'),
  },
];

describe('F-0186: a token after assert(...) never joins the asserted condition (.runar.rb)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused at the trailing token: ${c.name}`, () => {
      const path = write(c.text, 'T.runar.rb');
      const want = c.at === null ? MSG(c.tok) : `T.runar.rb:${c.at}: ${MSG(c.tok)}`;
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
