import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { buildSourceTiers, compileHex, judge } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0133 (AG-BUG-039, item 3): .runar.rb unary `!` precedence and `a!=b` lexing
// ---------------------------------------------------------------------------
//
// Ruby binds `!` tighter than every binary operator: `!a == b` is
// `(!a) == b`. Only the keyword `not` sits below `==`/`<`: `not a == b` is
// `not (a == b)`. And `x!=y` lexes as `x != y`. Checked against Ruby 4.0.2:
//
//   Ripper.sexp("!a == b")  => [:binary, [:unary, :!, a], :==, b]
//   Ripper.lex("x!=y")      => ident "x", op "!=", ident "y"
//
// Every tier's .runar.rb parser, the TS reference tier included, handled `!`
// in the same low-precedence function as `not`, and its lexer glued a trailing
// `!` onto an identifier even when `=` followed. Measured at d3d8bc69a with
// the real CLIs, all seven tiers alike:
//
//   `assert !a == b`  compiled as `!(a == b)`; bytes differ from the
//                     .runar.ts twin `assert((!a) === b)`.
//   `assert !x < y`   (x, y bigint) compiled as `!(x < y)`. The twin refuses it
//                     (`!` needs a boolean operand), so ill-typed source was
//                     accepted.
//   `assert x!=y`     refused: lexed as `x!` `=` `y`.
//
// Severity, as measured: for boolean operands `(!a) == b` and `!(a == b)` have
// the same truth table (both are `a != b`), and the twin refuses `!` mixed
// with bitwise operators on booleans, so no well-typed program found computes a
// different spending condition. The defect is (a) a byte divergence from the
// .runar.ts twin, (b) acceptance of ill-typed source such as `!x < y` and
// `!x == y` that compiles to `!(x < y)` / `x != y`, and (c) refusal of valid
// `x!=y`. The execution test for `assert !a == b` is in
// packages/runar-testing/src/__tests__/f0133-ruby-bang-precedence-vm.test.ts.
//
// What this file checks, with every available tier's real `source -> hex` CLI:
//   - SAME_AS_TWIN: every tier compiles each .runar.rb shape to the bytes of
//     its .runar.ts twin, compiled by the TS tier. Red on HEAD in all 7 tiers
//     for the `!`-precedence and `x!=y` shapes.
//   - REFUSED: `!x < y` and `!x == y` with bigint x are refused in every tier
//     with a `!` operand type error, as the twin is. Red on HEAD in all 7.
//   - Controls (green before and after): `!(a == b)`, `not a == b`, `!a && b`,
//     `!!a`, `x != y`, `@k!=x`.
//
// What it does NOT prove: `not a && b`. Ruby reads that as `not (a && b)`;
// every tier reads it as `(not a) && b`, because `and`/`&&` share one
// precedence level in these parsers. That is a separate defect, not fixed
// here. It also does not prove anything about the other eight surfaces.

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0133-ruby-bang-'));
const SPAWN_TIMEOUT = 240_000;

function rb(name: string, body: string): string {
  return `require 'runar'

class ${name} < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Boolean, b: Boolean, x: Bigint, y: Bigint
  def check(a, b, x, y)
${body}
  end
end
`;
}

function ts(name: string, body: string): string {
  return `import { SmartContract, assert } from 'runar-lang';

class ${name} extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(a: boolean, b: boolean, x: bigint, y: bigint) {
${body}
  }
}
`;
}

/** .runar.rb body -> .runar.ts twin body with Ruby's own reading. */
const SAME_AS_TWIN: Record<string, [string, string]> = {
  // `!` precedence. Red on HEAD.
  NotEqB: ['    assert !a == b', '    assert((!a) === b);'],
  NotEqNot: ['    assert !a == !b', '    assert((!a) === (!b));'],
  NotNeq: ['    assert !a != b', '    assert((!a) !== b);'],
  NotEqLocal: ['    t = !a == b\n    assert t', '    const t = (!a) === b;\n    assert(t);'],
  NotEqIf: [
    '    if !a == b\n      assert x == y\n    else\n      assert x != y\n    end',
    '    if ((!a) === b) { assert(x === y); } else { assert(x !== y); }',
  ],
  NotEqTernary: ['    t = !a == b ? x : y\n    assert t == 1', '    const t = ((!a) === b) ? x : y;\n    assert(t === 1n);'],
  NotEqInOr: ['    assert(!a == b || x == y)', '    assert(((!a) === b) || x === y);'],
  // `a!=b` lexing. Red on HEAD (refused).
  NeqTight: ['    assert x!=y', '    assert(x !== y);'],
  NeqTightNeg: ['    assert x!=-1', '    assert(x !== -1n);'],
  NeqTightBool: ['    assert a!=b', '    assert(a !== b);'],
  // Controls: same bytes before and after.
  NotParen: ['    assert !(a == b)', '    assert(!(a === b));'],
  NotKwEq: ['    assert not a == b', '    assert(!(a === b));'],
  NotAnd: ['    assert !a && b', '    assert((!a) && b);'],
  NotNot: ['    assert !!a', '    assert(!!a);'],
  NeqSpaced: ['    assert x != y', '    assert(x !== y);'],
  NeqIvar: ['    assert @k!=x', '    assert(this.k !== x);'],
};

/** Ill-typed under Ruby's reading: `!` applied to a bigint. Red on HEAD. */
const REFUSED: Record<string, string> = {
  NotIntLt: '    assert !x < y',
  NotIntEq: '    assert !x == y',
};
const BANG_OPERAND = /'!'|boolean/i;

function write(file: string, src: string): string {
  const path = join(DIR, file);
  writeFileSync(path, src);
  return path;
}

const twinHex = new Map<string, string>();
function twinOf(name: string, tsBody: string): string {
  let hex = twinHex.get(name);
  if (hex === undefined) {
    const tsTier = available.find((t) => t.id === 'ts')!;
    hex = compileHex(tsTier, write(`${name}.runar.ts`, ts(name, tsBody)));
    twinHex.set(name, hex);
  }
  return hex;
}

describe('F-0133: .runar.rb `!` binds tighter than binary operators and `x!=y` lexes as `!=` (all 7 tiers)', () => {
  it('every tier is built (strict in CI, ts + a peer locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('ts');
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const [name, [rbBody, tsBody]] of Object.entries(SAME_AS_TWIN)) {
    for (const tier of available) {
      it(`${tier.id}: ${name}.runar.rb (\`${rbBody.trim().split('\n')[0]}\`) compiles to its .runar.ts twin's bytes`, () => {
        const expected = twinOf(name, tsBody);
        const got = compileHex(tier, write(`${name}.${tier.id}.runar.rb`, rb(name, rbBody)));
        expect(got, `${tier.id} ${name}`).toBe(expected);
      }, SPAWN_TIMEOUT);
    }
  }

  for (const [name, rbBody] of Object.entries(REFUSED)) {
    for (const tier of available) {
      it(`${tier.id}: ${name}.runar.rb (\`${rbBody.trim()}\`) is refused: \`!\` needs a boolean operand`, () => {
        const { verdict, diag } = judge(tier, write(`${name}.${tier.id}.runar.rb`, rb(name, rbBody)));
        expect(verdict, `${tier.id} accepted ${name}.runar.rb`).toBe('rejected');
        expect(diag).toMatch(BANG_OPERAND);
      }, SPAWN_TIMEOUT);
    }
  }
});
