import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0296, F-0909 — `.runar.rb` and `.runar.zig` refuse an unparenthesised mix of
// bitwise operators that the host language groups differently.
//
// The defect. All seven tiers read every surface with one precedence ladder:
// `&` over `^` over `|`. Ruby gives `^` and `|` one level, Zig gives all three
// one level, both left-associative. `a | b ^ c` is `(a | b) ^ c` there, and
// every tier compiled `a | (b ^ c)`: for a = b = c = 1 the script took 1 where
// the native contract takes 0. Ruby also binds `~` tighter than `**`: `~a ** 2`
// is `(~a) ** 2`, and the tiers compiled `~(a ** 2)`.
//
// What this proves, per tier, fold ON and OFF: each such mix is refused with one
// sentence at the second operator, and each order that reads the same in both
// compiles to the bytes of its parenthesised form.
// What it does NOT prove: anything about a comparison beside a bitwise operator
// (`a & b == c`). Its grouping differs too, and typecheck refuses it.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0296-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, name: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), name);
  writeFileSync(path, text);
  return path;
}

const everyTier = (f: (t: Tier) => string): Record<string, string> =>
  Object.fromEntries(TIERS.flatMap((t) => [[`${t.id} fold on`, f(t)], [`${t.id} fold off`, f(foldOff(t))]]));

const rb = (expr: string) => `require 'runar'

class T < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Bigint, b: Bigint, c: Bigint
  def unlock(a, b, c)
    assert((${expr}) == @k)
  end
end
`;
const zig = (expr: string) => `const runar = @import("runar");

pub const T = struct {
    pub const Contract = runar.SmartContract;

    k: runar.Bigint,

    pub fn init(k: runar.Bigint) T {
        return .{ .k = k };
    }

    pub fn unlock(self: *const T, a: runar.Bigint, b: runar.Bigint, c: runar.Bigint) void {
        runar.assert((${expr}) == self.k);
    }
};
`;
const SURFACES = {
  Ruby: { file: 'T.runar.rb', ext: '.runar.rb', src: rb, col: 12 },
  Zig: { file: 'T.runar.zig', ext: '.runar.zig', src: zig, col: 22 },
};
type Host = keyof typeof SURFACES;

/** Host, expression, the shape the sentence quotes, offset of the refused operator. */
const BAD: Array<[Host, string, string, number]> = [
  ['Ruby', 'a | b ^ c', 'a | b ^ c', 6],
  ['Ruby', 'a | b & c ^ a', 'a | b ^ c', 10],
  ['Ruby', 'a ^ b | c ^ a', 'a | b ^ c', 10],
  ['Ruby', '~a ** 2', '~a ** b', 3],
  ['Ruby', 'b + ~a ** 2', '~a ** b', 7],
  ['Zig', 'a | b ^ c', 'a | b ^ c', 6],
  ['Zig', 'a | b & c', 'a | b & c', 6],
  ['Zig', 'a ^ b & c', 'a ^ b & c', 6],
  ['Zig', 'a & b | c & a', 'a | b & c', 10],
  ['Zig', 'a | (b + c) & a', 'a | b & c', 12],
];

/** Expression and its explicit grouping. */
const SAME: Array<[Host, string, string]> = [
  ['Ruby', 'a ^ b | c', '(a ^ b) | c'],
  ['Ruby', 'a | b & c', 'a | (b & c)'],
  ['Ruby', 'a ^ b & c', 'a ^ (b & c)'],
  ['Ruby', 'a & b ^ c | a', '((a & b) ^ c) | a'],
  ['Ruby', 'a | (b ^ c)', '(a | ((b ^ c)))'],
  ['Ruby', '-a ** 2', '-(a ** 2)'],
  ['Ruby', '~(a ** 2)', '~((a ** 2))'],
  ['Zig', 'a & b ^ c', '(a & b) ^ c'],
  ['Zig', 'a & b | c', '(a & b) | c'],
  ['Zig', 'a ^ b | c', '(a ^ b) | c'],
  ['Zig', 'a | (b & c)', '(a | ((b & c)))'],
  ['Zig', 'a & b + c', 'a & (b + c)'],
];

describe('F-0296: a bitwise mix that the host groups differently is refused (.runar.rb, .runar.zig)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [host, expr, shape, offset] of BAD) {
    it(`refused in ${host}: ${expr}`, () => {
      const s = SURFACES[host];
      const path = write(s.src(expr), s.file);
      const want = `${s.file}:13:${s.col + offset}: ambiguous operator precedence in ${s.ext}: \`${shape}\` groups ` +
        `differently in ${host} than in Rúnar's other surfaces; add parentheses`;
      const got = everyTier((t) => {
        const r = judge(t, path);
        if (r.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return r.diag.includes(want) ? 'refused' : r.diag.slice(-240);
      });
      expect(got).toEqual(everyTier(() => 'refused'));
    }, 900_000);
  }

  for (const [host, expr, explicit] of SAME) {
    it(`compiles in ${host} as ${explicit}: ${expr}`, () => {
      const s = SURFACES[host];
      const path = write(s.src(expr), s.file);
      const control = write(s.src(explicit), s.file);
      const got = everyTier((t) => compileHex(t, path));
      expect(got).toEqual(everyTier((t) => compileHex(t, control)));
      expect(new Set(TIERS.map((t) => got[`${t.id} fold off`])).size).toBe(1);
    }, 900_000);
  }
});
