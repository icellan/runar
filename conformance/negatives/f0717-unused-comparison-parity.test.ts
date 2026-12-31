import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0717: a comparison used as a statement (`a == b;`) checks nothing, so every
 * compiler refuses it on every surface.
 *
 * Proves: each of the seven CLIs refuses each `REFUSED` statement with the
 * shared sentence, and compiles each `KEPT` contract to the recorded script.
 * The kept ones hold a comparison that is a return value, not a statement.
 * Does not prove: anything about other expressions whose value is dropped
 * (`a + b;`, `ok;`), which compile, and `!ok;` and `p && q;`, which only
 * .runar.go, .runar.java and .runar.zig refuse.
 */
const WANT = 'comparison has no effect; did you mean assert(a == b)?';

/** A contract C with a readonly number k, whose unlock(a) starts with `stmt`. */
const CONTRACT: Record<string, (stmt: string) => string> = {
  ts: (s) => `import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint) { ${s} assert(a > 0n); }
}
`,
  sol: (s) => `pragma runar ^0.1.0;
contract C is SmartContract {
    int immutable k;
    constructor(int _k) { k = _k; }
    function unlock(int a) public { ${s} require(a > 0); }
}
`,
  move: (s) => `module C {
    struct C { k: bigint }
    public fun unlock(contract: &C, a: bigint) { ${s} assert!(a > 0, 0); }
}
`,
  go: (s) => `package contract
import "github.com/icellan/runar/packages/runar-go"
type C struct {
	runar.SmartContract
	K runar.Int \`runar:"readonly"\`
}
func (c *C) Unlock(a runar.Int) {
	${s}
	runar.Assert(a > 0)
}
`,
  rs: (s) => `use runar::prelude::*;
#[runar::contract]
pub struct C { #[readonly] pub k: Bigint }
impl C {
    pub fn unlock(&self, a: Bigint) { ${s} assert!(a > 0); }
}
`,
  py: (s) => `from runar import SmartContract, Bigint, public, assert_
class C(SmartContract):
    k: Bigint
    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k
    @public
    def unlock(self, a: Bigint):
        ${s}
        assert_(a > 0)
`,
  zig: (s) => `const runar = @import("runar");
pub const C = struct {
    pub const Contract = runar.SmartContract;
    k: i64,
    pub fn init(k: i64) C { return .{ .k = k }; }
    pub fn unlock(self: *const C, a: i64) void { ${s} runar.assert(a > 0); }
};
`,
  rb: (s) => `require 'runar'
class C < Runar::SmartContract
  prop :k, Bigint
  def initialize(k)
    super(k)
    @k = k
  end
  runar_public a: Bigint
  def unlock(a)
    ${s}
    assert a > 0
  end
end
`,
  java: (s) => `package contract;
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.assertThat;
class C extends SmartContract {
    @Readonly Bigint k;
    C(Bigint k) { super(k); this.k = k; }
    @Public
    void unlock(Bigint a) { ${s} assertThat(a.gt(Bigint.of(0))); }
}
`,
};

const REFUSED: Array<[ext: string, stmt: string]> = [
  ['ts', 'a === this.k;'], ['ts', 'a !== this.k;'], ['ts', 'a < this.k;'], ['ts', 'a <= this.k;'],
  ['ts', 'a > this.k;'], ['ts', 'a >= this.k;'], ['ts', '(a === this.k);'], ['ts', '!(a === this.k);'],
  ['ts', 'a > 1n && a === this.k;'], ['ts', 'a > 1n || a === this.k;'],
  ['ts', 'if (a > 1n) { a === this.k; }'], ['ts', 'for (let i = 0n; i < 2n; i++) { a === this.k; }'],
  ['sol', 'a == k;'], ['sol', 'a != k;'],
  ['move', 'a == contract.k;'], ['move', 'a < contract.k;'],
  ['go', 'a == c.K'],
  ['rs', 'a == self.k;'], ['rs', 'a >= self.k;'],
  ['py', 'a == self.k'], ['py', 'not a == self.k'],
  ['zig', 'a == self.k;'], ['zig', '_ = a == self.k;'],
  ['rb', 'a == @k'], ['rb', 'a != @k'],
  ['java', 'a.eq(this.k);'], ['java', 'a.gt(this.k);'],
];

/** A comparison at the end of a value-returning helper is its return value. */
const KEPT: Array<[name: string, ext: string, src: string, hex: string]> = [
  ['rs helper ending in a comparison', 'rs', CONTRACT.rs!('assert!(self.same(a));')
    .replace(/\}\n$/, '    fn same(&self, x: Bigint) -> bool { x == self.k }\n}\n'), '76009d00a0'],
  ['move helper ending in a comparison', 'move', CONTRACT.move!('assert!(same(contract, a), 0);')
    .replace(/\}\n$/, '    fun same(contract: &C, x: bigint): bool { x == contract.k }\n}\n'), '76009d00a0'],
  ['rb helper ending in a comparison', 'rb', CONTRACT.rb!('assert same(a)')
    .replace(/end\n$/, '  private\n  params x: Bigint\n  def same(x)\n    x == @k\n  end\nend\n'), '76009d00a0'],
];

const TIERS = buildSourceTiers();
const each = (f: (t: Tier) => string): Record<string, string> => Object.fromEntries(TIERS.map((t) => [t.id, f(t)]));

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0717-comparison-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function write(ext: string, src: string): string {
  const path = join(mkdtempSync(join(dir, 'c-')), `C.runar.${ext}`);
  writeFileSync(path, src);
  return path;
}

describe('F-0717: a comparison used as a statement is refused', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  const inConstructor = CONTRACT.ts!('').replace('this.k = k;', 'this.k = k; k === 3n;');
  for (const [ext, stmt, src] of [...REFUSED, ['ts', 'k === 3n; in the constructor', inConstructor]] as Array<[string, string, string?]>) {
    it(`.runar.${ext}: ${stmt}`, () => {
      const path = write(ext, src ?? CONTRACT[ext]!(stmt));
      expect(each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return j.diag.includes(WANT) ? 'refused' : `wrong diagnostic: ${j.diag.slice(0, 400)}`;
      })).toEqual(each(() => 'refused'));
    }, 900_000);
  }

  for (const ext of Object.keys(CONTRACT)) {
    it(`control: the .runar.${ext} contract compiles without the statement`, () => {
      const path = write(ext, CONTRACT[ext]!(''));
      expect(each((t) => compileHex(t, path))).toEqual(each(() => '00a0'));
    }, 900_000);
  }

  for (const [name, ext, src, hex] of KEPT) {
    it(`keeps: ${name}`, () => {
      const path = write(ext, src);
      expect(each((t) => compileHex(t, path))).toEqual(each(() => hex));
    }, 900_000);
  }
});
