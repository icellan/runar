import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0717: an expression used as a statement (`a == b;`, `!ok;`, `ok;`) checks
 * nothing unless it is a call, so every compiler refuses it on every surface.
 *
 * Proves: each of the seven CLIs refuses each `REFUSED` statement with the
 * shared sentence for its kind, and compiles each `KEPT` contract to the
 * recorded script. The kept ones hold a return value, a call or a Zig discard
 * of a bare name.
 * Does not prove: anything about a call whose result is dropped
 * (`within(a, 1n, 5n);`), which compiles.
 */
const WANT = 'comparison has no effect; did you mean assert(a == b)?';
const WANT_VALUE = 'expression value has no effect; assert it or remove it';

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

/** Statements that hold no dropped comparison and still do nothing. */
const REFUSED_VALUE: Array<[ext: string, stmt: string]> = [
  ['ts', 'a;'], ['ts', '(a);'], ['ts', 'this.k;'], ['ts', 'a + 1n;'], ['ts', '-a;'], ['ts', '1n;'], ['ts', 'true;'],
  ['ts', '!within(a, 1n, 5n);'], ['ts', 'a > 1n && within(a, 1n, 5n);'], ['ts', 'a > 1n ? a : this.k;'],
  ['ts', 'if (a > 1n) { a; }'], ['ts', 'for (let i = 0n; i < 2n; i++) { i; }'],
  ['sol', 'a;'], ['sol', '!within(a, 1, 5);'], ['sol', 'a + 1;'],
  ['move', 'a;'], ['move', '!within(a, 1, 5);'], ['move', 'a + 1;'],
  ['go', 'a'], ['go', '!runar.Within(a, 1, 5)'], ['go', 'a + 1'],
  ['rs', 'a;'], ['rs', '!within(a, 1, 5);'], ['rs', 'a + 1;'],
  ['py', 'a'], ['py', 'not within(a, 1, 5)'], ['py', 'a + 1'], ['py', '-a'], ['py', '42'], ['py', 'True'],
  ['zig', 'a;'], ['zig', '!runar.within(a, 1, 5);'], ['zig', '_ = self.k + a;'], ['zig', '_ = self.k;'],
  ['rb', 'a'], ['rb', '!within(a, 1, 5)'], ['rb', 'a + 1'], ['rb', '-a'], ['rb', '42'], ['rb', 'true'],
  ['java', 'a;'], ['java', '!within(a, Bigint.of(1), Bigint.of(5));'], ['java', 'a.plus(this.k);'],
];

/** A loop variable whose declared type cannot hold its integer start. */
const LOOPS: Array<[ext: string, loop: string, bad: string, good: string]> = [
  ['ts', 'for (let i: TYPE = 0n; i < 2n; i++) { assert(a > 1n); }', 'boolean', 'bigint'],
  ['sol', 'for (TYPE i = 0; i < 2; i++) { require(a > 1); }', 'bool', 'int'],
  ['java', 'for (TYPE i = Bigint.of(0); i < 2; i++) { assertThat(a.gt(Bigint.of(1))); }', 'boolean', 'Bigint'],
  ['zig', 'var i: TYPE = 0; while (i < 2) : (i += 1) { runar.assert(a > 1); }', 'bool', 'i64'],
  ['move', 'let mut i: TYPE = 0; while (i < 2) { assert!(a > 1, 0); i = i + 1; }', 'bool', 'u64'],
];

/** A last expression is a return value; a call and `_ = name;` are statements. */
const KEPT: Array<[name: string, ext: string, src: string, hex: string]> = [
  ['rs helper ending in a comparison', 'rs', CONTRACT.rs!('assert!(self.same(a));')
    .replace(/\}\n$/, '    fn same(&self, x: Bigint) -> bool { x == self.k }\n}\n'), '76009d00a0'],
  ['move helper ending in a comparison', 'move', CONTRACT.move!('assert!(same(contract, a), 0);')
    .replace(/\}\n$/, '    fun same(contract: &C, x: bigint): bool { x == contract.k }\n}\n'), '76009d00a0'],
  ['rb helper ending in a comparison', 'rb', CONTRACT.rb!('assert same(a)')
    .replace(/end\n$/, '  private\n  params x: Bigint\n  def same(x)\n    x == @k\n  end\nend\n'), '76009d00a0'],
  ['zig discard of a bare name', 'zig', CONTRACT.zig!('_ = a;'), '00a0'],
  ['ts helper call statement', 'ts', CONTRACT.ts!('this.check(a);')
    .replace(/\}\n$/, '  private check(x: bigint) { assert(x === this.k); }\n}\n'), '76009d00a0'],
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

describe('F-0717: an expression statement without an effect is refused', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  const inConstructor = CONTRACT.ts!('').replace('this.k = k;', 'this.k = k; k === 3n;');
  const refused: Array<[want: string, ext: string, stmt: string, src?: string]> = [
    ...REFUSED.map(([ext, stmt]) => [WANT, ext, stmt] as [string, string, string]),
    [WANT, 'ts', 'k === 3n; in the constructor', inConstructor],
    ...REFUSED_VALUE.map(([ext, stmt]) => [WANT_VALUE, ext, stmt] as [string, string, string]),
    [WANT_VALUE, 'ts', 'k; in the constructor', inConstructor.replace('k === 3n;', 'k;')],
  ];
  for (const [want, ext, stmt, src] of refused) {
    it(`.runar.${ext}: ${stmt}`, () => {
      const path = write(ext, src ?? CONTRACT[ext]!(stmt));
      expect(each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        // javac itself refuses `a;` before the compiler sees it.
        const own = ext === 'java' && t.id === 'java' && j.diag.includes('not a statement');
        return own || j.diag.includes(want) ? 'refused' : `wrong diagnostic: ${j.diag.slice(0, 400)}`;
      })).toEqual(each(() => 'refused'));
    }, 900_000);
  }

  for (const ext of Object.keys(CONTRACT)) {
    it(`control: the .runar.${ext} contract compiles without the statement`, () => {
      const path = write(ext, CONTRACT[ext]!(''));
      expect(each((t) => compileHex(t, path))).toEqual(each(() => '00a0'));
    }, 900_000);
  }

  for (const [ext, loop, bad, good] of LOOPS) {
    it(`.runar.${ext}: a loop variable of type ${bad}`, () => {
      const path = write(ext, CONTRACT[ext]!(loop.replace('TYPE', bad)));
      expect(each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return j.diag.includes("'bigint' is not assignable to type 'boolean'") ? 'refused' : `wrong diagnostic: ${j.diag.slice(0, 400)}`;
      })).toEqual(each(() => 'refused'));
    }, 900_000);
    it(`.runar.${ext}: a loop variable of type ${good} compiles`, () => {
      const path = write(ext, CONTRACT[ext]!(loop.replace('TYPE', good)));
      const hex = each((t) => compileHex(t, path));
      expect(hex).toEqual(each(() => hex.ts!));
      expect(hex.ts).toMatch(/^[0-9a-f]+$/);
    }, 900_000);
  }

  for (const [name, ext, src, hex] of KEPT) {
    it(`keeps: ${name}`, () => {
      const path = write(ext, src);
      expect(each((t) => compileHex(t, path))).toEqual(each(() => hex));
    }, 900_000);
  }
});
