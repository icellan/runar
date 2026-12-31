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
 * recorded script. The kept ones hold a return value, a call or a discard of a
 * bare name. `REFUSED_HELPER` holds comparisons that a helper drops or returns
 * to a call that drops them.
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
  ['ts', 'a === this.k && true;'], ['ts', 'a === this.k || true;'], ['ts', 'a > 1n ? a === this.k : false;'],
  ['ts', 'if (a > 1n) { a === this.k; }'], ['ts', 'for (let i = 0n; i < 2n; i++) { a === this.k; }'],
  ['sol', 'a == k;'], ['sol', 'a != k;'],
  ['move', 'a == contract.k;'], ['move', 'a < contract.k;'], ['move', 'let _ = a == contract.k;'],
  ['go', 'a == c.K'], ['go', '_ = a == c.K'], ['go', 'var _ = a == c.K'],
  ['rs', 'a == self.k;'], ['rs', 'a >= self.k;'], ['rs', 'let _ = a == self.k;'],
  ['py', 'a == self.k'], ['py', 'not a == self.k'],
  ['zig', 'a == self.k;'], ['zig', '_ = a == self.k;'],
  ['rb', 'a == @k'], ['rb', 'a != @k'],
  ['java', 'a.eq(this.k);'], ['java', 'a.gt(this.k);'],
];

/** Statements that hold no dropped comparison and still do nothing. */
const REFUSED_VALUE: Array<[ext: string, stmt: string]> = [
  ['ts', 'a;'], ['ts', '(a);'], ['ts', 'this.k;'], ['ts', 'a + 1n;'], ['ts', '-a;'], ['ts', '1n;'], ['ts', 'true;'],
  ['ts', '!within(a, 1n, 5n);'], ['ts', 'within(a, 1n, 5n) && within(a, 2n, 5n);'], ['ts', 'a > 1n ? a : this.k;'],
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

/** `contract` with `helper` appended to its class or module. */
function withHelper(ext: string, stmt: string, helper: string): string {
  const src = CONTRACT[ext]!(stmt);
  if (ext === 'go' || ext === 'py') return src + helper;
  return src.replace(ext === 'rb' ? /end\n$/ : /\}(;?)\n$/, (end) => helper + end);
}

const RB_HELPER = '  private\n  params x: Bigint\n  def same(x)\n    x == @k\n  end\n';
const RETURNED = "comparison returned by 'same' has no effect; did you mean assert(same(...))?";

/** A helper whose last comparison nothing reads. Without a return type it is a statement on .rs and .move. */
const REFUSED_HELPER: Array<[want: string, name: string, src: string]> = [
  [WANT, 'rs: at the end of a helper without a return type',
    withHelper('rs', 'self.same(a);', '    fn same(&self, x: Bigint) { assert!(x > 0); x == self.k }\n')],
  [WANT, 'rs: alone in a helper without a return type',
    withHelper('rs', 'self.same(a);', '    fn same(&self, x: Bigint) { x == self.k }\n')],
  [WANT, 'rs: in both arms at the end of a helper without a return type',
    withHelper('rs', 'self.same(a);', '    fn same(&self, x: Bigint) { if x > 1 { x == self.k } else { x > 3 } }\n')],
  [WANT, 'move: at the end of a helper without a return type',
    withHelper('move', 'same(contract, a);', '    fun same(contract: &C, x: bigint) { assert!(x > 0, 0); x == contract.k }\n')],
  [WANT, 'move: alone in a helper without a return type',
    withHelper('move', 'same(contract, a);', '    fun same(contract: &C, x: bigint) { x == contract.k }\n')],
  [WANT, 'move: in both arms at the end of a helper without a return type',
    withHelper('move', 'same(contract, a);', '    fun same(contract: &C, x: bigint) { if (x > 1) { x == contract.k } else { x > 3 } }\n')],
  [WANT_VALUE, 'rs: another value at the end of a helper without a return type',
    withHelper('rs', 'self.same(a);', '    fn same(&self, x: Bigint) { assert!(x > 0); x }\n')],
  [WANT_VALUE, 'move: another value at the end of a helper without a return type',
    withHelper('move', 'same(contract, a);', '    fun same(contract: &C, x: bigint) { assert!(x > 0, 0); x }\n')],
  [RETURNED, 'ts: this.same(a);', withHelper('ts', 'this.same(a);', '  private same(x: bigint): boolean { return x === this.k; }\n')],
  [RETURNED, 'ts: this.same(a); returned from an if',
    withHelper('ts', 'this.same(a);', '  private same(x: bigint): boolean { if (x > 3n) { return x === this.k; } else { return true; } }\n')],
  [RETURNED, 'ts: this.same(a); returned through a second helper',
    withHelper('ts', 'this.same(a);', '  private is(x: bigint): boolean { return x === this.k; }\n  private same(x: bigint): boolean { return this.is(x); }\n')],
  [RETURNED, 'sol: same(a);', withHelper('sol', 'same(a);', '    function same(int x) private returns (bool) { return x == k; }\n')],
  [RETURNED, 'move: same(contract, a);', withHelper('move', 'same(contract, a);', '    fun same(contract: &C, x: bigint): bool { x == contract.k }\n')],
  [RETURNED, 'go: c.same(a)', withHelper('go', 'c.same(a)', 'func (c *C) same(x runar.Int) bool {\n\treturn x == c.K\n}\n')],
  [RETURNED, 'go: _ = c.same(a)', withHelper('go', '_ = c.same(a)', 'func (c *C) same(x runar.Int) bool {\n\treturn x == c.K\n}\n')],
  [RETURNED, 'rs: self.same(a);', withHelper('rs', 'self.same(a);', '    fn same(&self, x: Bigint) -> bool { x == self.k }\n')],
  [RETURNED, 'rs: let _ = self.same(a);', withHelper('rs', 'let _ = self.same(a);', '    fn same(&self, x: Bigint) -> bool { x == self.k }\n')],
  [RETURNED, 'py: self.same(a)', withHelper('py', 'self.same(a)', '\n    def same(self, x: Bigint) -> bool:\n        return x == self.k\n')],
  [RETURNED, 'zig: _ = self.same(a);', withHelper('zig', '_ = self.same(a);', '    fn same(self: *const C, x: i64) bool { return x == self.k; }\n')],
  [RETURNED, 'rb: same(a)', withHelper('rb', 'same(a)', RB_HELPER)],
  [RETURNED, 'java: same(a);', withHelper('java', 'same(a);', '    boolean same(Bigint x) { return x.eq(this.k); }\n')],
];

/** A loop variable whose declared type cannot hold its integer start. */
const LOOPS: Array<[ext: string, loop: string, bad: string, good: string[]]> = [
  ['ts', 'for (let i: TYPE = 0n; i < 2n; i++) { assert(a > 1n); }', 'boolean', ['bigint']],
  ['sol', 'for (TYPE i = 0; i < 2; i++) { require(a > 1); }', 'bool', ['int']],
  ['java', 'for (TYPE i = Bigint.of(0); i < 2; i++) { assertThat(a.gt(Bigint.of(1))); }', 'boolean', ['Bigint']],
  ['zig', 'var i: TYPE = 0; while (i < 2) : (i += 1) { runar.assert(a > 1); }', 'bool', ['i64', 'i8', 'i16', 'i32', 'i128', 'isize', 'comptime_int', 'Bigint', 'runar.Bigint']],
  ['move', 'let mut i: TYPE = 0; while (i < 2) { assert!(a > 1, 0); i = i + 1; }', 'bool', ['u64']],
];

/** A last expression is a return value; a call and `_ = name;` are statements. */
const KEPT: Array<[name: string, ext: string, src: string, hex: string]> = [
  ['rs helper ending in a comparison', 'rs', withHelper('rs', 'assert!(self.same(a));',
    '    fn same(&self, x: Bigint) -> bool { x == self.k }\n'), '76009d00a0'],
  ['rs helper ending in an if/else of comparisons', 'rs', withHelper('rs', 'assert!(self.same(a));',
    '    fn same(&self, x: Bigint) -> bool { if x > 1 { x == self.k } else { x > 3 } }\n'), '767651a063009c6753a0686900a0'],
  ['rs helper without a return type ending in a call', 'rs', withHelper('rs', 'self.same(a);',
    '    fn gt(&self, x: Bigint) { assert!(x > 1); }\n    fn same(&self, x: Bigint) { self.gt(x) }\n'), '7651a06900a0'],
  ['rs call at the end of an if in a public method', 'rs', withHelper('rs', 'if a > 3 { self.gt(a) }',
    '    fn gt(&self, x: Bigint) { assert!(x > 1); }\n'), '7653a0637651a0696800a0'],
  ['move helper ending in a comparison', 'move', withHelper('move', 'assert!(same(contract, a), 0);',
    '    fun same(contract: &C, x: bigint): bool { x == contract.k }\n'), '76009d00a0'],
  ['move helper ending in an if/else of comparisons', 'move', withHelper('move', 'assert!(same(contract, a), 0);',
    '    fun same(contract: &C, x: bigint): bool { if (x > 1) { x == contract.k } else { x > 3 } }\n'), '767651a063009c6753a0686900a0'],
  ['move helper without a return type ending in a call', 'move', withHelper('move', 'same(contract, a);',
    '    fun gt(contract: &C, x: bigint) { assert!(x > 1, 0); }\n    fun same(contract: &C, x: bigint) { gt(contract, x) }\n'), '7651a06900a0'],
  ['rb helper ending in a comparison', 'rb', withHelper('rb', 'assert same(a)', RB_HELPER), '76009d00a0'],
  ['zig discard of a bare name', 'zig', CONTRACT.zig!('_ = a;'), '00a0'],
  ['go discard of a bare name', 'go', CONTRACT.go!('_ = a'), '767c00a077'],
  ['rs discard of a bare name', 'rs', CONTRACT.rs!('let _ = a;'), '767c00a077'],
  ['zig signed types other than i64', 'zig', CONTRACT.zig!('const b: i32 = a; runar.assert(self.same(b) == self.k);')
    .replace('k: i64,', 'k: runar.Readonly(i32),').replace(/\};\n$/, '    fn same(self: *const C, x: Bigint) isize { _ = self; return x; }\n};\n'), '76009d00a0'],
  ['ts local named _', 'ts', CONTRACT.ts!('const _ = a === this.k; assert(_);'), '76009d00a0'],
  ['ts call of a helper that returns a number', 'ts', withHelper('ts', 'this.same(a);',
    '  private same(x: bigint): bigint { assert(x > 1n); return x; }\n'), '767651a0697c00a077'],
  ['ts helper call statement', 'ts', withHelper('ts', 'this.check(a);',
    '  private check(x: bigint) { assert(x === this.k); }\n'), '76009d00a0'],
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
    ...REFUSED_HELPER.map(([want, name, src]) => [want, name.split(':')[0]!, name, src] as [string, string, string, string]),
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
    for (const type of good) it(`.runar.${ext}: a loop variable of type ${type} compiles`, () => {
      const path = write(ext, CONTRACT[ext]!(loop.replace('TYPE', type)));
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
