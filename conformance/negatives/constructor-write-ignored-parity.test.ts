import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * A constructor write that no compiled contract would carry is refused.
 *
 * The constructor body is not compiled into the locking script. Only a top-level
 * `this.p = x`, with `x` a constructor parameter, sets a value. Every tier used
 * to drop every other write without a diagnostic: `c: bigint = 0n` with
 * `this.c = 5n` in the constructor deployed 0, and `if (c > 5n) { c = 5n; }`
 * before `this.c = c` deployed the argument unclamped. `init()` on `.runar.go`
 * and `.runar.rs` is read as a list of initializers and had the same silence for
 * any statement other than `property = value`.
 *
 * What this proves: per tier, each row is refused with the shared sentence, on
 * every surface that can spell it; and the honoured forms (an argument over an
 * initializer, a plain constructor, an omitted write, a plain `init()`) still
 * compile to the pinned script. The controls use readonly properties, so the
 * value is in the script and a dropped or misread one changes the bytes.
 *
 * What it does NOT prove: anything about a local or the `super(...)`
 * arguments in a constructor, which are still accepted and have no effect.
 *
 * Locally the TypeScript rows need `packages/runar-compiler/dist` built from this
 * source, and the Zig rows a `runar-zig` built from it (CI pins Zig 0.16.0).
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);

const ctorSentence = (name: string) =>
  `The constructor's write to '${name}' would be ignored: the constructor body is not compiled into the locking script, ` +
  'and only a top-level assignment of a constructor parameter to a property sets a value. ' +
  'Give the property a literal initializer, or pass the value as a constructor argument.';
const INIT_SENTENCE =
  "init() may contain only 'property = value' assignments to declared properties; any other statement in it would be ignored";

/** Without the wrapping some tiers apply to long diagnostics. */
const flat = (s: string) => s.replace(/\s+/g, ' ');

interface Row {
  id: string;
  ext: string;
  source: string;
  want: string;
  /** What a tier says where it differs from `want`, by tier id. */
  tierWant?: Record<string, string>;
}

// ---------------------------------------------------------------------------
// .runar.ts: every statement shape
// ---------------------------------------------------------------------------

/** `c` and `a` have initializers; `k` is an ordinary constructor argument. */
const ts = (id: string, body: string, name: string, opts: { members?: string; c?: string; params?: string; sup?: string } = {}): Row => ({
  id,
  ext: 'ts',
  want: ctorSentence(name),
  source: `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class ${id} extends StatefulSmartContract {
  ${opts.c ?? 'c: bigint = 0n;'}
  a: FixedArray<bigint, 2> = [0n, 0n];
  g: FixedArray<FixedArray<bigint, 2>, 2> = [[0n, 0n], [0n, 0n]];
  constructor(${opts.params ?? ''}) { super(${opts.sup ?? opts.params?.split(':')[0] ?? ''}); ${body} }
${opts.members ?? ''}
  public m(x: bigint) {
    assert(this.c < 100n);
    this.c = this.c + x;
    this.a[0n] = x;
    this.g[0n][0n] = x;
  }
}
`,
});
const FED = { c: 'c: bigint;', params: 'c: bigint' };

const TS_ROWS: Row[] = [
  ts('Literal', 'this.c = 5n;', 'c'),
  ts('SameValue', 'this.c = 0n;', 'c'),
  ts('Compound', 'this.c += 5n;', 'c'),
  ts('Increment', 'this.c++;', 'c'),
  ts('NestedIncrement', 'const t = this.c++;', 'c'),
  ts('FromLocal', 'const t = 5n; this.c = t;', 'c'),
  ts('InIf', 'if (1n > 0n) { this.c = 5n; }', 'c'),
  ts('InElse', 'if (1n > 0n) { assert(true); } else { this.c = 5n; }', 'c'),
  ts('InLoop', 'for (let i = 0n; i < 2n; i++) { this.c = 5n; }', 'c'),
  ts('InHelper', 'this.setup();', 'c', { members: '  private setup(): void { this.c = 5n; }' }),
  ts('InHelperOfHelper', 'this.outer();', 'c', {
    members: '  private outer(): void { this.inner(); }\n  private inner(): void { if (1n > 0n) { this.c = 5n; } }',
  }),
  ts('InHelperValue', 'const t = this.bump(); assert(t > 0n);', 'c', {
    members: '  private bump() { this.c = 5n; return 1n; }',
  }),
  ts('WholeArray', 'this.a = [1n, 2n];', 'a'),
  ts('WholeArrayTernary', 'this.a = (1n > 0n) ? [1n, 2n] : [3n, 4n];', 'a'),
  ts('ArrayElement', 'this.a[0n] = 5n;', 'a'),
  ts('ArrayElementFromParam', 'this.c = c; this.a[0n] = c;', 'a', FED),
  ts('ArrayElementIncrement', 'this.a[0n]++;', 'a'),
  ts('GridElement', 'this.g[0n][1n] = 5n;', 'g'),
  // A property that does get its argument, written once more.
  ts('ConditionalAfterArgument', 'this.c = c; if (c > 5n) { this.c = 5n; }', 'c', FED),
  ts('LiteralAfterArgument', 'this.c = c; this.c = 5n;', 'c', FED),
  ts('LiteralBeforeArgument', 'this.c = 5n; this.c = c;', 'c', FED),
  ts('LiteralAfterOverride', 'this.c = c; this.c = 5n;', 'c', { params: 'c: bigint' }),
  // The argument itself.
  ts('Param', 'c = 5n; this.c = c;', 'c', FED),
  ts('ParamClamp', 'if (c > 5n) { c = 5n; } this.c = c;', 'c', FED),
  ts('ParamIncrement', 'c++; this.c = c;', 'c', FED),
  ts('ParamInSuper', 'this.c = c;', 'c', { ...FED, sup: 'c++' }),
  {
    id: 'ReadonlyStateless',
    ext: 'ts',
    want: ctorSentence('c'),
    source: `import { SmartContract, assert } from 'runar-lang';
class ReadonlyStateless extends SmartContract {
  readonly c: bigint = 7n;
  constructor() { super(); this.c = 5n; }
  public m(x: bigint) { assert(x === this.c); }
}
`,
  },
];

// ---------------------------------------------------------------------------
// The other surfaces with a constructor body
// ---------------------------------------------------------------------------

const sol = (id: string, stmt: string, name = 'c'): Row => ({
  id,
  ext: 'sol',
  want: ctorSentence(name),
  source: `pragma runar ^0.1.0;

contract ${id} is StatefulSmartContract {
    int c = 0;
    int k;

    constructor(int _k) {
        k = _k;
        ${stmt}
    }

    function m(int x) public {
        c = c + x;
        k = x;
    }
}
`,
});

const py = (id: string, stmt: string, name = 'c'): Row => ({
  id,
  ext: 'py',
  want: ctorSentence(name),
  source: `from runar import StatefulSmartContract, Bigint, public

class ${id}(StatefulSmartContract):
    c: Bigint = 0
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k
        ${stmt}

    @public
    def m(self, x: Bigint):
        self.c = self.c + x
        self.k = x
`,
});

const rb = (id: string, stmt: string, name = 'c'): Row => ({
  id,
  ext: 'rb',
  want: ctorSentence(name),
  source: `require 'runar'

class ${id} < Runar::StatefulSmartContract
  prop :c, Bigint, default: 0
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
    ${stmt}
  end

  runar_public x: Bigint
  def m(x)
    @c = @c + x
    @k = x
  end
end
`,
});

const java = (id: string, stmt: string, name = 'c'): Row => ({
  id,
  ext: 'java',
  want: ctorSentence(name),
  source: `import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;

class ${id} extends StatefulSmartContract {
    Bigint c = Bigint.ZERO;
    Bigint k;

    ${id}(Bigint k) {
        super(k);
        this.k = k;
        ${stmt}
    }

    @Public
    void m(Bigint x) {
        this.c = this.c.plus(x);
        this.k = x;
    }
}
`,
});

const zig = (id: string, body: string, name = 'c', kw = 'pub fn'): Row => ({
  id,
  ext: 'zig',
  want: ctorSentence(name),
  source: `const runar = @import("runar");

pub const ${id} = struct {
    pub const Contract = runar.StatefulSmartContract;

    c: i64 = 0,
    k: i64 = 0,

    ${kw} init(k: i64) ${id} {
        ${body}
    }

    pub fn m(self: *${id}, x: i64) void {
        self.c = self.c + x;
        self.k = x;
    }
};
`,
});

const SURFACE_ROWS: Row[] = [
  sol('SolLiteral', 'c = 5;'),
  sol('SolThis', 'this.c = 5;'),
  sol('SolCompound', 'c += 5;'),
  sol('SolIncrement', 'c++;'),
  sol('SolInIf', 'if (_k > 5) { c = 5; }'),
  sol('SolParam', '_k = 5;', 'k'),
  sol('SolParamInIf', 'if (_k > 5) { _k = 5; }', 'k'),
  sol('SolArgumentClamp', 'if (_k > 5) { this.k = 5; }', 'k'),
  py('PyLiteral', 'self.c = 5'),
  py('PyCompound', 'self.c += 5'),
  py('PyInIf', 'if k > 5:\n            self.k = 5', 'k'),
  rb('RbLiteral', '@c = 5'),
  rb('RbCompound', '@c += 5'),
  rb('RbInIf', 'if k > 5\n      @k = 5\n    end', 'k'),
  java('JavaLiteral', 'this.c = Bigint.of(5);'),
  java('JavaInIf', 'if (k.gt(Bigint.of(5))) { this.k = Bigint.of(5); }', 'k'),
  zig('ZigLiteral', 'return .{ .k = k, .c = 5 };'),
  zig('ZigSameValue', 'return .{ .k = k, .c = 0 };'),
  zig('ZigComputed', 'return .{ .k = k, .c = k + 1 };'),
  zig('ZigSecondReturn', 'return .{ .k = k }; return .{ .k = k, .c = 5 };'),
  zig('ZigParam', 'k = 5; return .{ .k = k };', 'k'),
  // `init` is the constructor with or without `pub`.
  zig('ZigPrivateInit', 'return .{ .k = k, .c = 5 };', 'c', 'fn'),
  zig('ZigPrivateParam', 'k = 5; return .{ .k = k };', 'k', 'fn'),
  zig('ZigLocal', 'const c = 5; return .{ .k = k, .c = c };'),
  zig('ZigPrivateLocal', 'const c = 5; return .{ .k = k, .c = c };', 'c', 'fn'),
  zig('ZigParamInIf', 'if (k > 5) { k = 5; } return .{ .k = k };', 'k'),
  zig('ZigPrivateParamInIf', 'if (k > 5) { k = 5; } return .{ .k = k };', 'k', 'fn'),
];

// ---------------------------------------------------------------------------
// init() on .runar.go and .runar.rs
// ---------------------------------------------------------------------------

const go = (id: string, stmt: string, extra = ''): Row => ({
  id,
  ext: 'go',
  want: INIT_SENTENCE,
  source: `package contract

import "github.com/icellan/runar/packages/runar-go"

type ${id} struct {
	runar.StatefulSmartContract
	C runar.Int
	A [2]runar.Int
	K runar.Int
}

func (c *${id}) init() {
	c.C = 0
	c.A = [2]runar.Int{0, 0}
	${stmt}
}

func (c *${id}) M(x runar.Int) {
	c.C = c.C + x
	c.A[0] = x
	c.K = x
}
${extra}`,
});

const rs = (id: string, stmt: string, extra = '', kw = 'fn'): Row => ({
  id,
  ext: 'rs',
  want: INIT_SENTENCE,
  source: `use runar::prelude::*;

#[runar::stateful_contract]
pub struct ${id} {
    pub c: Bigint,
    pub a: [Bigint; 2],
    pub k: Bigint,
}

impl ${id} {
    ${kw} init(&mut self) {
        self.c = 0;
        self.a = [0, 0];
        ${stmt}
    }
${extra}
    pub fn m(&mut self, x: Bigint) {
        self.c = self.c + x;
        self.a[0] = x;
        self.k = x;
    }
}
`,
});

const INIT_ROWS: Row[] = [
  go('GoInIf', 'if true { c.C = 5 }'),
  go('GoWholeArrayInIf', 'if true { c.A = [2]runar.Int{1, 2} }'),
  go('GoUninitialisedInIf', 'if true { c.K = 5 }'),
  go('GoInLoop', 'for i := runar.Int(0); i < 2; i++ { c.C = 5 }'),
  go('GoElement', 'c.A[0] = 5'),
  go('GoIncrement', 'c.C++'),
  go('GoUndeclared', 'c.Cc = 5'),
  go('GoHelper', 'c.setup()', '\nfunc (c *GoHelper) setup() {\n\tc.C = 5\n}\n'),
  go('GoAssert', 'runar.Assert(1 > 2)'),
  go('GoLocal', 't := runar.Int(5)\n\trunar.Assert(t > 1)'),
  rs('RsInIf', 'if true { self.c = 5; }'),
  rs('RsWholeArrayInIf', 'if true { self.a = [1, 2]; }'),
  rs('RsUninitialisedInIf', 'if true { self.k = 5; }'),
  rs('RsInLoop', 'for i in 0..2 { self.c = 5; }'),
  rs('RsElement', 'self.a[0] = 5;'),
  rs('RsUndeclared', 'self.cc = 5;'),
  rs('RsBareName', 'c = 5;'),
  rs('RsHelper', 'self.setup();', '\n    fn setup(&mut self) { self.c = 5; }\n'),
  rs('RsAssert', 'assert!(1 > 2);'),
  rs('RsPubInit', 'if true { self.c = 5; }', '', 'pub fn'),
];

// ---------------------------------------------------------------------------
// Shapes that one tier alone used to accept, a second constructor, and output
// intrinsics
// ---------------------------------------------------------------------------

const LOOP_BOUND = 'For loop bound must be a compile-time constant (literal or const variable)';
const LOOP_START = 'Cannot determine loop start at compile time.';
const DUPLICATE = 'duplicate constructor';
const outputSentence = (name: string) =>
  `The constructor's call to '${name}' would be ignored: the constructor body is not compiled into the locking script, ` +
  'so it cannot add an output. Add the output in a public method.';
const want = (row: Row, sentence: string, tierWant?: Record<string, string>): Row => ({ ...row, want: sentence, tierWant });

const ASSERT_SENTENCE =
  "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, " +
  'so it does not check the deployment arguments. Check them before deploying, or assert the condition in a public method.';

const ASSERT_ROWS: Row[] = [
  ts('Assert', 'assert(c > 0n); this.c = c;', 'c', FED),
  ts('AssertInIf', 'if (1n > 0n) { assert(true); }', 'c'),
  ts('AssertInHelper', 'this.check();', 'c', { members: '  private check(): void { assert(this.c > 0n); }' }),
  sol('SolRequire', 'require(_k > 0);'),
  py('PyAssert', 'assert_(k > 0)'),
  py('PyAssertStatement', 'assert k > 0'),
  rb('RbAssert', 'assert k > 0'),
  java('JavaAssert', 'assertThat(k.gt(Bigint.ZERO));'),
  zig('ZigAssert', 'runar.assert(k > 0); return .{ .k = k };'),
  zig('ZigAssertNoPub', 'runar.assert(k > 0); return .{ .k = k };', 'c', 'fn'),
].map((row) => want(row, ASSERT_SENTENCE));

const callSentence = (name: string) =>
  `The constructor's call to '${name}' would be ignored: the constructor body is not compiled into the locking script, ` +
  'so the call has no effect. Compute or check the value before deploying, or make the call in a public method.';

// A built-in called in a constructor, whether or not its value is used:
// `safediv(1n, k)` looks like a zero check and checks nothing.
const CALL_ROWS: Row[] = [
  want(ts('UsedInLocal', 'const h = safediv(c, 2n); this.c = c;', 'c', FED), callSentence('safediv')),
  want(ts('UsedAsArgument', 'this.check(safediv(1n, this.c));', 'c', { members: '  private check(v: bigint): void { let w = v; w = w + 1n; }' }), callSentence('safediv')),
  want(ts('NestedCall', 'const h = abs(safemod(this.c, 2n));', 'c'), callSentence('safemod')),
  want(ts('UsedInCondition', 'if (safediv(1n, this.c) > 0n) { let t = 1n; }', 'c'), callSentence('safediv')),
  want(ts('UsedInLoopBody', 'for (let i = 0n; i < 2n; i++) { const t = safediv(i, this.c); }', 'c'), callSentence('safediv')),
  want(ts('UsedInLoopStart', 'for (let i = abs(1n); i < 2n; i++) { let t = i; }', 'c'), callSentence('abs'), { zig: LOOP_START }),
  want(ts('UsedInArray', 'const a = [safediv(1n, this.c)];', 'c'), callSentence('safediv')),
  want(ts('UsedInSuper', 'this.c = c;', 'c', { ...FED, sup: 'abs(c)' }), callSentence('abs')),
  want(ts('ReturnedByHelper', 'const h = this.half();', 'c', { members: '  private half(): bigint { return safediv(this.c, 2n); }' }), callSentence('safediv')),
  want(ts('Conversion', "const b = toByteString('00');", 'c'), callSentence('toByteString')),
  want(ts('StateScript', 'const s = this.getStateScript();', 'c'), callSentence('getStateScript')),
  want(sol('SolUsed', 'int h = safediv(1, _k);'), callSentence('safediv')),
  want(java('JavaUsed', 'Bigint h = safediv(Bigint.ONE, k);'), callSentence('safediv')),
  want(java('JavaMethodSpelling', 'Bigint h = k.abs();'), callSentence('abs')),
  want(zig('ZigUsed', 'const h = runar.safediv(1, k); _ = h; return .{ .k = k };'), callSentence('safediv')),
  want(ts('Safediv', 'safediv(1n, c); this.c = c;', 'c', FED), callSentence('safediv')),
  want(ts('Safemod', 'if (1n > 0n) { safemod(1n, this.c); }', 'c'), callSentence('safemod')),
  want(ts('NegatedCheck', '!within(this.c, 0n, 5n);', 'c'), callSentence('within')),
  want(ts('SafedivCompared', 'safediv(1n, this.c) > 0n;', 'c'), callSentence('safediv')),
  want(
    ts('SafedivInHelper', 'this.check();', 'c', { members: '  private check(): void { safediv(1n, this.c); }' }),
    callSentence('safediv'),
  ),
  want(sol('SolSafediv', 'safediv(1, _k);'), callSentence('safediv')),
  want(py('PySafediv', 'safediv(1, k)'), callSentence('safediv')),
  want(rb('RbSafediv', 'safediv(1, k)'), callSentence('safediv')),
  want(java('JavaSafediv', 'safediv(Bigint.ONE, k);'), callSentence('safediv')),
  want(zig('ZigSafediv', '_ = runar.safediv(1, k); return .{ .k = k };'), callSentence('safediv')),
  want(zig('ZigSafedivBare', 'runar.safediv(1, k); return .{ .k = k };'), callSentence('safediv')),
  {
    id: 'Asm',
    ext: 'ts',
    want: callSentence('asm'),
    source: `import { UnsafeSmartContract, asm, assert } from 'runar-lang';
class Asm extends UnsafeSmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; asm({ body: '69', in_arity: 0, out_arity: 0 }); }
  public m(x: bigint) { assert(x === this.k); }
}
`,
  },
];

const REVIEW_ROWS: Row[] = [
  // The Zig AST keeps a loop's start and bound as integers, so that tier names
  // the header instead of the write.
  want(ts('LoopBoundWritesArgument', 'for (let i = 0n; i < c--; i++) { let t = i; } this.c = c;', 'c', FED), LOOP_BOUND),
  want(ts('LoopBoundWritesProperty', 'for (let i = 0n; i < this.c++; i++) { let t = i; }', 'c'), LOOP_BOUND),
  want(ts('LoopStartWritesProperty', 'for (let i = this.c++; i < 2n; i++) { let t = i; }', 'c'), ctorSentence('c'), { zig: LOOP_START }),
  // A method named without calling it (F-0717 refuses the statement first).
  want(rb('RbBareHelper', 'setup\n  end\n\n  def setup\n    @c = 5'), 'expression value has no effect; assert it or remove it'),
  want(ts('BareHelper', 'setup;', 'c', { members: '  private setup(): void { this.c = 5n; }' }), 'expression value has no effect; assert it or remove it'),
  // The local `c` hides the property only after its declaration.
  sol('SolWriteBeforeLocal', 'c = 5; int c = 1; c = 2;'),
  sol('SolThisAfterLocal', 'int c = 1; this.c = 2;'),
  // Two constructors: one of them, with everything it assigns, was dropped.
  want(ts('TwoConstructors', 'this.c = c; } constructor(c: bigint) { super(c); this.c = c;', 'c', FED), DUPLICATE, {
    rust: 'DuplicateConstructor', // from its TypeScript parser library
  }),
  want(sol('SolTwoConstructors', '} constructor(int _k) { k = _k;'), DUPLICATE),
  want(py('PyTwoConstructors', 'pass\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k'), DUPLICATE),
  want(rb('RbTwoConstructors', 'end\n\n  def initialize(k)\n    super(k)\n    @k = k'), DUPLICATE),
  want(java('JavaTwoConstructors', '} JavaTwoConstructors(Bigint k) { super(k); this.k = k;'), 'JavaTwoConstructors has more than one constructor'),
  ...['pub fn', 'fn'].map((kw, i) =>
    want(
      zig(`ZigTwoConstructors${i}`, `return .{ .k = k }; } pub fn init(k: i64) ZigTwoConstructors${i} { return .{ .k = k };`, 'c', kw),
      DUPLICATE,
    ),
  ),
  // Outputs added in a constructor, directly or in a method it calls.
  want(ts('AddOutput', 'this.addOutput(1000n, 1n);', 'c'), outputSentence('addOutput')),
  want(ts('AddOutputInIf', 'if (1n > 0n) { this.addOutput(1000n, 1n); }', 'c'), outputSentence('addOutput')),
  want(ts('AddRawOutput', "this.addRawOutput(1000n, '6a');", 'c'), outputSentence('addRawOutput')),
  want(ts('AddDataOutput', "this.addDataOutput(0n, '6a');", 'c'), outputSentence('addDataOutput')),
  want(
    ts('AddOutputInHelper', 'this.out();', 'c', { members: "  private out(): void { this.addDataOutput(0n, '6a'); }" }),
    outputSentence('addDataOutput'),
  ),
  want(sol('SolAddOutput', 'this.addDataOutput(0, 0x6a);'), outputSentence('addDataOutput')),
  want(py('PyAddOutput', "self.add_data_output(0, '6a')"), outputSentence('addDataOutput')),
  want(rb('RbAddOutput', "self.add_data_output(0, '6a')"), outputSentence('addDataOutput')),
  want(java('JavaAddOutput', 'this.addDataOutput(Bigint.ZERO, ByteString.fromHex("6a"));'), outputSentence('addDataOutput')),
];

/** An exported `Init()` without parameters looks like the `init()` hook, so it is refused rather than guessed at. */
const EXPORTED_INIT_ROWS: Row[] = [
  {
    id: 'GoInit1',
    ext: 'go',
    source: `package contract

import "github.com/icellan/runar/packages/runar-go"

type GoInit1 struct {
	runar.SmartContract
	C runar.Int \`runar:"readonly"\`
	K runar.Int \`runar:"readonly"\`
}

func (c *GoInit1) Init() {
	c.C = 5
	c.C = 7
}

func (c *GoInit1) M(x runar.Int, y runar.Int) {
	runar.Assert(x == c.C)
	runar.Assert(y == c.K)
}
`,
    want: 'exported Init() is not the property-initializer hook',
  },
];

const REFUSED = [...TS_ROWS, ...SURFACE_ROWS, ...INIT_ROWS, ...REVIEW_ROWS, ...ASSERT_ROWS, ...CALL_ROWS, ...EXPORTED_INIT_ROWS];

// ---------------------------------------------------------------------------
// Controls: the honoured forms, with the value in the script
// ---------------------------------------------------------------------------

const tsControl = (id: string, ctor: string, extra = ''): { id: string; ext: string; source: string } => ({
  id,
  ext: 'ts',
  source: `import { SmartContract, assert } from 'runar-lang';
class ${id} extends SmartContract {
  readonly c: bigint = 7n;
  readonly k: bigint;
  constructor(${ctor} }
${extra}  public m(x: bigint, y: bigint) { assert(x === this.c); assert(y === this.k); }
}
`,
});

/** `c` baked as 7, `k` a placeholder. */
const BAKED = '7c579d009c';
/** Both placeholders: the constructor argument wins over the initializer. */
const OVERRIDDEN = '7c009d009c';

const CONTROLS: Array<{ id: string; ext: string; source: string; hex: string }> = [
  { ...tsControl('Plain', 'k: bigint) { super(k); this.k = k;'), hex: BAKED },
  { ...tsControl('Override', 'c: bigint, k: bigint) { super(c, k); this.c = c; this.k = k;'), hex: OVERRIDDEN },
  {
    ...tsControl(
      'Locals',
      'k: bigint) { super(k); let t = 1n; t = k / 2n; if (k > 1n) { let k = 3n; k = 4n + t; } this.check(k); this.k = k;',
      '  private check(v: bigint): void { let w = v; w = w + 1n; }\n',
    ),
    hex: BAKED,
  },
  // The parameter `_k` is named like the property once its underscore is gone,
  // and Solidity writes the property bare.
  // The last one writes a local that hides the property `c`.
  ...['k = _k;', 'k = _k; int c = 1; c = 2; c++;'].map((ctor, i) => ({
    id: `SolPlain${i}`,
    ext: 'sol',
    source: `pragma runar ^0.1.0;

contract SolPlain${i} is SmartContract {
    int immutable c = 7;
    int immutable k;

    constructor(int _k) { ${ctor} }

    function m(int x, int y) public {
        require(x == c);
        require(y == k);
    }
}
`,
    hex: BAKED,
  })),
  ...['pub fn', 'fn'].flatMap((kw, i) =>
    [
      { id: `ZigDefault${i}`, params: 'k: i64', ret: '.k = k', hex: BAKED },
      { id: `ZigOverride${i}`, params: 'c: i64, k: i64', ret: '.c = c, .k = k', hex: OVERRIDDEN },
    ].map(({ id, params, ret, hex }) => ({
      id,
      ext: 'zig',
      source: `const runar = @import("runar");

pub const ${id} = struct {
    pub const Contract = runar.SmartContract;

    c: i64 = 7,
    k: i64 = 0,

    ${kw} init(${params}) ${id} {
        return .{ ${ret} };
    }

    pub fn m(self: *const ${id}, x: i64, y: i64) void {
        runar.assert(x == self.c);
        runar.assert(y == self.k);
    }
};
`,
      hex,
    })),
  ),
  // `init` sets the property defaults; an exported `Init` is refused (EXPORTED_INIT_ROWS).
  {
    id: 'GoInit0',
    ext: 'go',
    source: `package contract

import "github.com/icellan/runar/packages/runar-go"

type GoInit0 struct {
	runar.SmartContract
	C runar.Int \`runar:"readonly"\`
	K runar.Int \`runar:"readonly"\`
}

func (c *GoInit0) init() {
	c.C = 5
	c.C = 7
}

func (c *GoInit0) M(x runar.Int, y runar.Int) {
	runar.Assert(x == c.C)
	runar.Assert(y == c.K)
}
`,
    hex: BAKED,
  },
  // Only a parameterless `init` is the hook (F-0093). With a parameter, `Init`
  // is an ordinary public method, and the assert in it is compiled, not refused.
  {
    id: 'GoInitMethod',
    ext: 'go',
    source: `package contract

import "github.com/icellan/runar/packages/runar-go"

type GoInitMethod struct {
	runar.SmartContract
	K runar.Int \`runar:"readonly"\`
}

func (c *GoInitMethod) M(x runar.Int) {
	runar.Assert(x == c.K)
}

func (c *GoInitMethod) Init(x runar.Int) {
	runar.Assert(x == 5)
}
`,
    hex: '76009c6375009c67519d559c68',
  },
  // `init` is an ordinary function on .runar.move.
  {
    id: 'MovePublicInit',
    ext: 'move',
    source: `module MovePublicInit {
    struct MovePublicInit { k: bigint }

    public fun m(contract: &MovePublicInit, x: bigint) { assert!(x == contract.k, 0); }

    public fun init(contract: &MovePublicInit, x: bigint) { assert!(x == 5, 0); }
}
`,
    hex: '76009c6375009c67519d559c68',
  },
  {
    id: 'MovePrivateInit',
    ext: 'move',
    source: `module MovePrivateInit {
    struct MovePrivateInit { k: bigint }

    fun init(contract: &MovePrivateInit, x: bigint) { assert!(x == contract.k, 0); }

    public fun m(contract: &MovePrivateInit, x: bigint) { init(contract, x); assert!(x > 5, 0); }
}
`,
    hex: '76009d55a0',
  },
  ...['fn', 'pub fn'].map((kw, i) => ({
    id: `RsInit${i}`,
    ext: 'rs',
    source: `use runar::prelude::*;

#[runar::contract]
pub struct RsInit${i} {
    #[readonly]
    pub c: Bigint,
    #[readonly]
    pub k: Bigint,
}

impl RsInit${i} {
    ${kw} init(&mut self) {
        self.c = 7;
    }

    pub fn m(&self, x: Bigint, y: Bigint) {
        assert!(x == self.c);
        assert!(y == self.k);
    }
}
`,
    hex: BAKED,
  })),
];

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'ctor-write-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(row: { id: string; ext: string; source: string }): string {
  const path = join(dir, `${row.id}.runar.${row.ext}`);
  writeFileSync(path, row.source);
  return path;
}

describe('a constructor or init() write that would be ignored is refused in every tier', () => {
  it('CI has all seven tiers', () => {
    if (isCiEnv(process.env)) expect(TIERS.map((t) => t.id).sort()).toEqual(['go', 'java', 'python', 'ruby', 'rust', 'ts', 'zig']);
    expect(TIERS.length).toBeGreaterThan(0);
  });

  for (const tier of TIERS) {
    describe(tier.id, () => {
      for (const row of REFUSED) {
        it(`refuses ${row.id}.runar.${row.ext}`, () => {
          const { verdict, diag } = judge(tier, write(row));
          expect(verdict).toBe('rejected');
          expect(flat(diag)).toContain(row.tierWant?.[tier.id] ?? row.want);
        }, tier.timeoutMs);
      }
      for (const c of CONTROLS) {
        it(`compiles ${c.id}.runar.${c.ext}`, () => {
          expect(compileHex(tier, write(c))).toBe(c.hex);
        }, tier.timeoutMs);
      }
    });
  }
});
