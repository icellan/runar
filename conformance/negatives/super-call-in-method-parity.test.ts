import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge } from './tier-harness.js';

/**
 * `super(...)` is only valid in a constructor.
 *
 * In a method it used to compile: the arguments were evaluated and dropped. The
 * IR loaders refuse it (ir/I14-super-outside-constructor.ir.json), so a compiler
 * could not reload the IR it had emitted for such a source. In an `else`
 * branch below, all seven tiers stopped with "internal codegen error: conditional
 * needs 1 placeholder push(es)", which names no mistake in the source.
 *
 * What this proves: on all nine surfaces every tier refuses the call with one
 * sentence that names the method, in every position listed here; a guarded call
 * (`&&`, `? :`) gets F-0717's sentence instead. The same contract
 * without the call, whose constructor has the `super(...)` of its surface, compiles
 * to one script in the seven tiers.
 *
 * What it does NOT prove: anything about spellings that a parser refuses with its
 * own words, such as `super<T>(x)` or `super.go(x)`, or about `super` used as a
 * value (`super[0n]`), which some tiers refuse in stack lowering.
 *
 * The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
 * (CI pins Zig 0.16.0).
 */

const TIERS = buildSourceTiers();
const all = <T>(v: T) => Object.fromEntries(TIERS.map((t) => [t.id, v]));
const flat = (s: string) => s.replace(/\s+/g, ' ');

const sentence = (method: string) =>
  `super() is only valid in a constructor; method '${method}' calls it. In a method its arguments ` +
  'would be evaluated and dropped. Remove the call';

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'super-call-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

const write = (ext: string, text: string) => {
  const file = join(mkdtempSync(join(dir, `c${n++}-`)), `P.runar.${ext}`);
  writeFileSync(file, text);
  return file;
};

const GUARDED = "a call guarded by '&&', '||' or '? :' is not a statement; use an if statement";

const refused = (ext: string, text: string, want = sentence('go')) => {
  const file = write(ext, text);
  const verdicts = Object.fromEntries(TIERS.map((t) => {
    const r = judge(t, file);
    if (r.verdict !== 'rejected') return [t.id, 'ACCEPTED'];
    return [t.id, flat(r.diag).includes(want) ? 'refused' : `other diagnostic: ${r.diag.slice(-300)}`];
  }));
  expect(verdicts).toEqual(all('refused'));
};

const ts = (go: string, helper = '') => `import { SmartContract, assert } from 'runar-lang';
class P extends SmartContract {
  readonly h: bigint;
  constructor(h: bigint) { super(h); this.h = h; }
  ${helper}
  public go(x: bigint) { ${go} assert(x === this.h); }
}
`;

const POSITIONS: { name: string; go: string; helper?: string; method?: string; want?: string }[] = [
  { name: 'a statement', go: 'super(x);' },
  { name: 'no arguments', go: 'super();' },
  { name: 'the then branch', go: 'if (x > 1n) { super(x); }' },
  { name: 'the else branch', go: 'if (x > 1n) { assert(x > 2n); } else { super(x, x); }' },
  { name: 'a loop body', go: 'for (let i = 0n; i < 2n; i++) { super(x); }' },
  { name: 'a ternary', go: 'x > 1n ? super(x) : super(x);', want: GUARDED },
  { name: 'the right side of &&', go: 'x > 1n && super(x);', want: GUARDED },
  { name: 'an unused value', go: 'const q = super(x);' },
  { name: 'an argument', go: 'assert(super(x));' },
  { name: 'an array element', go: 'const q = [super(x)];' },
  { name: 'a helper', go: 'this.chk(x);', helper: 'private chk(n: bigint) { super(n); assert(n > 1n); }', method: 'chk' },
  { name: 'a helper whose return type is inferred', go: 'assert(this.chk(x) > 1n);', helper: 'private chk(n: bigint) { super(n); return n; }', method: 'chk' },
  { name: 'after a call to a helper whose return type is inferred', go: 'assert(this.chk(x) > 1n); super(x);', helper: 'private chk(n: bigint) { return n; }' },
  { name: 'a helper that is not called', go: '', helper: 'private chk(n: bigint) { super(n); assert(n > 1n); }', method: 'chk' },
];

/** One contract per surface; `body` is put at the start of its method `go`. */
const SURFACES: { ext: string; call: string; otherwise: string; text: (body: string) => string }[] = [
  { ext: 'ts', call: 'super(x);', otherwise: 'if (x > 1n) { assert(x > 2n); } else { super(x); }', text: (b) => ts(b) },
  {
    ext: 'sol',
    call: 'super(x);',
    otherwise: 'if (x > 1) { require(x > 2); } else { super(x); }',
    text: (b) => `pragma runar ^0.1.0;
contract P is SmartContract {
    int immutable h;
    constructor(int _h) { h = _h; }
    function go(int x) public {
        ${b}
        require(x == h);
    }
}
`,
  },
  {
    ext: 'move',
    call: 'super(x);',
    otherwise: 'if (x > 1) { assert!(x > 2, 0); } else { super(x); };',
    text: (b) => `module P {
    struct P { h: bigint, }
    public fun go(contract: &P, x: bigint) {
        ${b}
        assert!(x == contract.h, 0);
    }
}
`,
  },
  {
    ext: 'go',
    call: 'super(x)',
    otherwise: 'if x > 1 {\n\t\trunar.Assert(x > 2)\n\t} else {\n\t\tsuper(x)\n\t}',
    text: (b) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.SmartContract
	H runar.Bigint \`runar:"readonly"\`
}

func (c *P) Go(x runar.Bigint) {
	${b}
	runar.Assert(x == c.H)
}
`,
  },
  {
    ext: 'rs',
    call: 'super(x);',
    otherwise: 'if x > 1 { assert!(x > 2); } else { super(x); }',
    text: (b) => `use runar::prelude::*;
#[runar::contract]
pub struct P {
    #[readonly]
    pub h: Bigint,
}

impl P {
    pub fn go(&self, x: Bigint) {
        ${b}
        assert!(x == self.h);
    }
}
`,
  },
  {
    ext: 'py',
    call: 'super().__init__(x)',
    otherwise: 'if x > 1:\n            assert_(x > 2)\n        else:\n            super().__init__(x)',
    text: (b) => `from runar import SmartContract, Bigint, public, assert_


class P(SmartContract):
    h: Bigint

    def __init__(self, h: Bigint):
        super().__init__(h)
        self.h = h

    @public
    def go(self, x: Bigint):
        ${b || 'pass'}
        assert_(x == self.h)
`,
  },
  {
    ext: 'zig',
    call: 'super(x);',
    otherwise: 'if (x > 1) { runar.assert(x > 2); } else { super(x); }',
    text: (b) => `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.SmartContract;

    h: i64,

    pub fn init(h: i64) P {
        return .{ .h = h };
    }

    pub fn go(self: *const P, x: i64) void {
        ${b}
        runar.assert(x == self.h);
    }
};
`,
  },
  {
    ext: 'rb',
    call: 'super(x)',
    otherwise: 'if x > 1\n      assert x > 2\n    else\n      super(x)\n    end',
    text: (b) => `require 'runar'

class P < Runar::SmartContract
  prop :h, Bigint

  def initialize(h)
    super(h)
    @h = h
  end

  runar_public x: Bigint
  def go(x)
    ${b}
    assert x == @h
  end
end
`,
  },
  {
    ext: 'java',
    call: 'super(x);',
    otherwise: 'if (x.gt(Bigint.of(1))) { assertThat(x.gt(Bigint.of(2))); } else { super(x); }',
    text: (b) => `package runar.examples;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.assertThat;

class P extends SmartContract {
    @Readonly Bigint h;

    P(Bigint h) {
        super(h);
        this.h = h;
    }

    @Public
    void go(Bigint x) {
        ${b}
        assertThat(x.eq(this.h));
    }
}
`,
  },
];

describe('super(...) in a method (seven tiers)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of POSITIONS) {
    it(`refused: ${c.name}`, () => refused('ts', ts(c.go, c.helper), c.want ?? sentence(c.method ?? 'go')), 900_000);
  }

  it('refused: a stateful method', () => {
    refused('ts', `import { StatefulSmartContract, assert } from 'runar-lang';
class P extends StatefulSmartContract {
  readonly h: bigint;
  c: bigint;
  constructor(h: bigint, c: bigint) { super(h, c); this.h = h; this.c = c; }
  public go(x: bigint) { super(x); this.c = this.c + x; assert(x > this.h); }
}
`);
  }, 900_000);

  for (const s of SURFACES) {
    it(`refused: .runar.${s.ext}`, () => refused(s.ext, s.text(s.call)), 900_000);
    it(`refused: .runar.${s.ext}, the else branch`, () => refused(s.ext, s.text(s.otherwise)), 900_000);
    it(`compiles without the call: .runar.${s.ext}`, () => {
      const file = write(s.ext, s.text(''));
      const hex = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, file)]));
      expect(hex).toEqual(all('009c'));
    }, 900_000);
  }
});
