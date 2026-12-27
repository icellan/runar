import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge } from './tier-harness.js';

/**
 * A method cannot be named `super`.
 *
 * A bare `super(...)` call is the base-constructor call in every ANF lowerer. A
 * private helper of that name was therefore never run:
 *
 *     private super(n: bigint) { assert(n > 5n); }
 *     public go(x: bigint) { super(x); assert(x === this.h); }
 *
 * compiled in all seven tiers without the `n > 5n` check. The constructor's own
 * `super(...)` was also taken for a call to that method, so the refusal of an
 * assert in a constructor named the wrong mistake.
 *
 * What this proves: every tier refuses the declaration, in either visibility and
 * however the method is called, on all nine surfaces; with one sentence, which
 * also shows that the constructor walk no longer enters the method, except where
 * a row says `ownWords`.
 *
 * What it does NOT prove: `super(...)` in a method of a contract that declares no
 * method `super` still compiles to nothing. It drops no check.
 *
 * The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
 * (CI pins Zig 0.16.0).
 */

const TIERS = buildSourceTiers();
const all = <T>(v: T) => Object.fromEntries(TIERS.map((t) => [t.id, v]));
const flat = (s: string) => s.replace(/\s+/g, ' ');

const SENTENCE =
  "a method cannot be named 'super': a bare super(...) call means the base constructor and would never run " +
  'the method, so the checks in it would be dropped. Rename the method';

/** The Rust tier's TypeScript parser says it in its own words. */
const NOT_AN_IDENTIFIER =
  'a class member name must be an identifier: quoted, numeric and computed member names are not supported';
const RUST_NOT_AN_IDENTIFIER = 'Method must have an identifier name';

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'method-super-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

const ts = (helper: string, call: string) => `import { SmartContract, assert, abs } from 'runar-lang';
class P extends SmartContract {
  readonly h: bigint;
  constructor(h: bigint) { super(h); this.h = h; }
  ${helper}
  public go(x: bigint) {
    ${call}
    assert(x === this.h);
  }
}
`;

/**
 * `ownWords`: some tiers refuse the source earlier, with another sentence. Six
 * tiers read the `.runar.zig` constructor's `super` as a call to the method, the
 * Rust tier's Ruby parser and most Java parsers take the name for a keyword.
 * `sentence`: the one expected instead of SENTENCE.
 */
const CASES: { name: string; ext: string; ownWords?: boolean; sentence?: string; text: string }[] = [
  { name: 'private, called bare', ext: 'ts', text: ts('private super(n: bigint) { assert(n > 5n); }', 'super(x);') },
  { name: 'private, called through this', ext: 'ts', text: ts('private super(n: bigint) { assert(n > 5n); }', 'this.super(x);') },
  { name: 'private, not called', ext: 'ts', text: ts('private super(n: bigint) { assert(n > 5n); }', '') },
  { name: 'private, without an assert', ext: 'ts', text: ts('private super(n: bigint): bigint { return n + 1n; }', 'assert(this.super(x) > 5n);') },
  { name: 'private with a built-in, called bare', ext: 'ts', text: ts('private super(n: bigint): bigint { return abs(n); }', 'super(x);') },
  { name: 'private with a built-in, called through this', ext: 'ts', text: ts('private super(n: bigint): bigint { return abs(n); }', 'assert(this.super(x) > 5n);') },
  { name: 'public', ext: 'ts', text: ts('public super(n: bigint) { assert(n > 5n); }', '') },
  // A method name must be an identifier. The TS tier took the other spellings
  // under their source text, quotes included, and dropped the assert.
  ...["'super'", '"super"', "['super']", '[`super`]'].map((name) => ({
    name: `private ${name}, called bare`,
    ext: 'ts',
    sentence: NOT_AN_IDENTIFIER,
    text: ts(`private ${name}(n: bigint) { assert(n > 5n); }`, 'super(x);'),
  })),
  // It became a spending path of its own in the TS tier.
  { name: "public 'super'", ext: 'ts', sentence: NOT_AN_IDENTIFIER, text: ts("public 'super'(n: bigint) { assert(n > 5n); }", '') },
  {
    name: 'private helper',
    ext: 'sol',
    text: `pragma runar ^0.1.0;
contract P is SmartContract {
    int immutable h;
    constructor(int _h) { h = _h; }
    function super(int n) private { require(n > 5); }
    function go(int x) public {
        super(x);
        require(x == h);
    }
}
`,
  },
  {
    name: 'private helper',
    ext: 'move',
    text: `module P {
    resource struct P { h: bigint, }
    fun super(n: bigint) { assert!(n > 5, 0); }
    public fun go(contract: &P, x: bigint) {
        super(x);
        assert!(x == contract.h, 0);
    }
}
`,
  },
  ...['super', 'Super'].map((name) => ({
    name: `method ${name}`,
    ext: 'go',
    text: `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.SmartContract
	H runar.Bigint \`runar:"readonly"\`
}

func (c *P) ${name}(n runar.Bigint) {
	runar.Assert(n > 5)
}

func (c *P) Go(x runar.Bigint) {
	c.${name}(x)
	runar.Assert(x == c.H)
}
`,
  })),
  {
    name: 'method super with a built-in',
    ext: 'go',
    text: `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.SmartContract
	H runar.Bigint \`runar:"readonly"\`
}

func (c *P) super(n runar.Bigint) runar.Bigint {
	return runar.Abs(n)
}

func (c *P) Go(x runar.Bigint) {
	runar.Assert(c.super(x) == c.H)
}
`,
  },
  {
    name: 'private helper',
    ext: 'py',
    text: `from runar import SmartContract, Bigint, public, assert_


class P(SmartContract):
    h: Bigint

    def __init__(self, h: Bigint):
        super().__init__(h)
        self.h = h

    def _super(self, n: Bigint):
        assert_(n > 5)

    @public
    def go(self, x: Bigint):
        self._super(x)
        assert_(x == self.h)
`,
  },
  {
    name: 'private helper',
    ext: 'zig',
    ownWords: true,
    text: `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.SmartContract;

    h: i64,

    pub fn init(h: i64) P {
        return .{ .h = h };
    }

    fn super(self: *const P, n: i64) void {
        runar.assert(n > 5);
    }

    pub fn go(self: *const P, x: i64) void {
        self.super(x);
        runar.assert(x == self.h);
    }
};
`,
  },
  {
    name: 'private helper',
    ext: 'rs',
    text: `use runar::prelude::*;
#[runar::contract]
pub struct P {
    #[readonly]
    pub h: Bigint,
}

impl P {
    fn super(&self, n: Bigint) {
        assert!(n > 5);
    }

    pub fn go(&self, x: Bigint) {
        self.super(x);
        assert!(x == self.h);
    }
}
`,
  },
  {
    name: 'private helper',
    ext: 'rb',
    ownWords: true,
    text: `require 'runar'

class P < Runar::SmartContract
  prop :h, Bigint

  def initialize(h)
    super(h)
    @h = h
  end

  runar_public x: Bigint
  def go(x)
    super(x)
    assert x == @h
  end

  private

  params n: Bigint
  def super(n)
    assert n > 5
  end
end
`,
  },
  {
    name: 'private helper',
    ext: 'java',
    ownWords: true,
    text: `package runar.examples;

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

    private void super(Bigint n) {
        assertThat(n.gt(Bigint.of(5)));
    }

    @Public
    void go(Bigint x) {
        this.super(x);
        assertThat(x.eq(this.h));
    }
}
`,
  },
];

describe("a method named 'super' (seven tiers)", () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of CASES) {
    it(`refused: .runar.${c.ext} ${c.name}`, () => {
      const file = join(mkdtempSync(join(dir, `c${n++}-`)), `P.runar.${c.ext}`);
      writeFileSync(file, c.text);
      const verdicts = Object.fromEntries(TIERS.map((t) => {
        const r = judge(t, file);
        if (r.verdict !== 'rejected') return [t.id, 'ACCEPTED'];
        const sentence = c.sentence === NOT_AN_IDENTIFIER && t.id === 'rust' ? RUST_NOT_AN_IDENTIFIER : c.sentence ?? SENTENCE;
        return [t.id, c.ownWords || flat(r.diag).includes(sentence) ? 'refused' : `other diagnostic: ${r.diag.slice(-300)}`];
      }));
      expect(verdicts).toEqual(all('refused'));
    }, 900_000);
  }
});
