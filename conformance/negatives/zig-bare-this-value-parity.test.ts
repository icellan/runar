import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// A bare `this` used as a value. Six tiers type it `<this>`, which nothing
// accepts. The Zig type checker typed it unknown, which everything accepts:
// `this.count = this;` compiled to the script of `this.count = 0n;`, and
// `this.bump(this)` compiled too.
//
// What this proves: all seven tiers refuse the value on all nine surfaces,
// naming `<this>`, and the control beside each surface compiles to one script
// in all seven. The ACCEPTED rows pin the uses every tier compiles.
// What it does NOT prove: anything about a bare `self`, or about the other
// reference-like words (`super`, a builtin name, `SigHash`).
//
// The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
// (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'bare-this-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function put(ext: string, text: string): string {
  const p = join(mkdtempSync(join(dir, `c${n++}-`)), `P.runar.${ext}`);
  writeFileSync(p, text);
  return p;
}
const all = <T>(v: T) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

function expectRefused(file: string, want = '<this>'): void {
  const verdicts = Object.fromEntries(TIERS.map((t) => {
    const r = judge(t, file);
    if (r.verdict !== 'rejected') return [t.id, 'ACCEPTED'];
    return [t.id, r.diag.includes(want) ? 'refused' : `refused without ${want}: ${r.diag.slice(-300)}`];
  }));
  expect(verdicts).toEqual(all('refused'));
}

function expectOneScript(file: string): void {
  const hexes = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, file)]));
  expect(hexes).toEqual(all(hexes['ts']!));
}

const ts = (body: string, helpers = '') => `import { StatefulSmartContract, assert, abs, sha256, checkMultiSig } from 'runar-lang';

class P extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  private bump(v: bigint): bigint {
    return v + 1n;
  }
${helpers}
  public go(x: bigint) {
    ${body}
    assert(x === 1n);
  }
}
`;

/** Shapes on .runar.ts: statement, and a private helper where one is needed. */
const REFUSED: [string, string, string?][] = [
  ['property write', 'this.count = this;'],
  ['parenthesised', 'this.count = (this);'],
  ['cast', 'this.count = this as bigint;'],
  ['typed local', 'const y: bigint = this;'],
  ['inferred local, then used', 'const y = this; this.count = y;'],
  ['reassigned from this', 'let y = 0n; y = this; this.count = y;'],
  ['this-typed local reassigned', 'let y = this; y = 1n;'],
  ['helper argument', 'this.count = this.bump(this);'],
  ['helper argument, result dropped', 'this.bump(this); this.count = 0n;'],
  ['abs argument', 'this.count = abs(this);'],
  ['sha256 argument', 'const d = sha256(this);'],
  ['addOutput value', 'this.addOutput(1000n, this);'],
  ['addOutput satoshis', 'this.addOutput(this, 1n);'],
  ['addRawOutput script', 'this.addRawOutput(1000n, this);'],
  ['addDataOutput script', 'this.addDataOutput(0n, this);'],
  ['checkMultiSig element', 'assert(checkMultiSig([this], [this]));'],
  ['left of +', 'this.count = this + 1n;'],
  ['right of +=', 'this.count += this;'],
  ['this === this', 'assert(this === this);'],
  ['this === bigint', 'assert(this === 0n);'],
  ['&&', 'assert(this && true);'],
  ['!', 'assert(!this);'],
  ['unary -', 'this.count = -this;'],
  ['assert condition', 'assert(this);'],
  ['if condition', 'if (this) { this.count = 1n; }'],
  ['ternary condition', 'this.count = this ? 1n : 2n;'],
  ['ternary arm', 'this.count = x > 0n ? this : 2n;'],
  ['array index', 'const a = [1n, 2n]; this.count = a[this];'],
  ['returned by a helper', 'this.count = this.me();', '  private me() { return this; }'],
  ['returned as bigint', 'this.count = this.me();', '  private me(): bigint { return this; }'],
];

/** Every tier compiles these, to one script. */
const ACCEPTED: [string, string, string?][] = [
  ['unused local', 'const y = this;'],
  ['unused array element', 'const a = [this];'],
  ['unused ternary of this and this', 'const y = x > 0n ? this : this;'],
  ['unused helper that returns this', 'this.me();', '  private me() { return this; }'],
  ['unused local of such a helper', 'const y = this.me();', '  private me() { return this; }'],
];

interface Surface {
  ext: string;
  /** The contract property `count`. */
  count: string;
  /** The private helper `bump`. */
  bump: string;
  end: string;
  wrap: (body: string) => string;
}

const SURFACES: Surface[] = [
  {
    ext: 'ts', count: 'this.count', bump: 'this.bump', end: ';',
    wrap: (b) => `import { StatefulSmartContract } from 'runar-lang';

class P extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  private bump(v: bigint): bigint {
    return v + 1n;
  }

  public go() {
    ${b}
  }
}
`,
  },
  {
    ext: 'sol', count: 'this.count', bump: 'this.bump', end: ';',
    wrap: (b) => `pragma runar ^0.1.0;

contract P is StatefulSmartContract {
    int count;

    constructor(int _count) {
        count = _count;
    }

    function bump(int v) private returns (int) {
        return v + 1;
    }

    function go() public {
        ${b}
    }
}
`,
  },
  {
    ext: 'move', count: 'contract.count', bump: 'contract.bump', end: ';',
    wrap: (b) => `module P {
    use runar::types::{Bigint};

    resource struct P {
        count: &mut Bigint,
    }

    fun bump(contract: &P, v: Bigint): Bigint {
        return v + 1;
    }

    public fun go(contract: &mut P) {
        ${b}
    }
}
`,
  },
  {
    ext: 'go', count: 'c.Count', bump: 'c.bump', end: '',
    wrap: (b) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.StatefulSmartContract
	Count runar.Bigint
}

func (c *P) bump(v runar.Bigint) runar.Bigint {
	return v + 1
}

func (c *P) Go() {
	${b}
}
`,
  },
  {
    ext: 'rs', count: 'self.count', bump: 'self.bump', end: ';',
    wrap: (b) => `use runar::prelude::*;

#[runar::stateful_contract]
pub struct P {
    pub count: Bigint,
}

impl P {
    fn bump(&self, v: Bigint) -> Bigint {
        v + 1
    }

    pub fn go(&mut self) {
        ${b}
    }
}
`,
  },
  {
    ext: 'py', count: 'self.count', bump: 'self.bump', end: '',
    wrap: (b) => `from runar import StatefulSmartContract, Bigint, public


class P(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    def bump(self, v: Bigint) -> Bigint:
        return v + 1

    @public
    def go(self):
        ${b}
`,
  },
  {
    ext: 'zig', count: 'self.count', bump: 'self.bump', end: ';',
    wrap: (b) => `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64,

    pub fn init(count: i64) P {
        return .{ .count = count };
    }

    fn bump(self: *P, v: i64) i64 {
        return v + 1;
    }

    pub fn go(self: *P) void {
        ${b}
    }
};
`,
  },
  {
    ext: 'rb', count: '@count', bump: 'bump', end: '',
    wrap: (b) => `require 'runar'

class P < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

  params v: Bigint
  def bump(v)
    return v + 1
  end

  runar_public
  def go
    ${b}
  end
end
`,
  },
  {
    ext: 'java', count: 'this.count', bump: 'this.bump', end: ';',
    wrap: (b) => `package runar.examples;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;

class P extends StatefulSmartContract {
    Bigint count;

    P(Bigint count) {
        super(count);
        this.count = count;
    }

    Bigint bump(Bigint v) {
        return v;
    }

    @Public
    void go() {
        ${b}
    }
}
`,
  },
];

/**
 * `this` is an ordinary name on these surfaces, and a parameter or local of
 * that name is still `<this>`. Zig compiled each of these to a script that
 * differs from the one for the same source with the name changed.
 */
interface Named {
  ext: string;
  /** Give the public method the parameter `name` of the integer type. */
  param: (source: string, name: string) => string;
  /** `name` bound to `x + 1`, then `use`. */
  local: (name: string, use: string) => string;
}

const NAMED: Named[] = [
  { ext: 'go', param: (s, n) => s.replace('Go()', `Go(${n} runar.Bigint)`), local: (n, u) => `${n} := x + 1\n\t${u}` },
  { ext: 'rs', param: (s, n) => s.replace('go(&mut self)', `go(&mut self, ${n}: Bigint)`), local: (n, u) => `let ${n}: Bigint = x + 1; ${u}` },
  { ext: 'py', param: (s, n) => s.replace('def go(self):', `def go(self, ${n}: Bigint):`), local: (n, u) => `${n}: Bigint = x + 1\n        ${u}` },
  { ext: 'zig', param: (s, n) => s.replace('go(self: *P)', `go(self: *P, ${n}: i64)`), local: (n, u) => `const ${n}: i64 = x + 1; ${u}` },
  { ext: 'move', param: (s, n) => s.replace('go(contract: &mut P)', `go(contract: &mut P, ${n}: Bigint)`), local: (n, u) => `let ${n}: Bigint = x + 1; ${u}` },
  { ext: 'rb', param: (s, n) => s.replace('runar_public\n  def go', `runar_public ${n}: Bigint\n  def go(${n})`), local: (n, u) => `${n} = x + 1\n    ${u}` },
];

describe('a bare `this` used as a value (seven tiers)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, body, helpers] of REFUSED) {
    it(`.runar.ts refuses: ${name}`, () => {
      expectRefused(put('ts', ts(body, helpers)));
    }, 900_000);
  }

  for (const [name, body, helpers] of ACCEPTED) {
    it(`.runar.ts accepts: ${name}`, () => {
      expectOneScript(put('ts', ts(body, helpers)));
    }, 900_000);
  }

  it('.runar.ts refuses: expression statement (F-0717)', () => {
    expectRefused(put('ts', ts('this;')), 'expression value has no effect; assert it or remove it');
  }, 900_000);

  for (const s of SURFACES) {
    it(`.runar.${s.ext} refuses a property write and a helper argument`, () => {
      expectRefused(put(s.ext, s.wrap(`${s.count} = this${s.end}`)));
      // The write keeps the method valid, so the argument is the only fault.
      expectRefused(put(s.ext, s.wrap(`${s.bump}(this)${s.end}\n        ${s.count} = 0${s.ext === 'ts' ? 'n' : ''}${s.end}`)));
      expectOneScript(put(s.ext, s.wrap(`${s.bump}(1${s.ext === 'ts' ? 'n' : ''})${s.end}\n        ${s.count} = 0${s.ext === 'ts' ? 'n' : ''}${s.end}`)));
    }, 900_000);
  }

  for (const named of NAMED) {
    const s = SURFACES.find((c) => c.ext === named.ext)!;
    const uses: [string, (name: string) => string][] = [
      ['written to a property', (v) => `${s.count} = ${v}${s.end}`],
      ['passed to a helper', (v) => `${s.bump}(${v})${s.end}\n        ${s.count} = 0${s.end}`],
    ];
    for (const [use, stmt] of uses) {
      // Python and Ruby statements are newline-separated at their own indent.
      const body = (v: string) => stmt(v).replace('\n        ', named.ext === 'rb' ? '\n    ' : '\n        ');

      it(`.runar.${s.ext} refuses a parameter named this, ${use}`, () => {
        expectOneScript(put(s.ext, named.param(s.wrap(body('that')), 'that')));
        expectRefused(put(s.ext, named.param(s.wrap(body('this')), 'this')));
      }, 900_000);

      it(`.runar.${s.ext} refuses a local named this, ${use}`, () => {
        const source = (v: string) => named.param(s.wrap(named.local(v, body(v))), 'x');
        expectOneScript(put(s.ext, source('that')));
        expectRefused(put(s.ext, source('this')));
      }, 900_000);
    }
  }

  it('.runar.sol refuses a parameter named this', () => {
    const s = SURFACES.find((c) => c.ext === 'sol')!;
    const source = (v: string) => s.wrap(`count = ${v};`).replace('go()', `go(int ${v})`);
    expectOneScript(put('sol', source('that')));
    expectRefused(put('sol', source('this')));
  }, 900_000);
});
