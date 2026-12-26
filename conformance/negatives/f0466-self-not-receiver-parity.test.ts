import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// F-0466 (CL-BUG-404) — `self` is the contract only where the surface says so:
// `self.` on .runar.zig, .runar.rs, .runar.py and .runar.move, and a Go receiver
// that is named `self`. Everywhere else it is an ordinary name.
//
// The defect, Zig-only but for one row: the Zig type checker and ANF lowering
// took any `self` for the contract. On .ts, .sol, .go and .java, `self.h(x)` ran
// the contract's method and `self.addOutput(...)` added its output, with `self`
// undeclared or a parameter, while a real parameter `self` was refused in
// arithmetic. The .rb parser turned `self.count = x` into `@count = x`. A bare
// `self` used as a value (`y = self`) compiled on every surface; the Rust tier
// also took it on .runar.move. The other tiers refuse all of these.
//
// What this proves, per tier: the refused rows are refused for the use of `self`
// (see REFUSAL); a parameter or local called `self` compiles to the bytes the
// other tiers emit; the receiver spellings and a renamed twin compile to
// one hex.
// What it does NOT prove: member reads (`self.pk`), which F-0252 gates.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0466-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(ext: string, text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, `P.runar.${ext}`);
  writeFileSync(path, text);
  return path;
}

/** One stateful contract per surface: `bump(a)` sets the count, `go` runs `body`. */
const SURFACES: Record<string, (body: string, param?: string) => string> = {
  ts: (body, param = 'x') => `import { StatefulSmartContract, assert } from 'runar-lang';
class P extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private bump(a: bigint): void { this.count = a; }
  public go(${param}: bigint): void { ${body} }
}
`,
  sol: (body, param = 'x') => `pragma runar ^0.1.0;
contract P is StatefulSmartContract {
    int count;
    constructor(int _count) { count = _count; }
    function bump(int a) private { this.count = a; }
    function go(int ${param}) public { ${body} }
}
`,
  java: (body, param = 'x') => `import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
class P extends StatefulSmartContract {
    BigInteger count;
    P(BigInteger count) { super(count); this.count = count; }
    void bump(BigInteger a) { this.count = a; }
    @Public
    void go(BigInteger ${param}) { ${body} }
}
`,
  go: (body, param = 'x') => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.StatefulSmartContract
	Count runar.Bigint
}

func (c *P) bump(a runar.Bigint) { c.Count = a }

func (RECV *P) Go(${param} runar.Bigint) { ${body} }
`,
  zig: (body) => `const runar = @import("runar");
pub const P = struct {
    pub const Contract = runar.StatefulSmartContract;
    count: i64 = 0,
    pub fn init(count: i64) P { return .{ .count = count }; }
    fn bump(self: *P, a: i64) void { self.count = a; }
    pub fn go(self: *P, x: i64) void { ${body} }
};
`,
  rs: (body) => `use runar::prelude::*;

#[runar::stateful_contract]
pub struct P {
    pub count: Bigint,
}

impl P {
    fn bump(&mut self, a: Bigint) { self.count = a; }
    pub fn go(&mut self, x: Bigint) { ${body} }
}
`,
  py: (body) => `from runar import StatefulSmartContract, Bigint, public

class P(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    def _bump(self, a: Bigint):
        self.count = a

    @public
    def go(self, x: Bigint):
        ${body.split('\n').join('\n        ')}
`,
  move: (body) => `module P {
    use runar::types::{Int};
    resource struct P { count: &mut bigint, }
    fun bump(contract: &mut P, a: bigint) { contract.count = a; }
    public fun go(contract: &mut P, x: bigint) { ${body} }
}
`,
  rb: (body) => `require 'runar'

class P < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public x: Bigint
  def go(x)
    ${body.split('\n').join('\n    ')}
  end

  private

  params a: Bigint
  def bump(a)
    @count = a
  end
end
`,
};

const src = (ext: string, body: string, param?: string, recv = 'c') =>
  SURFACES[ext]!(body, param).replace('RECV', recv);

/** [surface, body, parameter name, Go receiver name] */
type Row = [string, string, string?, string?];

const REFUSED: Row[] = [
  ['ts', 'self.bump(x);'],
  ['ts', 'self.bump(self);', 'self'],
  ['ts', 'self.addOutput(1000n, x);'],
  ['ts', 'self.addOutput(1000n, 5n);', 'self'],
  ['ts', 'const self: bigint = 1n; self.bump(x);'],
  ['ts', 'const y = self; this.count = x;'],
  ['sol', 'self.bump(x);'],
  ['sol', 'self.bump(1);', 'self'],
  ['java', 'self.bump(x);'],
  ['go', 'self.bump(x)'],
  ['go', 'y := self; self.Count = x', 'x', 'self'],
  ['rb', 'self.count = x'],
  ['rb', 'self.count += x'],
  ['rb', 'self.count\n@count = x'],
  ['rb', 'self.bump(x)'],
  ['rb', 'self.add_output(1000, x)'],
  ['py', 'y = self\nself.count = x'],
  ['move', 'let y = self; contract.count = x;'],
  ['zig', 'const y = self; self.count = x;'],
  ['rs', 'let y = self; self.count = x;'],
];

/** A binding named `self` and the same program with another name. */
const ORDINARY: [Row, Row][] = [
  [['ts', 'this.count = self + 1n;', 'self'], ['ts', 'this.count = q + 1n;', 'q']],
  [['ts', 'assert(self === 7n); this.count = 1n;', 'self'], ['ts', 'assert(q === 7n); this.count = 1n;', 'q']],
  [['ts', 'const self: bigint = x + 1n; this.count = self;'], ['ts', 'const q: bigint = x + 1n; this.count = q;']],
  [['ts', 'let self: bigint = x; self++; this.bump(self);'], ['ts', 'let q: bigint = x; q++; this.bump(q);']],
  [['sol', 'this.count = self + 1;', 'self'], ['sol', 'this.count = q + 1;', 'q']],
  [['java', 'this.count = self.plus(BigInteger.ONE);', 'self'], ['java', 'this.count = q.plus(BigInteger.ONE);', 'q']],
  [['go', 'c.Count = self + 1', 'self'], ['go', 'c.Count = q + 1', 'q']],
];

/** A receiver spelled `self` and the surface's other spelling (or a plain write). */
const RECEIVER: [Row, Row][] = [
  [['go', 'self.bump(x)', 'x', 'self'], ['go', 'c.bump(x)']],
  [['zig', 'self.bump(x);'], ['zig', 'self.count = x;']],
  [['rs', 'self.bump(x);'], ['rs', 'self.count = x;']],
  [['py', 'self._bump(x)'], ['py', 'self.count = x']],
  [['move', 'self.bump(x);'], ['move', 'contract.bump(x);']],
  [['zig', 'self.addOutput(1000, x);'], ['zig', 'self.addOutput(1000, (x));']],
];

/** The undefined name, an unknown `self.m`, or (.rb) a write or read through it. */
const REFUSAL = /'self'|self\.|Invalid assignment target|on a value other than the contract/;

const label = ([ext, body, param, recv]: Row) =>
  `.${ext}${param === 'self' ? ' (parameter self)' : ''}${recv ? ` (receiver ${recv})` : ''}: ${body.replace(/\n/g, ' / ')}`;
const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

function hexes(row: Row): Record<string, string> {
  const path = write(row[0], src(...row));
  const got: Record<string, string> = {};
  for (const tier of TIERS) {
    const r = judge(tier, path);
    got[tier.id] = r.verdict === 'rejected' ? `REFUSED: ${r.diag.slice(-240)}` : compileHex(tier, path);
  }
  return got;
}

describe('F-0466: self is the contract only where the surface says so', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const row of REFUSED) {
    it(`refused ${label(row)}`, () => {
      const path = write(row[0], src(...row));
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict !== 'rejected'
            ? 'ACCEPTED'
            : REFUSAL.test(r.diag)
              ? 'refused'
              : `refused with wrong diagnostic: ${r.diag.slice(-240)}`;
      }
      expect(got).toEqual(all('refused'));
    }, 900_000);
  }

  for (const [row, twin] of [...ORDINARY, ...RECEIVER]) {
    it(`compiles like its twin ${label(row)}`, () => {
      const want = compileHex(TIERS.find((t) => t.id === 'go')!, write(twin[0], src(...twin)));
      expect(hexes(twin)).toEqual(all(want));
      expect(hexes(row)).toEqual(all(want));
    }, 900_000);
  }
});
