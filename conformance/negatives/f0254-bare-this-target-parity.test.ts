import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// F-0254 (CL-BUG-140) — `this` is an ordinary name on .runar.py, .runar.rb,
// .runar.rs, .runar.zig, .runar.move and .runar.go, not the receiver.
//
// The audited defect (a write through a bare `this` compiled to a script with
// the write AND the state continuation gone) was closed by F-0034. What was
// left, measured at 4e67eafbc: the tiers disagreed on the same source.
//   - `this.count = v` / `+= v`: on .py TS, Rust and Ruby compiled it and Go,
//     Python and Java refused; on .rb only Go refused; Zig compiled it on all
//     six surfaces (read from its parsers; the local binary is stale);
//   - `this.arr[i]`, read or written, on .py: TS, Rust and Ruby compiled it,
//     Go, Python and Java refused.
// Every accepted compile had the bytes of the control, so this closes a
// frontend-parity split, not a wrong script.
//
// What this proves: all seven tiers refuse each write and each indexed use on
// all six surfaces, and the control beside it (same statement, the surface's
// own receiver) compiles to one script in all seven.
// What it does NOT prove: that every use of a bare `this` is refused. A scalar
// READ (`count = this.count + 1`) is still taken as the contract property, by
// all seven tiers and with the control's bytes; `SCALAR_READS` pins that so a
// tier cannot drift alone. The refusal wording is checked only where all
// seven share it.
//
// The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
// (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0254-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function put(file: string, text: string): string {
  const p = join(mkdtempSync(join(dir, `c${n++}-`)), file);
  writeFileSync(p, text);
  return p;
}

interface Surface {
  ext: string;
  /** How the surface spells the contract property `x`. */
  recv: string;
  /** Bare-`this` spelling of the same access. */
  bare: string;
  count: string;
  arr: string;
  end: string;
  wrap: (stmt: string) => string;
}

const SURFACES: Surface[] = [
  {
    ext: 'py', recv: 'self.', bare: 'this.', count: 'count', arr: 'arr', end: '',
    wrap: (s) => `from runar import StatefulSmartContract, Bigint, FixedArray, public


class P(StatefulSmartContract):
    count: Bigint
    arr: FixedArray[Bigint, 3] = [0, 0, 0]

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def go(self):
        ${s}
`,
  },
  {
    ext: 'rb', recv: '@', bare: 'this.', count: 'count', arr: 'arr', end: '',
    wrap: (s) => `require 'runar'

class P < Runar::StatefulSmartContract
  prop :count, Bigint
  prop :arr, FixedArray[Bigint, 3], default: [0, 0, 0]

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public
  def go
    ${s}
  end
end
`,
  },
  {
    ext: 'rs', recv: 'self.', bare: 'this.', count: 'count', arr: 'arr', end: ';',
    wrap: (s) => `use runar::prelude::*;

#[runar::stateful_contract]
pub struct P {
    pub count: Bigint,
    pub arr: [Bigint; 3],
}

impl P {
    pub fn init(&mut self) {
        self.arr = [0, 0, 0];
    }

    pub fn go(&mut self) {
        ${s}
    }
}
`,
  },
  {
    ext: 'move', recv: 'contract.', bare: 'this.', count: 'count', arr: 'arr', end: ';',
    wrap: (s) => `module P {
    use runar::types::{Bigint};

    resource struct P {
        count: &mut Bigint,
        arr: &mut FixedArray<bigint, 3> = [0, 0, 0],
    }

    public fun go(contract: &mut P) {
        ${s}
    }
}
`,
  },
  {
    ext: 'zig', recv: 'self.', bare: 'this.', count: 'count', arr: 'arr', end: ';',
    wrap: (s) => `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64,
    arr: [3]i64 = .{ 0, 0, 0 },

    pub fn init(count: i64) P {
        return .{ .count = count };
    }

    pub fn go(self: *P) void {
        ${s}
    }
};
`,
  },
  {
    ext: 'go', recv: 'c.', bare: 'this.', count: 'Count', arr: 'Arr', end: '',
    wrap: (s) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.StatefulSmartContract
	Count runar.Bigint
	Arr   [3]runar.Bigint
}

func (c *P) init() {
	c.Arr = [3]runar.Bigint{0, 0, 0}
}

func (c *P) Go() {
	${s}
}
`,
  },
];

/** `T` is the receiver under test, `S` the surface's own. */
const SHAPES: { name: string; stmt: (s: Surface, T: string) => string; write: boolean }[] = [
  { name: 'write', stmt: (s, T) => `${T}${s.count} = ${s.recv}${s.count} + 1${s.end}`, write: true },
  { name: 'compound write', stmt: (s, T) => `${T}${s.count} += 1${s.end}`, write: true },
  { name: 'element write', stmt: (s, T) => `${T}${s.arr}[1] = 5${s.end}`, write: false },
  { name: 'element read', stmt: (s, T) => `${s.recv}${s.count} = ${T}${s.arr}[1]${s.end}`, write: false },
];

const SENTENCE = /Invalid assignment target: only a local variable, a parameter, a contract property or an element of a FixedArray property can be assigned\./;
/** Go's own go/parser frontend refuses the statement on .runar.go before the shared rule. */
const ownSentence = (tier: string, ext: string) => tier === 'go' && ext === 'go';

const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

describe('F-0254: a bare `this` is not a writable or indexable receiver (seven tiers)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const s of SURFACES) {
    for (const shape of SHAPES) {
      it(`.runar.${s.ext} ${shape.name}`, () => {
        const bad = put(`P.runar.${s.ext}`, s.wrap(shape.stmt(s, s.bare)));
        const verdicts: Record<string, string> = {};
        for (const t of TIERS) {
          const r = judge(t, bad);
          verdicts[t.id] = r.verdict !== 'rejected' ? 'ACCEPTED'
            : shape.write && !ownSentence(t.id, s.ext) && !SENTENCE.test(r.diag.replace(/\s+/g, ' '))
              ? `refused with another diagnostic: ${r.diag.slice(-200)}`
              : 'refused';
        }
        expect(verdicts).toEqual(all('refused'));

        const ctl = put(`P.runar.${s.ext}`, s.wrap(shape.stmt(s, s.recv)));
        const hexes = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, ctl)]));
        expect(hexes).toEqual(all(hexes['ts']!));
      }, 900_000);
    }
  }

  // Go refuses any undeclared name on .runar.go (its frontend is go/parser).
  for (const s of SURFACES.filter((x) => x.ext !== 'go')) {
    it(`SCALAR_READS: .runar.${s.ext} reads the contract property in every tier`, () => {
      const stmt = (T: string) => `${s.recv}${s.count} = ${T}${s.count} + 1${s.end}`;
      const bare = put(`P.runar.${s.ext}`, s.wrap(stmt(s.bare)));
      const ctl = compileHex(TIERS.find((t) => t.id === 'ts')!, put(`P.runar.${s.ext}`, s.wrap(stmt(s.recv))));
      expect(Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, bare)]))).toEqual(all(ctl));
    }, 900_000);
  }
});
