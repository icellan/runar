import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0180 (CL-BUG-099): a property initializer that is a NEGATED literal of
 * magnitude >= 2^63 (`-<BigIntLiteral>` that does not fit an i64) compiles to
 * its exact value in every tier.
 *
 * The defect (Zig only). The Zig validator accepts `-<literal_bigint>` as a
 * literal initializer, but `extractLiteralValue` in anf_lower.zig returned
 * null for it. The property then reached stack lowering with no initial value
 * while still being left out of the auto constructor, and its load became a
 * constructor placeholder carrying the NEXT constructor property's slot
 * index: the deployer's argument for `owner` was spliced in where the
 * constant belonged. Measured at c7c891aee:
 *
 *   readonly off = -18446744073709551616n   six tiers 7c090000000000000000819d00ac
 *                                           zig       7c009d00ac
 *   readonly n   = -9223372036854775809n    six tiers 09010000000000008080009f
 *                                           zig       00009f  (x = 0 accepted)
 *   state count  = -9223372036854775809n    six tiers refuse (8-byte state word)
 *                                           zig       ACCEPTED
 *
 * What this proves, per tier, fold ON and fold OFF: each probe compiles to the
 * pinned reference hex (the bytes TS, Go, Rust, Python, Ruby and Java emit),
 * which places the constant inline and leaves `owner`'s placeholder (`00`) as
 * the only constructor slot; the parenthesised, hexadecimal and
 * FixedArray-element spellings and the .runar.sol / .py / .rb / .zig / .go
 * surfaces take the same route; the controls (`-3n`, `-0n`, the unnegated
 * twin) have not moved; and the oversize negative STATE initializer is
 * refused with the shared sentence.
 *
 * What it does NOT prove: on-chain execution of these scripts, or negated
 * oversize literals in expression position (a different lowering path, which
 * already agreed across tiers).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0180-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

/** The initialised property sits BEFORE a constructor property that is read. */
const slotProbe = (init: string) => `import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';
class Neg extends SmartContract {
  readonly off: bigint = ${init};
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public run(x: bigint, sig: Sig) { assert(x === this.off); assert(checkSig(sig, this.owner)); }
}
`;

/** `assert(x === off + k)` with off = -(2^63 + 1): TS, Go, Rust, Python, Ruby
 *  and Java on every surface below (zig before the fix: `0000939c`). */
const SURFACE_HEX = '0901000000000000808000939c';

const ACCEPTED: Array<{ name: string; text: string; hex: string; fileName?: string }> = [
  {
    name: 'the audit probe: n = -9223372036854775809n',
    text: `import { SmartContract, assert, PubKey } from 'runar-lang';
class C extends SmartContract {
  readonly n: bigint = -9223372036854775809n;
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public f() { assert(this.n < 0n); }
}
`,
    hex: '09010000000000008080009f',
  },
  { name: 'off = -(2^64)', text: slotProbe('-18446744073709551616n'), hex: '7c090000000000000000819d00ac' },
  { name: 'off = -(2^63)', text: slotProbe('-9223372036854775808n'), hex: '7c090000000000000080809d00ac' },
  { name: 'off = -(2^63 + 1)', text: slotProbe('-9223372036854775809n'), hex: '7c090100000000000080809d00ac' },
  { name: 'off = -(2^63 + 1), parenthesised', text: slotProbe('-(9223372036854775809n)'), hex: '7c090100000000000080809d00ac' },
  {
    name: 'FixedArray element -(2^63 + 1)',
    text: `import { SmartContract, assert, FixedArray } from 'runar-lang';
class A1 extends SmartContract {
  readonly arr: FixedArray<bigint, 2> = [-9223372036854775809n, 1n];
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public run(x: bigint) { assert(x === this.arr[0] + this.k); }
}
`,
    hex: '0901000000000000808000939c',
  },
  {
    name: 'hex spelling: off = -0x8000000000000001n',
    text: `import { SmartContract, assert } from 'runar-lang';
class N extends SmartContract {
  readonly off: bigint = -0x8000000000000001n;
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public run(x: bigint) { assert(x === this.off + this.k); }
}
`,
    hex: SURFACE_HEX,
  },
  // Every surface lowers its negated oversize initializer to the same AST.
  {
    name: '.runar.sol: off = -(2^63 + 1) before constructor property k',
    fileName: 'N.runar.sol',
    text: `pragma runar ^0.1.0;

contract N is SmartContract {
    int immutable off = -9223372036854775809;
    int immutable k;

    constructor(int _k) {
        k = _k;
    }

    function run(int x) public {
        require(x == off + k);
    }
}
`,
    hex: SURFACE_HEX,
  },
  {
    name: '.runar.py: off = -(2^63 + 1) before constructor property k',
    fileName: 'N.runar.py',
    text: `from runar import SmartContract, Bigint, Readonly, public, assert_

class N(SmartContract):
    off: Readonly[Bigint] = -9223372036854775809
    k: Readonly[Bigint]

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    @public
    def run(self, x: Bigint):
        assert_(x == self.off + self.k)
`,
    hex: SURFACE_HEX,
  },
  {
    name: '.runar.rb: off = -(2^63 + 1) before constructor property k',
    fileName: 'N.runar.rb',
    text: `require 'runar'

class N < Runar::SmartContract
  prop :off, Bigint, readonly: true, default: -9223372036854775809
  prop :k,   Bigint, readonly: true

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public x: Bigint
  def run(x)
    assert x == @off + @k
  end
end
`,
    hex: SURFACE_HEX,
  },
  {
    name: '.runar.zig: off = -(2^63 + 1) before constructor property k',
    fileName: 'N.runar.zig',
    text: `const runar = @import("runar");

pub const N = struct {
    pub const Contract = runar.SmartContract;

    off: runar.Readonly(i64) = -9223372036854775809,
    k: i64,

    pub fn init(k: i64) N {
        return .{ .k = k };
    }

    pub fn run(self: *const N, x: i64) void {
        runar.assert(x == self.off + self.k);
    }
};
`,
    hex: SURFACE_HEX,
  },
  {
    name: '.runar.go: off = -(2^63 + 1) before constructor property k',
    fileName: 'N.runar.go',
    text: `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type N struct {
	runar.SmartContract
	Off runar.Int \`runar:"readonly"\`
	K   runar.Int \`runar:"readonly"\`
}

func (c *N) init() {
	c.Off = -9223372036854775809
}

func (c *N) Run(x runar.Int) {
	runar.Assert(x == c.Off+c.K)
}
`,
    hex: SURFACE_HEX,
  },
  // Controls.
  { name: 'control: off = -3n', text: slotProbe('-3n'), hex: '7c01839d00ac' },
  { name: 'control: off = -0n', text: slotProbe('-0n'), hex: '7c009d00ac' },
  { name: 'control: off = 2^63 + 1', text: slotProbe('9223372036854775809n'), hex: '7c090100000000000080009d00ac' },
];

const STATE = `import { StatefulSmartContract, assert } from 'runar-lang';
class S1 extends StatefulSmartContract {
  count: bigint = -9223372036854775809n;
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public inc() { this.count = this.count + this.k; assert(true); }
}
`;
const STATE_WANT =
  "Cannot compile state property 'count' initialised to -9223372036854775809: it does not fit the fixed 8-byte sign-magnitude state word (magnitude must be < 2^63).";

describe('F-0180: a negated oversize literal property initializer keeps its value in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of ACCEPTED) {
    it(`compiles to the reference hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName ?? 'Neg.runar.ts');
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = c.hex;
          got[key] = compileHex(off ? foldOff(tier) : tier, path);
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('refuses a mutable state field initialised to -(2^63 + 1)', () => {
    const path = write(STATE, 'S1.runar.ts');
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        expected[key] = 'rejected';
        const r = judge(off ? foldOff(tier) : tier, path);
        got[key] =
          r.verdict === 'rejected'
            ? r.diag.includes(STATE_WANT)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
            : 'ACCEPTED';
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);
});
