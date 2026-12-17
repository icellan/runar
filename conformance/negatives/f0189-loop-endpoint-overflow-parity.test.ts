import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0189 (CL-BUG-177) — a loop start or bound literal that does not fit in
// an i64 cannot make the Zig tier unroll the loop zero times.
//
// The defect, Zig-only (the other six tiers refused every row below at HEAD
// d483f9c88): the .runar.ts / .runar.sol / .runar.go for-loop headers read a
// literal start with `parseInt(i64, ...) catch 0`, and the .runar.rs range
// header read its endpoints with a `parseNumberLiteral` that does the same.
// The audit probes TsBigStart, SolBigStart, GoBigStart and RsBigRange2 below
// therefore started (or ended) at 0, unrolled zero times, and lost every
// assert in the loop body: Zig compiled each to `5177` (OP_1 OP_NIP), and the
// audit spent TsBigStart with a != k on bitcoin-sv 1.2.3.
//
// The rule. Every tier refuses each row. The Zig tier now refuses in the
// parser, at the `for`, with the sentence five of the other tiers use:
// `For loop unrolls to N iterations, exceeding the maximum loop count of
// 10000.` (Go words its refusal differently.) Only Zig's sentence is pinned.
//
// What this proves, per tier, fold ON and fold OFF:
//   - the four audit probes verbatim, the Sol `let` spelling, the Rust
//     `.rev()` spelling and a TS start negated past i64 (which Zig read as
//     -(0) = 0 and unrolled five times) are refused by all seven tiers;
//   - round 2: a .runar.java start `9223372036854775808L` (a negative-only
//     literal without its minus) is refused by all seven tiers, Zig with the
//     six tiers' `invalid Java integer literal` sentence;
//   - the controls (the same headers with a start or bound that fits)
//     compile to one hex in all seven tiers, so the rows are refused for the
//     oversize literal and nothing else.
// What it does NOT prove:
//   - a start past i64 on a loop that runs zero times in the source
//     (`for (let i = 10000000000000000000n; i < 5n; i++)`): the other six
//     tiers compile it to `5177`; Zig used to unroll it five times from 0 and
//     now refuses it (`For loop endpoint ... does not fit in a 64-bit signed
//     integer`). That is a remaining Zig-only refusal, not a parity row;
//   - endpoints read through a general expression (a bound past i64 in
//     .ts/.sol/.go/.py/.rb, any endpoint in .move/.zig): the Zig tier already
//     refused those, as not compile-time constants, with its own sentence;
//   - spend behaviour (refused shapes have no script).
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0189-'));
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

const ts = (name: string, header: string) => `import { SmartContract, assert } from 'runar-lang';
class ${name} extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint) {
    for (${header}) {
      assert(a == this.k);
    }
    assert(true);
  }
}
`;

const sol = (name: string, header: string) => `pragma runar ^0.1.0;
contract ${name} is SmartContract {
    bigint immutable k;
    constructor(bigint _k) { k = _k; }
    function unlock(bigint a) public {
        for (${header}) {
            require(a == k);
        }
        require(true);
    }
}
`;

const go = (name: string, header: string) => `package contracts

import runar "github.com/icellan/runar/packages/runar-go"

type ${name} struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *${name}) Unlock(a runar.Bigint) {
\tfor ${header} {
\t\trunar.Assert(a == c.K)
\t}
\trunar.Assert(true)
}
`;

const rs = (name: string, range: string) => `use runar::prelude::*;

#[runar::contract]
pub struct ${name} {
    #[readonly]
    pub k: Bigint,
}

impl ${name} {
    pub fn unlock(&self, a: Bigint) {
        for i in ${range} {
            assert!(a == self.k);
        }
        assert!(true);
    }
}
`;

const java = (name: string, start: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.assertThat;

class ${name} extends SmartContract {
    @Readonly Bigint k;
    ${name}(Bigint k) { super(k); this.k = k; }
    @Public
    void unlock(Bigint a) {
        for (Bigint i = ${start}; i.gt(Bigint.of(5)); i = i.minus(Bigint.ONE)) {
            assertThat(a.eq(this.k));
        }
        assertThat(a.gt(Bigint.ZERO));
    }
}
`;

const COUNT = (n: string) => `For loop unrolls to ${n} iterations, exceeding the maximum loop count of 10000.`;
const BIG = '9999999999999999995';
const RANGE = '10000000000000000000';

interface Row {
  name: string;
  file: string;
  text: string;
  /** Zig's refusal sentence (located at the `for`; the position is not pinned
   *  because it could not be measured against a rebuilt binary here). */
  zig: string;
}

const BAD: Row[] = [
  { name: 'TsBigStart (audit probe)', file: 'TsBigStart.runar.ts', text: ts('TsBigStart', 'let i = 10000000000000000000n; i > 5n; i--'), zig: `${COUNT(BIG)}` },
  { name: 'SolBigStart (audit probe)', file: 'SolBigStart.runar.sol', text: sol('SolBigStart', 'int i = 10000000000000000000; i > 5; i--'), zig: `${COUNT(BIG)}` },
  { name: 'SolBigStart, let spelling', file: 'SolBigLet.runar.sol', text: sol('SolBigLet', 'let i = 10000000000000000000; i > 5; i--'), zig: `${COUNT(BIG)}` },
  { name: 'GoBigStart (audit probe)', file: 'GoBigStart.runar.go', text: go('GoBigStart', 'i := 10000000000000000000; i > 5; i--'), zig: `${COUNT(BIG)}` },
  { name: 'RsBigRange2 (audit probe)', file: 'RsBigRange2.runar.rs', text: rs('RsBigRange2', '0..10000000000000000000u64'), zig: `${COUNT(RANGE)}` },
  { name: 'RsBigRange2, .rev() spelling', file: 'RsBigRev.runar.rs', text: rs('RsBigRev', '(0..10000000000000000000u64).rev()'), zig: `${COUNT(RANGE)}` },
  {
    name: 'TS start negated past i64',
    file: 'TsNegBig.runar.ts',
    text: ts('TsNegBig', 'let i = -10000000000000000000n; i < 5n; i++'),
    zig: `${COUNT('10000000000000000005')}`,
  },
  // Round 2 (review): the .runar.java loop start went through a
  // `parseNumberLiteral` ending in `catch 0`, and the negative-only literal
  // `9223372036854775808L` reached it without its minus, so Zig compiled the
  // loop away (`00a0`). The six other tiers refuse it with this sentence.
  {
    name: 'Java start 9223372036854775808L (negative-only literal without its minus)',
    file: 'JavaNegOnlyStart.runar.java',
    text: java('JavaNegOnlyStart', '9223372036854775808L'),
    zig: "invalid Java integer literal '9223372036854775808L'",
  },
];

const CONTROLS: Row[] = [
  { name: 'TS start 10n', file: 'TsSmallStart.runar.ts', text: ts('TsSmallStart', 'let i = 10n; i > 5n; i--'), zig: '' },
  { name: 'Sol start 10', file: 'SolSmallStart.runar.sol', text: sol('SolSmallStart', 'int i = 10; i > 5; i--'), zig: '' },
  { name: 'Go start 10', file: 'GoSmallStart.runar.go', text: go('GoSmallStart', 'i := 10; i > 5; i--'), zig: '' },
  { name: 'Rust range 0..5u64', file: 'RsSmallRange.runar.rs', text: rs('RsSmallRange', '0..5u64'), zig: '' },
  { name: 'Java start 7L', file: 'JavaSevenStart.runar.java', text: java('JavaSevenStart', '7L'), zig: '' },
];

describe('F-0189: a loop endpoint literal past i64 is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.file);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? tier.id !== 'zig' || (r.diag.includes(c.file) && r.diag.includes(c.zig))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of CONTROLS) {
    it(`control compiles to one hex in all seven tiers: ${c.name}`, () => {
      const path = write(c.text, c.file);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          if (want === '') want = hex;
          got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
        }
        // The pre-fix Zig bytes for the probes: the loop body dropped.
        expect(want, `fold ${off ? 'off' : 'on'}`).not.toBe('5177');
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
