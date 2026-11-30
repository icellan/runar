import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

/**
 * F-0028 — a write to the for-loop iterator inside the loop body is refused by
 * every tier, with ONE shared diagnostic.
 *
 * The unroller takes its trip count from the loop header alone and rebinds the
 * iterator to `start + k*step` at the top of every lap. Nothing refused a
 * write to the iterator in the body, so the source
 *
 *   for (let i = 0n; i < 2n; i++) {
 *     if (i == 0n) { ok = sha256(secret) == this.h; i = i + 1n; }
 *     else         { ok = true; }
 *   }
 *   assert(ok);
 *
 * runs ONE lap as written (the body's `i = i + 1n` skips lap 1) and TWO laps
 * in the emitted script: the phantom second lap takes the `ok = true` arm, so
 * the hash lock spends with any secret. Six tiers compiled it to one hex and
 * Zig to a second, both fail-open.
 *
 * What this proves, per tier:
 *   - IterSkip, verbatim from the audit probe, no longer compiles, and the
 *     refusal carries the sentence "loop variable is read-only";
 *   - every spelling of the write is refused: `i = e`, `i += e`, `i++`, `--i`,
 *     a `++` buried in an expression (`s = s + i++`, `assert(i++ < 3n)`,
 *     `let y = i--`), a write under an `if`, and a write to the OUTER iterator
 *     from inside a nested loop body;
 *   - the `.runar.move` while-loop spelling of IterSkip is refused too (the
 *     parser folds the trailing `i = i + 1` into the loop header and used to
 *     keep the earlier write in the body);
 *   - controls stay accepted with one hex across all seven tiers: a loop that
 *     only reads its iterator, a body that re-declares the iterator's name and
 *     writes its own shadow, and a nested loop reusing the outer name;
 *   - the Ruby surface, which has NO declaration keyword: `i = e` in a
 *     `.runar.rb` loop body is an assignment to the iterator, not a fresh
 *     shadowing local. Six tiers' Ruby-surface parsers used to classify it as
 *     a declaration, which the rule (correctly) reads as a legal shadow, so
 *     plain `i = i + 1`, a write under `if`, and IterSkip itself still
 *     compiled there. Each of those is refused in all seven tiers now;
 *   - one iterator write on each remaining surface (`.runar.py/.rs/.sol/.zig/
 *     .go/.java`) is refused in all seven tiers, so "all nine surfaces" is
 *     measured rather than inferred from the shared AST.
 * What it does NOT prove:
 *   - anything about EXECUTION: this is a compile-time refusal gate, the
 *     phantom lap itself was executed in the audit (DYN-15), not here;
 *   - an `--ir` input whose loop body rebinds the iterator: ANF JSON has no
 *     source loop and never reaches this rule;
 *   - every spelling on the other seven surfaces: `.runar.rb` is driven with
 *     three writes (below) and `.runar.sol/.go/.rs/.py/.zig/.java` with ONE
 *     plain iterator write each. The rule runs on the shared AST, so the
 *     spelling matrix above is driven on `.runar.ts` only;
 *   - that the accepted controls keep their pre-fix bytes (measured by hand
 *     for this change and recorded in the remediation report, not pinned).
 */

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0028-'));
let n = 0;

function write(text: string, fileName = 'Probe.runar.ts'): string {
  const dir = mkdtempSync(join(TMP, `c${n++}-`));
  const path = join(dir, fileName);
  writeFileSync(path, text);
  return path;
}

// Verbatim: runar-audit/claude/probes/dyn/iter/IterSkip.runar.ts
const ITER_SKIP = `import { SmartContract, assert, ByteString, Sha256, sha256 } from 'runar-lang';
export class IterSkip extends SmartContract {
  readonly h: Sha256;
  constructor(h: Sha256) { super(h); this.h = h; }
  public unlock(secret: ByteString) {
    let ok: boolean = false;
    for (let i = 0n; i < 2n; i++) {
      if (i == 0n) {
        ok = sha256(secret) == this.h;
        i = i + 1n;
      } else {
        ok = true;
      }
    }
    assert(ok);
  }
}
`;

// The same predicate on the Move surface (audit probe SPOT-AUDIT-C4b/p3).
const LOOP_MOVE = `module Loop {
    use runar::types::{ByteString};
    use runar::crypto::{sha256};

    struct Loop {
        h: ByteString,
    }

    public fun unlock(contract: &Loop, secret: ByteString) {
        let mut ok = false;
        let mut i = 0;
        while (i < 2) {
            if (i == 0) {
                ok = sha256(secret) == contract.h;
                i = i + 1;
            } else {
                ok = true;
            };
            i = i + 1;
        };
        assert!(ok, 0);
    }
}
`;

// --- Ruby surface -----------------------------------------------------------
// IterSkip, ported line for line. `i = i + 1` has no declaration keyword to
// tell it apart from a new local, which is the whole Ruby-surface hazard.
const ITER_SKIP_RB = `require 'runar'

class IterSkip < Runar::SmartContract
  prop :h, Sha256

  def initialize(h)
    super(h)
    @h = h
  end

  runar_public secret: ByteString
  def unlock(secret)
    ok = false
    for i in 0...2
      if i == 0
        ok = sha256(secret) == @h
        i = i + 1
      else
        ok = true
      end
    end
    assert ok
  end
end
`;

const rbLoop = (body: string) => `require 'runar'

class BoundedLoop < Runar::SmartContract
  prop :expected_sum, Bigint

  def initialize(expected_sum)
    super(expected_sum)
    @expected_sum = expected_sum
  end

  runar_public start: Bigint
  def verify(start)
    sum = 0
    for i in 0...5
${body}
    end
    assert sum == @expected_sum
  end
end
`;

// --- one plain iterator write on each remaining surface ---------------------
// Each is examples/<surface>/bounded-loop/BoundedLoop with one line added.
const WRITE_PY = `from runar import SmartContract, Bigint, public, assert_

class BoundedLoop(SmartContract):
    expected_sum: Bigint

    def __init__(self, expected_sum: Bigint):
        super().__init__(expected_sum)
        self.expected_sum = expected_sum

    @public
    def verify(self, start: Bigint):
        sum_: Bigint = 0
        for i in range(5):
            sum_ = sum_ + start + i
            i = i + 1
        assert_(sum_ == self.expected_sum)
`;

const WRITE_RS = `use runar::prelude::*;

#[runar::contract]
struct BoundedLoop {
    #[readonly]
    expected_sum: Int,
}

impl BoundedLoop {
    pub fn verify(&self, start: Int) {
        let mut sum: Int = 0;
        for i in 0..5 {
            sum = sum + start + i;
            i = i + 1;
        }
        assert!(sum == self.expected_sum);
    }
}
`;

const WRITE_SOL = `pragma runar ^0.1.0;

contract BoundedLoop is SmartContract {
    int immutable expectedSum;

    constructor(int _expectedSum) {
        expectedSum = _expectedSum;
    }

    function verify(int start) public {
        int sum = 0;
        for (int i = 0; i < 5; i++) {
            sum = sum + start + i;
            i = i + 1;
        }
        require(sum == expectedSum);
    }
}
`;

const WRITE_ZIG = `const runar = @import("runar");

pub const BoundedLoop = struct {
    pub const Contract = runar.SmartContract;

    expectedSum: i64,

    pub fn init(expectedSum: i64) BoundedLoop {
        return .{ .expectedSum = expectedSum };
    }

    pub fn verify(self: *const BoundedLoop, start: i64) void {
        var sum: i64 = 0;
        var i: i64 = 0;
        while (i < 5) : (i += 1) {
            sum = sum + start + i;
            i = i + 1;
        }
        runar.assert(sum == self.expectedSum);
    }
};
`;

const WRITE_GO = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type BoundedLoop struct {
	runar.SmartContract
	ExpectedSum runar.Int \`runar:"readonly"\`
}

func (c *BoundedLoop) Verify(start runar.Int) {
	sum := runar.Int(0)
	for i := runar.Int(0); i < 5; i++ {
		sum = sum + start + i
		i = i + 1
	}
	runar.Assert(sum == c.ExpectedSum)
}
`;

const WRITE_JAVA = `package runar.examples.boundedloop;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

class BoundedLoop extends SmartContract {

    @Readonly Bigint expectedSum;

    BoundedLoop(Bigint expectedSum) {
        super(expectedSum);
        this.expectedSum = expectedSum;
    }

    @Public
    void verify(Bigint start) {
        Bigint sum = Bigint.ZERO;
        for (Bigint i = Bigint.ZERO; i.lt(Bigint.of(5)); i = i.plus(Bigint.ONE)) {
            sum = sum.plus(start).plus(i);
            i = i.plus(Bigint.ONE);
        }
        assertThat(sum.eq(this.expectedSum));
    }
}
`;

const wrap = (body: string) => `import { SmartContract, assert } from 'runar-lang';

class Probe extends SmartContract {
  readonly n: bigint;

  constructor(n: bigint) {
    super(n);
    this.n = n;
  }

  public verify(x: bigint): void {
    let s: bigint = 0n;
${body}
    assert(s === x + this.n);
  }
}
`;

const loop = (body: string) => wrap(`    for (let i: bigint = 0n; i < 3n; i++) {\n${body}\n    }`);

const BAD: { name: string; path: () => string }[] = [
  { name: 'IterSkip (audit probe, verbatim)', path: () => write(ITER_SKIP, 'IterSkip.runar.ts') },
  { name: 'Loop.runar.move (while spelling of IterSkip)', path: () => write(LOOP_MOVE, 'Loop.runar.move') },
  { name: 'plain assignment', path: () => write(loop(`      i = i + 5n;\n      s = s + 1n;`)) },
  { name: 'compound assignment', path: () => write(loop(`      s = s + i;\n      i += 1n;`)) },
  { name: 'postfix increment statement', path: () => write(loop(`      s = s + i;\n      i++;`)) },
  { name: 'prefix decrement statement', path: () => write(loop(`      --i;\n      s = s + i;`)) },
  { name: 'increment inside an assignment value', path: () => write(loop(`      s = s + i++;`)) },
  { name: 'increment inside a call argument', path: () => write(loop(`      assert(i++ < 3n);\n      s = s + 1n;`)) },
  { name: 'decrement inside a declaration initializer', path: () => write(loop(`      let y: bigint = i--;\n      s = s + y;`)) },
  { name: 'write under an if', path: () => write(loop(`      if (x > 0n) {\n        i = 2n;\n      }\n      s = s + i;`)) },
  {
    name: 'write to the outer iterator from a nested loop body',
    path: () =>
      write(loop(`      for (let j: bigint = 0n; j < 2n; j++) {\n        i = i + 1n;\n        s = s + j;\n      }`)),
  },
  // Ruby surface: no declaration keyword, so these three are the cases a
  // parser can misread as "a new local that happens to be called i".
  { name: '.runar.rb IterSkip', path: () => write(ITER_SKIP_RB, 'IterSkip.runar.rb') },
  {
    name: '.runar.rb plain assignment',
    path: () => write(rbLoop(`      sum = sum + start + i\n      i = i + 1`), 'BoundedLoop.runar.rb'),
  },
  {
    name: '.runar.rb write under an if',
    path: () =>
      write(
        rbLoop(`      if start > 0\n        i = 3\n      end\n      sum = sum + start + i`),
        'BoundedLoop.runar.rb',
      ),
  },
  // One iterator write per remaining surface.
  { name: '.runar.py plain assignment', path: () => write(WRITE_PY, 'BoundedLoop.runar.py') },
  { name: '.runar.rs plain assignment', path: () => write(WRITE_RS, 'BoundedLoop.runar.rs') },
  { name: '.runar.sol plain assignment', path: () => write(WRITE_SOL, 'BoundedLoop.runar.sol') },
  { name: '.runar.zig plain assignment', path: () => write(WRITE_ZIG, 'BoundedLoop.runar.zig') },
  { name: '.runar.go plain assignment', path: () => write(WRITE_GO, 'BoundedLoop.runar.go') },
  { name: '.runar.java plain assignment', path: () => write(WRITE_JAVA, 'BoundedLoop.runar.java') },
];

const GOOD: { name: string; text: string; fileName?: string }[] = [
  // Ruby-surface controls: pre-declaring the iterator for the body must not
  // refuse, or move the bytes of, a loop that only reads it or a body that
  // declares its own (differently named) local.
  {
    name: '.runar.rb loop that only reads its iterator',
    text: rbLoop(`      sum = sum + start + i`),
    fileName: 'BoundedLoop.runar.rb',
  },
  {
    name: '.runar.rb body declares its own local',
    text: rbLoop(`      t = start + i\n      sum = sum + t`),
    fileName: 'BoundedLoop.runar.rb',
  },
  {
    // The body's local is scoped to the body, so the same name after `end`
    // is a fresh local. Six tiers used to leak the body's local past `end`
    // and refuse this; the snapshot/restore that pre-declares the iterator
    // also ends that leak, and all seven now agree with the TS tier's hex.
    name: '.runar.rb body local, same name declared again after the loop',
    text: rbLoop(`      t = start + i\n      sum = sum + t`).replace(
      '    assert sum',
      '    t = 5\n    sum = sum + t\n    assert sum',
    ),
    fileName: 'BoundedLoop.runar.rb',
  },
  { name: 'loop that only reads its iterator', text: loop(`      s = s + i;`) },
  {
    // The body's own `let i` is a different binding; writing it is legal and
    // compiled to one hex in all seven tiers before this rule existed.
    name: 'body re-declares the name and writes its own shadow',
    text: loop(`      let i: bigint = x;\n      i = i + 1n;\n      s = s + i;`),
  },
  {
    name: 'nested loop reusing the outer iterator name',
    text: loop(`      for (let i: bigint = 0n; i < 2n; i++) {\n        s = s + i + x;\n      }`),
  },
  {
    // A shadow declared in one arm does not license a write in the other, but
    // it also must not make reads after the `if` look like writes.
    name: 'shadow confined to an if arm, iterator read afterwards',
    text: loop(`      if (x > 0n) {\n        let i: bigint = x;\n        i = i + 1n;\n        s = s + i;\n      }\n      s = s + i;`),
  },
];

const SENTENCE = /Cannot assign to '[A-Za-z_]\w*' inside the loop body: the loop variable is read-only\./;

describe('F-0028: a write to the loop iterator inside the loop body is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = c.path();
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict === 'rejected'
            ? SENTENCE.test(r.diag)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(0, 200)}`
            : 'ACCEPTED';
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'rejected'])));
    }, 900_000);
  }

  for (const c of GOOD) {
    it(`accepted with one hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const hexes = new Set<string>();
      for (const tier of TIERS) {
        const hex = compileHex(tier, path);
        expect(hex.length, `${tier.id} control produced no hex`).toBeGreaterThan(0);
        hexes.add(hex);
      }
      expect(hexes.size, 'all tiers agree on the control').toBe(1);
    }, 900_000);
  }
});
