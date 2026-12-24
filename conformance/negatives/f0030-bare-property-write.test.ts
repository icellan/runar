import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

/**
 * F-0030 — a write to a bare identifier that names a contract property and no
 * local or parameter (`count = this.count + 1n`, a forgotten `this.`) is
 * refused by every tier, with ONE shared diagnostic.
 *
 * The type checker resolved the undeclared bare name to the property, so the
 * statement typed as a property write. ANF lowering then bound a fresh local
 * of that name and emitted no `update_prop`. When that was the method's only
 * state write the method got no state continuation at all: the audit probe
 *
 *   count: bigint;
 *   public inc() { count = this.count + 1n; assert(true); }
 *
 * compiled in six tiers to one hex with no OP_HASH256 in it, so the stateful
 * UTXO could be spent to any output. Zig refused the `=` spelling late and by
 * accident (a continuation-shape check, not a rule about the write) and
 * compiled the `++` spelling to the same bytes as the other six.
 *
 * What this proves, per tier:
 *   - BareW, verbatim from the audit probe, no longer compiles, and the
 *     refusal carries the sentence "Assignment to undeclared variable";
 *   - every spelling of the write is refused: `x = e`, `x += e`, `x++`, `--x`,
 *     a `++` buried in an expression, a write under an `if`, a write in a
 *     private helper, and a write to a `readonly` property of a stateless
 *     contract (which also slipped past the readonly check);
 *   - the same slip is refused on `.runar.go` (`count = c.Count + x`) and
 *     `.runar.rs` (`count = self.count + 1`), where a property write needs a
 *     receiver;
 *   - controls stay accepted with one hex across all seven tiers: the
 *     qualified write, a declared local that shadows the property name, a
 *     parameter that shadows it, the `.runar.go` blank-identifier discard
 *     (`_ = e`, an assignment to a name that is neither local nor parameter),
 *     and the `.runar.sol` surface, where a bare field name IS the property
 *     and the parser already resolves it to one.
 * What it does NOT prove:
 *   - anything about EXECUTION: this is a compile-time refusal gate. The
 *     missing continuation was measured in the audit (DYN-16), not here;
 *   - that the accepted controls keep their pre-fix bytes (measured by a
 *     before/after scan for this change and recorded in the remediation
 *     report, not pinned here);
 *   - an `--ir` input: ANF JSON carries no assignment statement, so a hand
 *     written IR that binds a property-named local never reaches this rule;
 *   - the full spelling matrix on surfaces other than `.runar.ts`. The rule
 *     runs on the shared AST in each tier's type checker, so it only fires
 *     where a tier's surface parser produces an assignment node. Driven here:
 *     one plain write each on `.runar.go`, `.runar.rs`, `.runar.move` and
 *     `.runar.zig`; the compound writes on `.runar.py` (`+=`, `-=`, `+=`
 *     under an `if`) and `.runar.rb` (`+=`). `.runar.sol` and the Go discard
 *     are controls only, and `.runar.java` is not driven (it has its own
 *     parser-level refusal of this shape);
 *   - `.runar.py` / `.runar.rb` PLAIN first assignment. On those two surfaces
 *     a bare `count = e` DECLARES a local, so `count = count + x` (a `self.` /
 *     `@` forgotten twice) still compiles in all seven tiers to a script with
 *     no state write. Indistinguishable at this rule from the honest local
 *     the two py/rb controls below pin; open residual, filed separately.
 *
 * The `.runar.py` compound rows were red on the Zig tier alone before its
 * Python parser was aligned: it routed `count += x` on a never-bound name
 * through the declare-a-local path, so no assignment node existed for the
 * rule to see, and Zig compiled the no-continuation script the other six
 * refused.
 */

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0030-'));
let n = 0;

function write(text: string, fileName = 'Probe.runar.ts'): string {
  const dir = mkdtempSync(join(TMP, `c${n++}-`));
  const path = join(dir, fileName);
  writeFileSync(path, text);
  return path;
}

// Verbatim: runar-audit/claude/probes/dyn/bare/BareW.runar.ts
const BARE_W = `import { StatefulSmartContract, assert } from 'runar-lang';

export class BareW extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public inc() {
    count = this.count + 1n;
    assert(true);
  }
}
`;

const stateful = (body: string, extra = '') => `import { StatefulSmartContract, assert } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
${extra}
  public inc(x: bigint) {
${body}
    assert(x >= 0n);
  }
}
`;

const READONLY_WRITE = `import { SmartContract, assert } from 'runar-lang';

export class Probe extends SmartContract {
  readonly limit: bigint;
  constructor(limit: bigint) { super(limit); this.limit = limit; }
  public check(x: bigint) {
    limit = 0n;
    assert(x > this.limit);
  }
}
`;

// The same slip on two surfaces whose property write needs a receiver.
const GO_BARE = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Probe struct {
	runar.StatefulSmartContract
	Count runar.Bigint
}

func (c *Probe) Inc(x runar.Bigint) {
	count = c.Count + x
	runar.Assert(x > 0)
}
`;

const RS_BARE = `use runar::prelude::*;

#[runar::contract]
pub struct Probe {
    pub count: Bigint,
}

impl Probe {
    pub fn inc(&mut self) {
        count = self.count + 1;
    }
}
`;

// `.runar.py`: a compound write never declares, so a bare `count += x` is a
// write to a name the method has not bound.
const py = (body: string) => `from runar import StatefulSmartContract, Bigint, public, assert_


class Probe(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def inc(self, x: Bigint):
${body}
        assert_(x >= 0)
`;

const rb = (body: string) => `require 'runar'

class Probe < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public x: Bigint
  def inc(x)
${body}
    assert x >= 0
  end
end
`;

const MOVE_BARE = `module Probe {
    resource struct Probe {
        count: &mut bigint,
    }

    public fun inc(contract: &mut Probe, x: bigint) {
        count = contract.count + x;
        assert!(x >= 0, 0);
    }
}
`;

const ZIG_BARE = `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,

    pub fn init(count: i64) Probe {
        return .{ .count = count };
    }

    pub fn inc(self: *Probe, x: i64) void {
        count = self.count + x;
        runar.assert(x >= 0);
    }
};
`;

interface Case {
  name: string;
  text: string;
  fileName?: string;
}

const BAD: Case[] = [
  { name: 'BareW (audit probe, verbatim)', text: BARE_W, fileName: 'BareW.runar.ts' },
  { name: 'plain assignment', text: stateful('    count = this.count + x;') },
  { name: 'compound assignment', text: stateful('    count += x;') },
  { name: 'postfix ++', text: stateful('    count++;') },
  { name: 'prefix --', text: stateful('    --count;') },
  { name: '++ in expression position', text: stateful('    const y: bigint = x + count++;\n    assert(y >= 0n);') },
  { name: 'write under an if', text: stateful('    if (x > 0n) {\n      count = x;\n    }') },
  {
    name: 'write in a private helper',
    text: stateful('    this.bump(x);', '  private bump(by: bigint): void {\n    count = this.count + by;\n  }'),
  },
  { name: 'readonly property of a stateless contract', text: READONLY_WRITE },
  { name: '.runar.go bare field name (no receiver)', text: GO_BARE, fileName: 'Probe.runar.go' },
  { name: '.runar.rs bare field name (no self.)', text: RS_BARE, fileName: 'Probe.runar.rs' },
  { name: '.runar.py compound += (no self.)', text: py('        count += x'), fileName: 'Probe.runar.py' },
  { name: '.runar.py compound -= (no self.)', text: py('        count -= x'), fileName: 'Probe.runar.py' },
  {
    name: '.runar.py compound += under an if',
    text: py('        if x > 0:\n            count += x'),
    fileName: 'Probe.runar.py',
  },
  { name: '.runar.rb compound += (no @)', text: rb('    count += x'), fileName: 'Probe.runar.rb' },
  { name: '.runar.move bare field name (no contract.)', text: MOVE_BARE, fileName: 'Probe.runar.move' },
  { name: '.runar.zig bare field name (no self.)', text: ZIG_BARE, fileName: 'Probe.runar.zig' },
];

const GO_DISCARD = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Probe struct {
	runar.StatefulSmartContract
	Count runar.Bigint
}

func (c *Probe) Inc(x runar.Bigint) {
	doubled := x * 2
	_ = doubled
	c.Count = c.Count + x
}
`;

const SOL_BARE_FIELD = `pragma runar ^0.1.0;

contract Probe is StatefulSmartContract {
    bigint count;

    constructor(bigint _count) {
        count = _count;
    }

    function inc(bigint x) public {
        count = count + x;
    }
}
`;

const GOOD: Case[] = [
  { name: 'qualified write', text: stateful('    this.count = this.count + x;') },
  {
    name: 'declared local shadowing the property name',
    text: stateful('    let count: bigint = x;\n    count = count + 1n;\n    this.count = count;'),
  },
  {
    name: 'parameter rebind',
    text: stateful('    x = x + 1n;\n    this.count = this.count + x;'),
  },
  { name: '.runar.go blank-identifier discard', text: GO_DISCARD, fileName: 'Probe.runar.go' },
  { name: '.runar.sol bare field write (a property write on that surface)', text: SOL_BARE_FIELD, fileName: 'Probe.runar.sol' },
  // An honest local that merely shares the property's name: declared by its
  // first plain assignment, then rebound (plain and compound), then stored.
  // Guards the py/rb compound rows above against over-refusal.
  {
    name: '.runar.py honest local named like the property',
    text: py('        count = self.count + x\n        count = count + 1\n        count += 1\n        self.count = count'),
    fileName: 'Probe.runar.py',
  },
  {
    name: '.runar.rb honest local named like the property',
    text: rb('    count = @count + x\n    count = count + 1\n    count += 1\n    @count = count'),
    fileName: 'Probe.runar.rb',
  },
];

const SENTENCE = /Assignment to undeclared variable '[A-Za-z_]\w*': it is a contract property, not a local variable or parameter\./;

describe('F-0030: a write to a bare property name is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict === 'rejected'
            ? SENTENCE.test(r.diag)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-200)}`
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
