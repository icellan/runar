import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0176 (CL-BUG-082) — a duplicate property name, or a duplicate parameter
 * name within one method (constructor and private helpers included), is
 * refused by every tier's SOURCE validator, with one shared diagnostic each:
 *
 *   property '<name>' is already declared in this contract and cannot be re-declared
 *   parameter '<name>' is already declared in method '<method>' and cannot be re-declared
 *
 * The defect. Properties and parameters are resolved BY NAME everywhere after
 * the parser, so a second declaration silently stands in for the first:
 *   - `unlock(sig: Sig, sig: Sig)` compiled in all seven tiers to
 *     `<pk> OP_CHECKSIG OP_NIP`: only the SECOND argument is checked, the
 *     first is dropped unread, while the ABI still advertises two `sig`
 *     parameters. Executed at HEAD 7567e7dec on the real @bsv/sdk Spend
 *     (runar-testing runStatelessSigned): junk bytes as the first `sig` plus
 *     a valid signature as the second -> ACCEPTED; the valid signature as the
 *     first and junk as the second -> rejected;
 *   - `readonly a: bigint = 1n; readonly a: bigint = 2n;` compiled in six
 *     tiers (Go refused late through its IR rule), the FIRST initialiser
 *     baked, while the Python/Ruby native runtimes take the LAST;
 *   - a stateful contract with two `count` fields compiled in six tiers to
 *     an artifact with two `stateFields` both named `count` (indices 0 and 1,
 *     initial values 0 and 5).
 * A duplicate constructor parameter, or a duplicate uninitialised property,
 * was already refused, but only by the deploy-slot bijection rule with an
 * unrelated message; both are now named for what they are.
 *
 * The `--ir` half of CL-BUG-082 (duplicate property names in hand-written
 * IR) is NOT driven here: F-0164 part A already refuses it in all seven
 * loaders ("property '<name>' is declared more than once"), pinned by
 * ir-def-before-use.test.ts, and duplicate --ir method parameters are refused
 * by the required-fields rule ("<path>.name '<name>' duplicates ...").
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - the audit probes are refused with the shared sentence: duplicate
 *     public-method parameter (DupParam, verbatim), duplicate initialised
 *     readonly property (DupProp3, verbatim), one initialised and one
 *     uninitialised (DupProp4), a stateful duplicate state field, a duplicate
 *     constructor parameter, and a duplicate private-helper parameter;
 *   - a duplicate property and a duplicate method parameter on all nine
 *     source surfaces (the parser keeps both declarations and the validator
 *     refuses; a parser that collapsed them would show up as ACCEPTED here);
 *   - controls compile with one hex across all seven tiers: distinct
 *     parameters, a method parameter named like a property, the same
 *     parameter name in two different methods, and distinct initialised
 *     properties.
 * Review round 2 (parser-side bypasses of the same defect):
 *   - D1: a quoted, numeric or computed .runar.ts property name is refused by
 *     all seven TypeScript parsers with one sentence (MEMBER_NAME). The ts
 *     tier took `'count'` for a second state field, the go tier dropped it
 *     silently (different bytes); the other five refused it in their own
 *     words;
 *   - D2: a `static` .runar.ts property is dropped by all seven (it lived on
 *     as a contract property in ts / go / rust only). `readonly a` plus
 *     `static readonly a` compiles to the plain contract's hex everywhere,
 *     and a lone static read through `this.` is refused everywhere by the
 *     type checker. Dropping, not refusing, because
 *     f0193-ts-class-member-skip-parity.test.ts pins an unread
 *     `static readonly k` as compiling to its control's hex in all seven;
 *   - D3: a later `.runar.move` parameter named `contract` is the receiver
 *     spelling and is dropped by all seven Move parsers (the rust tier alone
 *     kept it as a real parameter);
 *   - constructor and private-helper duplicates on `.runar.py` and
 *     `.runar.sol`.
 *
 * What it does NOT prove:
 *   - D4 (a `.runar.go` parameter named like the receiver, or a `.runar.zig`
 *     parameter named `self` after the receiver): not addressed;
 *   - the exploit itself: a refused program has no script to execute (the
 *     pre-fix execution is recorded in the remediation report);
 *   - that accepted programs keep their pre-fix bytes (measured by a
 *     before/after sweep of tracked sources, recorded in the report);
 *   - names that collide only after a surface's case conversion
 *     (`pub_key` vs `pubKey`): that is the F017 identifier-collision rule.
 */

const PROP = (name: string) => `property '${name}' is already declared in this contract and cannot be re-declared`;
const PARAM = (name: string, method: string) =>
  `parameter '${name}' is already declared in method '${method}' and cannot be re-declared`;

const MEMBER_NAME = 'a class member name must be an identifier: quoted, numeric and computed member names are not supported';
const NO_PROPERTY = (name: string) => `Property '${name}' does not exist on the contract`;

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0176-'));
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

// Verbatim shape of the audit probe DupParam.runar.ts.
const DUP_PARAM = `import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';
class DupParam extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public unlock(sig: Sig, sig: Sig) { assert(checkSig(sig, this.pk)); }
}
`;

// Verbatim shape of the audit probe DupProp3.runar.ts.
const DUP_PROP3 = `import { SmartContract, assert } from 'runar-lang';
class DupProp3 extends SmartContract {
  readonly a: bigint = 1n;
  readonly a: bigint = 2n;
  constructor() { super(); }
  public unlock(x: bigint) { assert(x == this.a); }
}
`;

const DUP_PROP4 = `import { SmartContract, assert } from 'runar-lang';
class DupProp4 extends SmartContract {
  readonly a: bigint = 1n;
  readonly a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }
  public unlock(x: bigint) { assert(x == this.a); }
}
`;

const DUP_STATE = `import { StatefulSmartContract, assert } from 'runar-lang';
class DupState extends StatefulSmartContract {
  count: bigint = 0n;
  count: bigint = 5n;
  constructor() { super(); }
  public inc() { this.count = this.count + 1n; assert(true); }
}
`;

const DUP_CTOR = `import { SmartContract, assert } from 'runar-lang';
class DupCtor extends SmartContract {
  readonly a: bigint;
  constructor(a: bigint, a: bigint) { super(a); this.a = a; }
  public unlock(x: bigint) { assert(x == this.a); }
}
`;

const DUP_HELPER = `import { SmartContract, assert } from 'runar-lang';
class DupHelper extends SmartContract {
  readonly a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }
  private h(x: bigint, x: bigint): bigint { return x + 1n; }
  public unlock(x: bigint, y: bigint) { assert(this.h(x, y) == this.a); }
}
`;

// --- review round 2 ---------------------------------------------------------

// D1: a quoted, numeric or computed property name. The ts and go TypeScript
// parsers took `'count'` for a second state field (ts) or dropped it (go), to
// different bytes; the other five refused it, each with its own message.
const D1_STATE = `import { StatefulSmartContract, assert } from 'runar-lang';
class D1s extends StatefulSmartContract {
  count: bigint = 0n;
  'count': bigint = 5n;
  constructor() { super(); }
  public inc() { this.count = this.count + 1n; assert(true); }
}
`;
const d1 = (member: string) => `import { SmartContract, assert } from 'runar-lang';
class D1 extends SmartContract {
  readonly a: bigint = 1n;
${member}
  constructor() { super(); }
  public unlock(x: bigint) { assert(x == this.a); }
}
`;

// D2: a `static` property is not a contract property. The four hand-written
// TypeScript parsers already dropped it; ts / go / rust kept it as one, so
// `readonly a; static readonly a` was a duplicate there and compiled
// elsewhere, and a lone static read through `this.` compiled in three tiers
// and was refused in four. Now all seven drop it (the drop is what
// f0193-ts-class-member-skip-parity.test.ts pins for an unread static
// property, so refusing it would contradict that pin).
const D2_DUP = `import { SmartContract, assert } from 'runar-lang';
class D2 extends SmartContract {
  readonly a: bigint = 1n;
  static readonly a: bigint = 2n;
  constructor() { super(); }
  public unlock(x: bigint) { assert(x == this.a); }
}
`;
const D2_PLAIN = `import { SmartContract, assert } from 'runar-lang';
class D2 extends SmartContract {
  readonly a: bigint = 1n;
  constructor() { super(); }
  public unlock(x: bigint) { assert(x == this.a); }
}
`;
const D2_ONE = `import { SmartContract, assert } from 'runar-lang';
class D2one extends SmartContract {
  static readonly a: bigint = 2n;
  constructor() { super(); }
  public unlock(x: bigint) { assert(x == this.a); }
}
`;

// D3: a later Move parameter named `contract` (or `self`) is the receiver
// spelling. Six tiers dropped every such parameter; the rust Move parser
// dropped only the first and kept the later one as a real parameter
// (`7c009c77` against `009c`). Now all seven drop it.
const D3_MOVE = `module P {
    use runar::SmartContract;

    struct P {
        k: Int,
    }

    public fun unlock(contract: &P, x: Int, contract: Int) {
        assert!(x == contract.k, 0);
    }
}
`;
const D3_PLAIN = D3_MOVE.replace(', contract: Int)', ')');

// Constructor and helper duplicates on non-TS surfaces.
const PY_CTOR = `from runar import SmartContract, Bigint, public, assert_

class PyCtor(SmartContract):
    a: Bigint

    def __init__(self, a: Bigint, a: Bigint):
        super().__init__(a)
        self.a = a

    @public
    def unlock(self, x: Bigint):
        assert_(x == self.a)
`;
const PY_HELPER = `from runar import SmartContract, Bigint, public, assert_

class PyHelper(SmartContract):
    a: Bigint

    def __init__(self, a: Bigint):
        super().__init__(a)
        self.a = a

    def _h(self, x: Bigint, x: Bigint) -> Bigint:
        return x + 1

    @public
    def unlock(self, x: Bigint, y: Bigint):
        assert_(self._h(x, y) == self.a)
`;
const SOL_CTOR = `pragma runar ^0.1.0;

contract SolCtor is SmartContract {
    int immutable a;

    constructor(int _a, int _a) {
        a = _a;
    }

    function unlock(int x) public {
        require(x == a);
    }
}
`;
const SOL_HELPER = `pragma runar ^0.1.0;

contract SolHelper is SmartContract {
    int immutable a;

    constructor(int _a) {
        a = _a;
    }

    function h(int x, int x) private returns (int) {
        return x + 1;
    }

    function unlock(int x, int y) public {
        require(h(x, y) == a);
    }
}
`;

// --- nine surfaces: a stateful contract with an `increment(amount)` method --

/** `props` is the property block, `params` the parameter list of increment. */
const SURFACES: Record<string, (props: 'dup' | 'one', params: 'dup' | 'one') => string> = {
  'P.runar.ts': (props, params) => `import { StatefulSmartContract } from 'runar-lang';

class P extends StatefulSmartContract {
  count: bigint = 0n;
${props === 'dup' ? '  count: bigint = 5n;\n' : ''}
  constructor() { super(); }

  public increment(${params === 'dup' ? 'amount: bigint, amount: bigint' : 'amount: bigint'}): void {
    this.count = this.count + amount;
  }
}
`,
  'P.runar.sol': (props, params) => `pragma runar ^0.1.0;

contract P is StatefulSmartContract {
    int count = 0;
${props === 'dup' ? '    int count = 5;\n' : ''}
    function increment(${params === 'dup' ? 'int amount, int amount' : 'int amount'}) public {
        count = count + amount;
    }
}
`,
  'P.runar.move': (props, params) => `module P {
    use runar::StatefulSmartContract;

    resource struct P {
        count: &mut Int = 0,
${props === 'dup' ? '        count: &mut Int = 5,\n' : ''}    }

    public fun increment(contract: &mut P, ${params === 'dup' ? 'amount: Int, amount: Int' : 'amount: Int'}) {
        contract.count = contract.count + amount;
    }
}
`,
  // Go and Rust have no inline initialiser: init() sets one field, so a
  // duplicate field is also an uninitialised property (slot-bijection fires
  // too; the shared sentence must still be printed).
  'P.runar.go': (props, params) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.StatefulSmartContract
	Count runar.Int
${props === 'dup' ? '\tCount runar.Int\n' : ''}}

func (c *P) init() {
	c.Count = 0
}

func (c *P) Increment(${params === 'dup' ? 'amount runar.Int, amount runar.Int' : 'amount runar.Int'}) {
	c.Count = c.Count + amount
}
`,
  'P.runar.rs': (props, params) => `use runar::prelude::*;

#[runar::contract]
struct P {
    count: Int,
${props === 'dup' ? '    count: Int,\n' : ''}}

impl P {
    fn init(&mut self) {
        self.count = 0;
    }

    pub fn increment(&mut self, ${params === 'dup' ? 'amount: Int, amount: Int' : 'amount: Int'}) {
        self.count = self.count + amount;
    }
}
`,
  'P.runar.py': (props, params) => `from runar import StatefulSmartContract, Bigint, public

class P(StatefulSmartContract):
    count: Bigint = 0
${props === 'dup' ? '    count: Bigint = 5\n' : ''}
    @public
    def increment(self, ${params === 'dup' ? 'amount: Bigint, amount: Bigint' : 'amount: Bigint'}):
        self.count = self.count + amount
`,
  'P.runar.zig': (props, params) => `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,
${props === 'dup' ? '    count: i64 = 5,\n' : ''}
    pub fn increment(self: *P, ${params === 'dup' ? 'amount: i64, amount: i64' : 'amount: i64'}) void {
        self.count = self.count + amount;
    }
};
`,
  'P.runar.rb': (props, params) => `require 'runar'

class P < Runar::StatefulSmartContract
  prop :count, Bigint, default: 0
${props === 'dup' ? '  prop :count, Bigint, default: 5\n' : ''}
  runar_public ${params === 'dup' ? 'amount: Bigint, amount: Bigint' : 'amount: Bigint'}
  def increment(${params === 'dup' ? 'amount, amount' : 'amount'})
    @count = @count + amount
  end
end
`,
  'P.runar.java': (props, params) => `package p;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;

class P extends StatefulSmartContract {

    Bigint count = Bigint.ZERO;
${props === 'dup' ? '    Bigint count = Bigint.ONE;\n' : ''}
    @Public
    void increment(${params === 'dup' ? 'Bigint amount, Bigint amount' : 'Bigint amount'}) {
        this.count = this.count.plus(amount);
    }
}
`,
};

/** Each surface's spelling of the method name after the parser. */
const INCREMENT = 'increment';

interface Case {
  name: string;
  text: string;
  fileName: string;
  want: string;
}

const BAD: Case[] = [
  { name: 'DupParam (audit probe): unlock(sig: Sig, sig: Sig)', text: DUP_PARAM, fileName: 'DupParam.runar.ts', want: PARAM('sig', 'unlock') },
  { name: 'DupProp3 (audit probe): two initialised readonly a', text: DUP_PROP3, fileName: 'DupProp3.runar.ts', want: PROP('a') },
  { name: 'DupProp4: one initialised and one uninitialised a', text: DUP_PROP4, fileName: 'DupProp4.runar.ts', want: PROP('a') },
  { name: 'stateful duplicate state field count', text: DUP_STATE, fileName: 'DupState.runar.ts', want: PROP('count') },
  { name: 'duplicate constructor parameter', text: DUP_CTOR, fileName: 'DupCtor.runar.ts', want: PARAM('a', 'constructor') },
  { name: 'duplicate private-helper parameter', text: DUP_HELPER, fileName: 'DupHelper.runar.ts', want: PARAM('x', 'h') },
  { name: 'D1: stateful quoted duplicate state field', text: D1_STATE, fileName: 'D1s.runar.ts', want: MEMBER_NAME },
  { name: "D1: readonly 'a' after readonly a", text: d1("  readonly 'a': bigint = 2n;"), fileName: 'D1.runar.ts', want: MEMBER_NAME },
  { name: 'D1: double-quoted property name', text: d1('  readonly "b": bigint = 2n;'), fileName: 'D1.runar.ts', want: MEMBER_NAME },
  { name: 'D1: numeric property name', text: d1('  readonly 7: bigint = 2n;'), fileName: 'D1.runar.ts', want: MEMBER_NAME },
  { name: 'D1: computed property name', text: d1("  readonly ['b']: bigint = 2n;"), fileName: 'D1.runar.ts', want: MEMBER_NAME },
  { name: 'D2: a lone static property read through this.', text: D2_ONE, fileName: 'D2one.runar.ts', want: NO_PROPERTY('a') },
  { name: '.runar.py duplicate constructor parameter', text: PY_CTOR, fileName: 'PyCtor.runar.py', want: PARAM('a', 'constructor') },
  { name: '.runar.py duplicate helper parameter', text: PY_HELPER, fileName: 'PyHelper.runar.py', want: PARAM('x', 'h') },
  { name: '.runar.sol duplicate constructor parameter', text: SOL_CTOR, fileName: 'SolCtor.runar.sol', want: PARAM('a', 'constructor') },
  { name: '.runar.sol duplicate helper parameter', text: SOL_HELPER, fileName: 'SolHelper.runar.sol', want: PARAM('x', 'h') },
  ...Object.entries(SURFACES).flatMap(([fileName, src]): Case[] => [
    { name: `${fileName.slice(2)} duplicate property`, text: src('dup', 'one'), fileName, want: PROP('count') },
    { name: `${fileName.slice(2)} duplicate method parameter`, text: src('one', 'dup'), fileName, want: PARAM('amount', INCREMENT) },
  ]),
];

const GOOD: Case[] = [
  {
    name: 'distinct parameters',
    text: `import { SmartContract, assert } from 'runar-lang';
class Ok extends SmartContract {
  readonly a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }
  public unlock(x: bigint, y: bigint) { assert(x + y == this.a); }
}
`,
    fileName: 'Ok.runar.ts',
    want: '',
  },
  {
    name: 'a method parameter named like a property',
    text: `import { SmartContract, assert } from 'runar-lang';
class ParamEqProp extends SmartContract {
  readonly a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }
  public unlock(a: bigint) { assert(a == this.a); }
}
`,
    fileName: 'ParamEqProp.runar.ts',
    want: '',
  },
  {
    name: 'the same parameter name in two methods (and in a helper)',
    text: `import { SmartContract, assert } from 'runar-lang';
class TwoMethods extends SmartContract {
  readonly a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }
  private h(x: bigint): bigint { return x + 1n; }
  public one(x: bigint) { assert(this.h(x) == this.a); }
  public two(x: bigint) { assert(x == this.a); }
}
`,
    fileName: 'TwoMethods.runar.ts',
    want: '',
  },
  ...Object.entries(SURFACES).map(([fileName, src]): Case => ({
    name: `${fileName.slice(2)} distinct declarations`,
    text: src('one', 'one'),
    fileName,
    want: '',
  })),
];

/** Cases that must compile, in every tier, to the same script as a control. */
const SAME: Array<{ name: string; text: string; fileName: string; control: string }> = [
  { name: 'D2: readonly a plus static readonly a (the static one is dropped)', text: D2_DUP, fileName: 'D2.runar.ts', control: D2_PLAIN },
  { name: 'D3: a later Move parameter named contract is the receiver (dropped)', text: D3_MOVE, fileName: 'P.runar.move', control: D3_PLAIN },
];

describe('F-0176: duplicate property and parameter names are refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const r = judge(off ? foldOff(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(c.want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : 'ACCEPTED';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of SAME) {
    it(`accepted with the control's hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const control = write(c.control, c.fileName);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const ref = compileHex(t, control);
          if (want === '') want = ref;
          expect(ref, `${tier.id} control agrees with the first tier (fold ${off ? 'off' : 'on'})`).toBe(want);
          const r = judge(t, path);
          got[tier.id] = r.verdict === 'accepted' ? (compileHex(t, path) === want ? 'same' : 'differs') : `refused: ${r.diag.slice(-200)}`;
        }
        expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }

  for (const c of GOOD) {
    it(`accepted with one hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      for (const off of [false, true]) {
        const hexes: Record<string, string> = {};
        for (const tier of TIERS) {
          const hex = compileHex(off ? foldOff(tier) : tier, path);
          expect(hex.length, `${tier.id} control produced no hex`).toBeGreaterThan(0);
          hexes[tier.id] = hex;
        }
        expect(new Set(Object.values(hexes)).size, `all tiers agree on the control (fold ${off ? 'off' : 'on'})`).toBe(1);
      }
    }, 900_000);
  }
});
