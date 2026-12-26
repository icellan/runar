import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildSourceTiers, buildIrTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0171 (CL-BUG-059) — a write to a compiler-injected parameter is refused by
 * every tier, with ONE shared diagnostic:
 *
 *   cannot assign to compiler-injected parameter '<name>'; it is read-only
 *
 * The defect. A StatefulSmartContract public method receives an implicit
 * `txPreimage` parameter. The compiler checks it with checkPreimage at method
 * entry, and the auto-injected state continuation reads it again at exit
 * (`extractOutputHash(txPreimage)` against the hash of the outputs it builds).
 * The readonly-write rule covers only DECLARED readonly properties, so
 * `this.txPreimage = fake` lowered to `update_prop txPreimage`, and stack
 * lowering fed `fake` to every later read, the continuation check included.
 * The audit probe PreSwapB (verbatim below) compiled at HEAD b3831f61f in six
 * tiers to one script (Go alone refused, late, through its IR-validation
 * pass). Executed on @bsv/sdk Spend at HEAD: the attacker submits the honest
 * transaction's preimage as `fake` and spends the UTXO in a different
 * transaction that pays the whole amount to `OP_TRUE`; the script ACCEPTS
 * (CL-BUG-059 recorded the same verdict from bitcoin-sv policy and consensus
 * on the byte-identical script). The covenant is void.
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - both audit probes, verbatim, are refused with the shared sentence naming
 *     'txPreimage': WBare (`txPreimage = fake`, bare) and PreSwapB
 *     (`this.txPreimage = fake`);
 *   - every other spelling of the write is refused the same way: compound
 *     `+=`, a write in a private helper called under an `if`, a write in a
 *     loop body, a write in the constructor (which also let an otherwise
 *     unused constructor parameter pass the "does not initialise any property"
 *     check), and the qualified write on all nine surfaces (`.runar.zig` both
 *     as `self.txPreimage` and as `ctx.txPreimage` on the StatefulContext
 *     parameter), plus the bare write on every surface where a bare
 *     assignment is a write (`.runar.go/.rs/.sol/.move/.zig/.java`) and the
 *     compound bare write on `.runar.py` / `.runar.rb`;
 *   - the other compiler-injected parameters are refused too: `_newAmount`,
 *     `_changePKH`, `_changeAmount`, `_serialisedOutputs`,
 *     `_prevOutScript_<n>`, bare and through `this.`;
 *   - no refusal carries F-0030's hint ("Write the property with its
 *     qualified name"), which for this name would point at the exploit;
 *   - controls compile with one hex across all seven tiers: stateful READS of
 *     `this.txPreimage` (and `ctx.txPreimage` / `self.tx_preimage` on their
 *     surfaces), and a stateless contract that declares and READS its own
 *     `txPreimage` parameter (not injected there; rebinding it is refused by
 *     the older checked-preimage rule, so a rebind is not a control).
 * What it does NOT prove:
 *   - the exploit itself: a refused program has no script to execute. The
 *     attack was executed on the pre-fix bytes and is recorded in the
 *     remediation report, not pinned here;
 *   - that accepted programs keep their pre-fix bytes (measured by a
 *     before/after byte sweep of every tracked source and recorded in the
 *     remediation report);
 *   - `.runar.py` / `.runar.rb` PLAIN bare `tx_preimage = fake`: on those
 *     surfaces it DECLARES a local, which the reserved-name rule already
 *     refuses with its own sentence. Pinned below as that named exception;
 *   - `--ir` beyond the binding-name shape below. `update_prop txPreimage`
 *     was already refused by every loader WHEN the IR declares no property
 *     of that name ("assigns to undeclared property"); with a declared
 *     mutable property of that name it is accepted, and stack lowering gives
 *     the colliding parameter its own `__param_` slot (byte-identical to a
 *     neutral property name), so it does not alias.
 *
 * The `--ir` lane. A bare write lowers to a binding NAMED like the parameter
 * (`txPreimage = load_const @ref:tK`), and every later `load_param
 * txPreimage` -- the continuation check's included -- resolves to that
 * binding. The IR driven here is the frontend's own ANF of an honest
 * stateful contract with such a binding spliced in just before the
 * auto-injected epilogue (top level, in a then-arm, in an else-arm, in a loop
 * body, and one named `_newAmount`). Measured at HEAD b3831f61f: every one of
 * those IRs was ACCEPTED by ts/go/rust/python/ruby/java (the top-level one is
 * the exploit: its script accepts a spend whose outputs differ from the ones
 * the checked preimage commits to). Proven here, per IR tier: each is refused
 * with the shared sentence; the unmodified IR still compiles to one hex; a
 * binding named `_prevOutScript_1` plus a trailing newline is refused by every
 * tier as a reserved name (control characters separate internal map keys); and
 * a binding whose name only LOOKS injected (`_prevOutScript_1x`) is accepted by
 * every tier with the hex of a neutral name (the name predicate is one rule in
 * every tier, end-of-string anchored).
 * Not proven: a stateless contract's own `txPreimage` parameter rebound in
 * IR (legal there, not driven).
 */

const SENTENCE = (name: string) => `cannot assign to compiler-injected parameter '${name}'; it is read-only`;
const F0030_HINT = 'Write the property with its qualified name';
const RESERVED = "'txPreimage' is reserved for compiler-generated names and cannot be used as an identifier";

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0171-'));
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

// Verbatim: runar-audit/claude/probes/E-EXEC/p059/WBare.runar.ts
const WBARE = `import { StatefulSmartContract, assert, ByteString, Ripemd160 } from 'runar-lang';
export class WBare extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public inc(fake: ByteString, n: bigint, pkh: Ripemd160) {
    this.count = this.count + 1n;
    txPreimage = fake;
    assert(true);
  }
}
`;

// Verbatim: runar-audit/claude/probes/E-EXEC/p059/PreSwapB.runar.ts
const PRESWAPB = `import { StatefulSmartContract, assert, SigHashPreimage, ByteString } from 'runar-lang';
export class PreSwapB extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public inc(fake: ByteString) {
    this.count = this.count + 1n;
    this.txPreimage = fake;
    assert(true);
  }
}
`;

const ts = (body: string, opts: { extra?: string; params?: string; ctor?: string; ctorParams?: string } = {}) =>
  `import { StatefulSmartContract, assert, ByteString, Ripemd160, extractAmount } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint${opts.ctorParams ?? ''}) { super(count); this.count = count;${opts.ctor ?? ''} }
${opts.extra ?? ''}
  public inc(${opts.params ?? 'fake: ByteString, x: bigint'}) {
    this.count = this.count + 1n;
${body}
    assert(x >= 0n);
  }
}
`;

const SOL = (stmt: string) => `pragma runar ^0.1.0;

contract Probe is StatefulSmartContract {
    bigint count;

    constructor(bigint _count) {
        count = _count;
    }

    function inc(ByteString fake) public {
        this.count = this.count + 1;
        ${stmt}
    }
}
`;

const MOVE = (stmt: string) => `module Probe {
    resource struct Probe {
        count: &mut bigint,
    }

    public fun inc(contract: &mut Probe, fake: ByteString) {
        contract.count = contract.count + 1;
        ${stmt}
    }
}
`;

const GO = (stmt: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Probe struct {
	runar.StatefulSmartContract
	Count runar.Bigint
}

func (c *Probe) Inc(fake runar.ByteString) {
	c.Count = c.Count + 1
	${stmt}
}
`;

const RS = (stmt: string) => `use runar::prelude::*;

#[runar::contract]
pub struct Probe {
    pub count: Bigint,
    pub tx_preimage: SigHashPreimage,
}

impl Probe {
    pub fn inc(&mut self, fake: ByteString) {
        self.count = self.count + 1;
        ${stmt}
    }
}
`;

const PY = (stmt: string) => `from runar import StatefulSmartContract, Bigint, ByteString, public


class Probe(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def inc(self, fake: ByteString):
        self.count = self.count + 1
        ${stmt}
`;

const RB = (stmt: string) => `require 'runar'

class Probe < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public fake: ByteString
  def inc(fake)
    @count = @count + 1
    ${stmt}
  end
end
`;

const ZIG = (stmt: string) => `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,

    pub fn init(count: i64) Probe {
        return .{ .count = count };
    }

    pub fn inc(self: *Probe, ctx: runar.StatefulContext, fake: runar.ByteString) void {
        self.count = self.count + 1;
        ${stmt}
    }
};
`;

const JAVA = (stmt: string) => `package p;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;
import runar.lang.types.ByteString;

class Probe extends StatefulSmartContract {
    Bigint count;

    Probe(Bigint count) {
        super(count);
        this.count = count;
    }

    @Public
    void inc(ByteString fake) {
        this.count = this.count.plus(Bigint.of(1L));
        ${stmt}
    }
}
`;

interface Case {
  name: string;
  text: string;
  fileName: string;
  /** The exact sentence every tier must print. */
  want: string;
}

const tsCase = (name: string, text: string, want = SENTENCE('txPreimage')): Case => ({
  name,
  text,
  fileName: 'Probe.runar.ts',
  want,
});

const BAD: Case[] = [
  { name: 'WBare (audit probe, verbatim): txPreimage = fake', text: WBARE, fileName: 'WBare.runar.ts', want: SENTENCE('txPreimage') },
  { name: 'PreSwapB (audit probe, verbatim): this.txPreimage = fake', text: PRESWAPB, fileName: 'PreSwapB.runar.ts', want: SENTENCE('txPreimage') },
  tsCase('compound this.txPreimage += fake', ts('    this.txPreimage += fake;')),
  tsCase(
    'write in a private helper called under an if',
    ts('    if (x > 0n) {\n      this.swap(fake);\n    }', {
      extra: '  private swap(p: ByteString): void {\n    this.txPreimage = p;\n  }',
    }),
  ),
  tsCase('write in a loop body', ts('    for (let i = 0n; i < 2n; i++) {\n      this.txPreimage = fake;\n    }')),
  tsCase('write in the constructor', ts('', { ctorParams: ', fake: ByteString', ctor: ' this.txPreimage = fake;', params: 'x: bigint' })),
  tsCase('bare _newAmount = x', ts('    _newAmount = x;'), SENTENCE('_newAmount')),
  tsCase('this._newAmount = x', ts('    this._newAmount = x;'), SENTENCE('_newAmount')),
  tsCase('bare _changeAmount += x', ts('    _changeAmount += x;'), SENTENCE('_changeAmount')),
  tsCase('bare _changePKH = pkh', ts('    _changePKH = pkh;', { params: 'fake: ByteString, x: bigint, pkh: Ripemd160' }), SENTENCE('_changePKH')),
  tsCase('bare _serialisedOutputs = fake', ts('    _serialisedOutputs = fake;'), SENTENCE('_serialisedOutputs')),
  tsCase('bare _prevOutScript_0 = fake', ts('    _prevOutScript_0 = fake;'), SENTENCE('_prevOutScript_0')),
  // The qualified write on all nine surfaces.
  { name: '.runar.sol this.txPreimage = fake', text: SOL('this.txPreimage = fake;'), fileName: 'Probe.runar.sol', want: SENTENCE('txPreimage') },
  { name: '.runar.sol txPreimage = fake (bare)', text: SOL('txPreimage = fake;'), fileName: 'Probe.runar.sol', want: SENTENCE('txPreimage') },
  { name: '.runar.move contract.tx_preimage = fake', text: MOVE('contract.tx_preimage = fake;'), fileName: 'Probe.runar.move', want: SENTENCE('txPreimage') },
  { name: '.runar.move tx_preimage = fake (bare)', text: MOVE('tx_preimage = fake;'), fileName: 'Probe.runar.move', want: SENTENCE('txPreimage') },
  { name: '.runar.go c.TxPreimage = fake', text: GO('c.TxPreimage = fake'), fileName: 'Probe.runar.go', want: SENTENCE('txPreimage') },
  { name: '.runar.go txPreimage = fake (bare)', text: GO('txPreimage = fake'), fileName: 'Probe.runar.go', want: SENTENCE('txPreimage') },
  { name: '.runar.rs self.tx_preimage = fake', text: RS('self.tx_preimage = fake;'), fileName: 'Probe.runar.rs', want: SENTENCE('txPreimage') },
  { name: '.runar.rs tx_preimage = fake (bare)', text: RS('tx_preimage = fake;'), fileName: 'Probe.runar.rs', want: SENTENCE('txPreimage') },
  { name: '.runar.py self.tx_preimage = fake', text: PY('self.tx_preimage = fake'), fileName: 'Probe.runar.py', want: SENTENCE('txPreimage') },
  { name: '.runar.py self.tx_preimage += fake', text: PY('self.tx_preimage += fake'), fileName: 'Probe.runar.py', want: SENTENCE('txPreimage') },
  { name: '.runar.py tx_preimage += fake (bare compound)', text: PY('tx_preimage += fake'), fileName: 'Probe.runar.py', want: SENTENCE('txPreimage') },
  { name: '.runar.rb @tx_preimage = fake', text: RB('@tx_preimage = fake'), fileName: 'Probe.runar.rb', want: SENTENCE('txPreimage') },
  { name: '.runar.rb @tx_preimage += fake', text: RB('@tx_preimage += fake'), fileName: 'Probe.runar.rb', want: SENTENCE('txPreimage') },
  { name: '.runar.rb tx_preimage += fake (bare compound)', text: RB('tx_preimage += fake'), fileName: 'Probe.runar.rb', want: SENTENCE('txPreimage') },
  { name: '.runar.zig self.txPreimage = fake', text: ZIG('self.txPreimage = fake;'), fileName: 'Probe.runar.zig', want: SENTENCE('txPreimage') },
  { name: '.runar.zig ctx.txPreimage = fake', text: ZIG('ctx.txPreimage = fake;'), fileName: 'Probe.runar.zig', want: SENTENCE('txPreimage') },
  { name: '.runar.zig ctx.txPreimage[0] = fake', text: ZIG('ctx.txPreimage[0] = fake;'), fileName: 'Probe.runar.zig', want: SENTENCE('txPreimage') },
  { name: '.runar.zig txPreimage = fake (bare)', text: ZIG('txPreimage = fake;'), fileName: 'Probe.runar.zig', want: SENTENCE('txPreimage') },
  { name: '.runar.java this.txPreimage = fake', text: JAVA('this.txPreimage = fake;'), fileName: 'Probe.runar.java', want: SENTENCE('txPreimage') },
  { name: '.runar.java txPreimage = fake (bare)', text: JAVA('txPreimage = fake;'), fileName: 'Probe.runar.java', want: SENTENCE('txPreimage') },
  // Named exception: on these two surfaces a plain bare assignment DECLARES a
  // local, and the reserved-name rule refuses the declaration.
  { name: '.runar.py tx_preimage = fake (declares a local)', text: PY('tx_preimage = fake'), fileName: 'Probe.runar.py', want: RESERVED },
  { name: '.runar.rb tx_preimage = fake (declares a local)', text: RB('tx_preimage = fake'), fileName: 'Probe.runar.rb', want: RESERVED },
];

// --ir lane --------------------------------------------------------------

/** The frontend's own fold-OFF ANF for an accepted source. */
function irOf(source: string, fileName: string): string {
  const r = compile(source, { fileName, disableConstantFolding: true });
  if (!r.success || !r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return toWire(r.anf);
}

function toWire(anf: unknown): string {
  return JSON.stringify(anf, (k, v: unknown) => {
    if (k === 'sourceLoc') return undefined;
    if (typeof v === 'bigint') {
      if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(v);
      return `${v}n`;
    }
    return v;
  });
}

const IR_TIERS = buildIrTiers();

const STATELESS_OWN_PARAM = `import { SmartContract, assert, SigHashPreimage, checkPreimage, extractAmount } from 'runar-lang';

export class Probe extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public go(txPreimage: SigHashPreimage) {
    assert(checkPreimage(txPreimage));
    assert(extractAmount(txPreimage) >= this.k);
  }
}
`;

const GOOD: Case[] = [
  { name: 'stateful read of this.txPreimage', text: ts('    assert(extractAmount(this.txPreimage) >= x);'), fileName: 'Probe.runar.ts', want: '' },
  { name: 'stateless contract with its own txPreimage parameter', text: STATELESS_OWN_PARAM, fileName: 'Probe.runar.ts', want: '' },
  {
    name: '.runar.zig read of ctx.txPreimage',
    text: ZIG('runar.assert(runar.extractAmount(ctx.txPreimage) >= 0);'),
    fileName: 'Probe.runar.zig',
    want: '',
  },
  {
    name: '.runar.py read of self.tx_preimage',
    text: PY('assert_(extract_amount(self.tx_preimage) >= 0)').replace(
      'from runar import StatefulSmartContract, Bigint, ByteString, public',
      'from runar import StatefulSmartContract, Bigint, ByteString, public, assert_, extract_amount',
    ),
    fileName: 'Probe.runar.py',
    want: '',
  },
];

describe('F-0171: a write to a compiler-injected parameter is refused by every tier', () => {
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
              ? r.diag.includes(c.want) && !r.diag.includes(F0030_HINT)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : 'ACCEPTED';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of GOOD) {
    it(`accepted with one hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      for (const off of [false, true]) {
        const hexes = new Set<string>();
        for (const tier of TIERS) {
          const hex = compileHex(off ? foldOff(tier) : tier, path);
          expect(hex.length, `${tier.id} control produced no hex`).toBeGreaterThan(0);
          hexes.add(hex);
        }
        expect(hexes.size, `all tiers agree on the control (fold ${off ? 'off' : 'on'})`).toBe(1);
      }
    }, 900_000);
  }
});

describe('F-0171: an IR binding named like a compiler-injected parameter is refused by every --ir tier', () => {
  type Binding = { name: string; value: Record<string, unknown> };
  type Ir = { methods: Array<{ name: string; body: Binding[] }> };

  // The frontend's own ANF of an honest stateful contract (fold OFF).
  const HONEST = (): Ir =>
    JSON.parse(irOf(ts('    assert(extractAmount(this.txPreimage) >= x);'), 'Probe.runar.ts')) as Ir;

  /**
   * Splice `bindings` into `inc` just before the auto-injected epilogue,
   * which opens with `load_param txPreimage; extractAmount(..)` two bindings
   * ahead of the first `load_param _newAmount`.
   */
  const spliced = (wrap: (b: Binding[]) => Binding[], inner: Binding[]): string => {
    const ir = HONEST();
    const body = ir.methods.find((m) => m.name === 'inc')!.body;
    const na = body.findIndex((b) => b.value.kind === 'load_param' && b.value.name === '_newAmount');
    const at = na - 2;
    expect(body[at]!.value, 'epilogue opens with load_param txPreimage').toEqual({ kind: 'load_param', name: 'txPreimage' });
    body.splice(at, 0, ...wrap(inner));
    return JSON.stringify(ir);
  };
  const bind = (name: string, param = 'fake'): Binding[] => [
    { name: 't900', value: { kind: 'load_param', name: param } },
    { name, value: { kind: 'load_const', value: '@ref:t900' } },
  ];
  const TRUE: Binding = { name: 't901', value: { kind: 'load_const', value: true } };
  const flat = (b: Binding[]) => b;
  const inThen = (b: Binding[]) => [TRUE, { name: 't902', value: { kind: 'if', cond: 't901', then: b, else: [] } }];
  const inElse = (b: Binding[]) => [TRUE, { name: 't902', value: { kind: 'if', cond: 't901', then: [], else: b } }];
  const inLoop = (b: Binding[]) => [
    { name: 't902', value: { kind: 'loop', count: 1, body: b, iterVar: 'i900', start: 0, step: 1 } },
  ];

  const IR_BAD: Array<{ name: string; ir: () => string; want: string }> = [
    { name: 'txPreimage binding before the epilogue (the exploit)', ir: () => spliced(flat, bind('txPreimage')), want: SENTENCE('txPreimage') },
    { name: 'txPreimage binding in a then-arm', ir: () => spliced(inThen, bind('txPreimage')), want: SENTENCE('txPreimage') },
    { name: 'txPreimage binding in an else-arm', ir: () => spliced(inElse, bind('txPreimage')), want: SENTENCE('txPreimage') },
    { name: 'txPreimage binding in a loop body', ir: () => spliced(inLoop, bind('txPreimage')), want: SENTENCE('txPreimage') },
    { name: '_newAmount binding before the epilogue', ir: () => spliced(flat, bind('_newAmount', 'x')), want: SENTENCE('_newAmount') },
  ];

  it('has all seven IR tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  // Not an injected name (the predicate is end-anchored), but a control
  // character is reserved in every IR name position.
  IR_BAD.push({
    name: 'a binding named `_prevOutScript_1` + trailing newline',
    ir: () => spliced(flat, bind('_prevOutScript_1\n')),
    want: `'_prevOutScript_1\n' is reserved for compiler-generated names and cannot be used as an identifier`,
  });

  for (const c of IR_BAD) {
    it(`refused: ${c.name}`, () => {
      const text = c.ir();
      const path = write(text, 'probe.ir.json');
      const got: Record<string, string> = {};
      for (const tier of IR_TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict === 'rejected'
            ? r.diag.includes(c.want)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
            : 'ACCEPTED';
      }
      expect(got).toEqual(Object.fromEntries(IR_TIERS.map((t) => [t.id, 'rejected'])));
    }, 900_000);
  }

  it('accepted with one hex: the frontend ANF of an honest stateful contract', () => {
    const path = write(irOf(ts('    assert(extractAmount(this.txPreimage) >= x);'), 'Probe.runar.ts'), 'control.ir.json');
    const hexes = new Set<string>();
    for (const tier of IR_TIERS) hexes.add(compileHex(tier, path));
    expect(hexes.size, 'all IR tiers agree on the control').toBe(1);
  }, 900_000);

  it('accepted with a neutral name\'s hex: a binding named `_prevOutScript_1x`', () => {
    const odd = write(spliced(flat, bind('_prevOutScript_1x')), 'lookalike.ir.json');
    const neutral = write(spliced(flat, bind('zz900')), 'neutral.ir.json');
    const got: Record<string, string> = {};
    for (const tier of IR_TIERS) got[tier.id] = compileHex(tier, odd) === compileHex(tier, neutral) ? 'same' : 'differs';
    expect(got).toEqual(Object.fromEntries(IR_TIERS.map((t) => [t.id, 'same'])));
  }, 900_000);
});
