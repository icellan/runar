import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

/**
 * F-0034 — a write whose target is not something that can be written is
 * refused by every tier, on every surface.
 *
 * ANF lowering writes exactly three target kinds: a local or parameter, a
 * contract property (`this.x`) and a FixedArray property element
 * (`this.arr[i]`). Every other assignment target -- a conditional, an array
 * pattern, a call, an arithmetic expression, a literal -- was lowered as a READ
 * of the target: the value was computed, the write was discarded, and when
 * that was the method's only state write the method got no state
 * continuation at all. The audit executed two of these as stateful spends
 * that paid the whole UTXO to an arbitrary output (DYN-17, DYN-32):
 *
 *   [this.a, this.b] = [this.b, this.a];      // .runar.ts
 *   c ? @a : @b = 5                           // .runar.rb
 *
 * Measured before the fix with the same harness (hex length in bytes; the
 * honest `this.a = this.b + x` control is 685):
 *
 *   .ts  [this.a, this.b] = [this.b, this.a]  491  ts python ruby java
 *   .ts  (c ? this.a : this.b) = 5n           490  ts go python ruby java
 *   .ts  (this.a + 0n)++                      483  ts go python zig ruby java
 *   .rb  c ? @a : @b = 5                      490  ts go rust python ruby java
 *   .py  x + self.b = 5                       488  ts go rust python ruby java
 *   .sol (a + 0)++                            483  all seven
 *   .ts  this = 5n                            484  zig only
 *
 * so the reviewer's five-tier scope was too narrow: Go accepted most shapes
 * and Zig accepted the `++` / `--` ones. Zig refused the assignment shapes
 * only by accident: its `Assign` node carries a NAME, so its nine surface
 * parsers collapsed any such target to a local called "unknown", which failed
 * unlocated in stack lowering -- and compiled, dropping the write, as soon as
 * the method declared a local named `unknown` (the `unknown local` rows).
 *
 * The rule now lives in each tier's type checker, next to the F-024 and
 * F-0030 write checks, on the assignment statement and on the `++` / `--`
 * operand (Zig: in its surface parsers for the assignment, for the reason
 * above, and in its type checker for `++` / `--`).
 *
 * Revision 1 -- an OVER-INDEXED FixedArray element. `this.arr[i]` on a 1-D
 * `arr` is a bigint; `this.arr[i][0n] = 5n` indexes it, which is not an
 * lvalue. The first version of the rule let every index chain through
 * ("the validator checks the root"): the root was checked, the depth was not.
 * The r1 review measured it on its own probes (hex bytes; control 682):
 *
 *   .ts  this.arr[0n][0n] = 5n   696  ts go rust python   (write dropped)
 *   .ts  this.arr[x][0n] = 5n    505  ts go rust python   (no continuation)
 *   .zig self.table[i][0] = 5;   523  ts go rust python   481 zig
 *   any of them on Zig           477 / 481                (no continuation)
 *
 * and the red run of the rows below, before this revision, showed the same
 * verdicts: ts, go, rust, python and zig ACCEPTED every plain-`=` row; Ruby
 * and Java refused late, in stack lowering ("call to unknown function
 * '__array_access'"), Ruby without a location.
 *
 * Each type checker now refuses an index-chain target that is deeper than
 * the declared FixedArray nesting of its root property (Zig: in its type
 * checker too, since the parser has no types; its property node now records
 * the nesting depth). A chain whose root is not a FixedArray property keeps
 * the validator's N-002 diagnostic.
 *
 * What this proves, per row and per tier:
 *   - REFUSED rows: all seven tiers reject, and each tier's diagnostic is
 *     either the shared sentence ("Invalid assignment target") or, where the
 *     tier's surface parser never builds an assignment node for that spelling,
 *     that tier's own earlier refusal. Which of the two is PINNED per row
 *     (`own`), so a tier that stops reaching the rule shows up;
 *   - the audit's own probes (DYN-17, DYN-32, E-SLICE-03 #5, E-SLICE-05 #5,
 *     E-SLICE-07 #6, E-SLICE-09), verbatim, no longer compile in any tier;
 *   - the two shapes named by the finding carry a `file:line:column` location
 *     in all seven tiers;
 *   - KEEP rows still compile, to one hex across all seven tiers: plain and
 *     compound writes and `++` on a property, a local, a parameter and a
 *     FixedArray element (literal and runtime index, 1-D on four surfaces
 *     and the 2-D `this.grid[0][0] = v`), and a parenthesised property target
 *     on the surfaces where all seven accepted it before.
 * What it does NOT prove:
 *   - anything about EXECUTION: this is a compile-time refusal gate. The
 *     missing continuation was executed in the audit, not here;
 *   - that the KEEP rows keep their pre-fix bytes. That was measured for this
 *     change (verdict and hex of all 1590 `*.runar.*` files under
 *     conformance/ and examples/, before and after, in all seven tiers: no
 *     difference) and is recorded in the remediation report, not pinned here;
 *   - an `--ir` input: ANF JSON has no assignment statement;
 *   - `self = 5` on `.runar.py` / `.runar.rb`. A first plain assignment to a
 *     bare name DECLARES a local on those surfaces, so some tiers bind a
 *     local called `self` and others refuse; it is an identifier target, not
 *     a non-lvalue, and is left to its own item;
 *   - a parenthesised property target (`(this.a) = 5n`) on `.runar.ts`,
 *     `.runar.go` and `.runar.py`: some tiers' parsers refuse it and the rest
 *     compile it as the plain write. A real write, not a dropped one; the
 *     parity gap predates this change and is not pinned here;
 *   - a VALID write to a FixedArray nested three levels deep. The
 *     over-indexed `this.cube[0][1][0][0] = v` is a refused row here, but the
 *     in-bounds `this.cube[0][1][0] = v` is NOT a control: Zig compiles it to
 *     483 bytes against 734 on the other six (before and after this change),
 *     i.e. that tier drops a valid 3-D write. A real lvalue, so not this
 *     rule; it is reported for its own item;
 *   - the `.runar.java` surface for FixedArray rows: it has no FixedArray
 *     spelling (docs/formats/java.md);
 *   - Zig on `({ a: this.a } = { a: 5n })`: its `.runar.ts` parser does not
 *     terminate on that input (before and after this change), so the row is
 *     left out -- a hang is not a verdict.
 */

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0034-'));
let n = 0;

function write(text: string, fileName: string): string {
  const dir = mkdtempSync(join(TMP, `c${n++}-`));
  const path = join(dir, fileName);
  writeFileSync(path, text);
  return path;
}

// One stateful contract per surface: properties `a` and `b`, one public
// method taking a bigint `x` and a boolean, whose body is the probe.
const ts = (body: string) => `import { StatefulSmartContract, assert, abs } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
  public m(x: bigint, c: boolean) {
${body}
    assert(x >= 0n);
  }
}
`;
const py = (body: string) => `from runar import StatefulSmartContract, Bigint, public, assert_, abs


class Probe(StatefulSmartContract):
    a: Bigint
    b: Bigint

    def __init__(self, a: Bigint, b: Bigint):
        super().__init__(a, b)
        self.a = a
        self.b = b

    @public
    def m(self, x: Bigint, c: bool):
${body}
        assert_(x >= 0)
`;
const rb = (body: string) => `require 'runar'

class Probe < Runar::StatefulSmartContract
  prop :a, Bigint
  prop :b, Bigint

  def initialize(a, b)
    super(a, b)
    @a = a
    @b = b
  end

  runar_public x: Bigint, c: Boolean
  def m(x, c)
${body}
    assert x >= 0
  end
end
`;
const go = (body: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Probe struct {
	runar.StatefulSmartContract
	A runar.Bigint
	B runar.Bigint
}

func (c *Probe) M(x runar.Bigint, f runar.Bool) {
${body}
	runar.Assert(x >= 0)
}
`;
const rs = (body: string) => `use runar::prelude::*;

#[runar::contract]
pub struct Probe {
    pub a: Bigint,
    pub b: Bigint,
}

impl Probe {
    pub fn m(&mut self, x: Bigint, c: bool) {
${body}
        assert!(x >= 0);
    }
}
`;
const zig = (body: string) => `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.StatefulSmartContract;

    a: i64 = 0,
    b: i64 = 0,

    pub fn init(a: i64, b: i64) Probe {
        return .{ .a = a, .b = b };
    }

    pub fn m(self: *Probe, x: i64, c: bool) void {
${body}
        runar.assert(x >= 0);
    }
};
`;
const sol = (body: string) => `pragma runar ^0.1.0;

contract Probe is StatefulSmartContract {
    bigint a;
    bigint b;

    constructor(bigint _a, bigint _b) {
        a = _a;
        b = _b;
    }

    function m(bigint x, bool c) public {
${body}
        require(x >= 0);
    }
}
`;
const move = (body: string) => `module Probe {
    resource struct Probe {
        a: &mut bigint,
        b: &mut bigint,
    }

    public fun m(contract: &mut Probe, x: bigint, c: bool) {
${body}
        assert!(x >= 0, 0);
    }
}
`;
const java = (body: string) => `package runar.examples;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.*;

class Probe extends StatefulSmartContract {
    Bigint a;
    Bigint b;

    Probe(Bigint a, Bigint b) {
        super(a, b);
        this.a = a;
        this.b = b;
    }

    @Public
    void m(Bigint x, boolean c) {
${body}
        assertThat(x.ge(Bigint.ZERO));
    }
}
`;
const tsRaw = (members: string, ctorExtra = '') => `import { StatefulSmartContract, assert, abs } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b;${ctorExtra} }
${members}
}
`;
const tsArr = (body: string) => `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  arr: FixedArray<bigint, 3> = [0n, 0n, 0n];
  constructor() { super(); }
  public m(x: bigint) {
${body}
    assert(x >= 0n);
  }
}
`;

// Revision 1 (over-indexed FixedArray element): one more index than the root
// property's declared FixedArray nesting. `this.arr[i]` is a bigint; indexing
// it is not an lvalue. A 1-D array per surface and the 2-D Grid2x2 shape.
const tsGrid = (body: string) => `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  grid: FixedArray<FixedArray<bigint, 2>, 2> = [[0n, 0n], [0n, 0n]];
  constructor() { super(); }
  public m(v: bigint) {
${body}
    assert(v >= 0n);
  }
}
`;
const zigTab = (body: string) => `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.StatefulSmartContract;

    table: [4]i64 = .{ 0, 0, 0, 0 },

    pub fn init() Probe {
        return .{};
    }

    pub fn m(self: *Probe, i: i64) void {
${body}
        runar.assert(i >= 0);
    }
};
`;
const rbTab = (body: string) => `require 'runar'

class Probe < Runar::StatefulSmartContract
  prop :table, FixedArray[Bigint, 4], default: [0, 0, 0, 0]

  def initialize
    super()
  end

  runar_public i: Bigint
  def m(i)
${body}
    assert i >= 0
  end
end
`;
const goTab = (body: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Probe struct {
	runar.StatefulSmartContract
	Table [4]runar.Int
}

func (c *Probe) init() {
	c.Table = [4]runar.Int{0, 0, 0, 0}
}

func (c *Probe) M(i runar.Int) {
${body}
	runar.Assert(i >= 0)
}
`;
const pyTab = (body: string) => `from runar import (
    StatefulSmartContract, Bigint, FixedArray,
    public, assert_,
)


class Probe(StatefulSmartContract):
    table: FixedArray[Bigint, 4] = [0, 0, 0, 0]

    def __init__(self):
        super().__init__()

    @public
    def m(self, i: Bigint):
${body}
        assert_(i >= 0)
`;
const rsTab = (body: string) => `use runar::prelude::*;

#[runar::stateful_contract]
pub struct Probe {
    pub table: [Bigint; 4],
    pub tx_preimage: SigHashPreimage,
}

impl Probe {
    pub fn init(&mut self) {
        self.table = [0, 0, 0, 0];
    }

    pub fn m(&mut self, i: Bigint) {
${body}
        assert!(i >= 0);
    }
}
`;
const solTab = (body: string) => `pragma runar ^0.1.0;

contract Probe is StatefulSmartContract {
    bigint[4] table = [0, 0, 0, 0];

    constructor() {}

    function m(bigint i) public {
${body}
        require(i >= 0);
    }
}
`;
const moveTab = (body: string) => `module Probe {
    use runar::StatefulSmartContract;

    resource struct Probe {
        table: &mut FixedArray<bigint, 4> = [0, 0, 0, 0],
    }

    public fun m(i: bigint) {
${body}
        assert!(i >= 0, 0);
    }
}
`;
const tsCube = (body: string) => `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  cube: FixedArray<FixedArray<FixedArray<bigint, 2>, 2>, 2> = [[[0n, 0n], [0n, 0n]], [[0n, 0n], [0n, 0n]]];
  constructor() { super(); }
  public m(v: bigint) {
${body}
    assert(v >= 0n);
  }
}
`;

// Verbatim: runar-audit/claude/probes/dyn/swap/Swap.runar.ts
const DYN_17 = `import { StatefulSmartContract, assert } from 'runar-lang';

export class Swap extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
  public swap() {
    [this.a, this.b] = [this.b, this.a];
    assert(true);
  }
}
`;

// Verbatim: runar-audit/claude/probes/dyn/rbnonlv/STernW2.runar.rb
const DYN_32 = `require 'runar'

class C < Runar::StatefulSmartContract
  prop :count, Bigint
  prop :other, Bigint

  runar_public c: Boolean
  def bump(c)
    c ? @count : @other = 5
    assert true
  end
end
`;

// Verbatim: runar-audit/claude/probes/worker-tmp/E-SLICE-03/g/rs_swap/C.runar.rs
const RS_SWAP = `use runar::prelude::*;

#[runar::stateful_contract]
pub struct C {
    #[readonly]
    pub owner: PubKey,
    pub a: Bigint,
    pub b: Bigint,
}

impl C {
    pub fn step(&mut self, sig: &Sig, v: Bigint) {
        [self.a, self.b] = [self.b, self.a];
        assert!(check_sig(sig, &self.owner));
    }
}
`;

// Verbatim: runar-audit/claude/probes/worker-tmp/E-SLICE-03/g/z_swap/C.runar.zig
const Z_SWAP = `const runar = @import("runar");

pub const C = struct {
    pub const Contract = runar.StatefulSmartContract;

    owner: runar.PubKey,
    a: i64 = 0,
    b: i64 = 0,

    pub fn init(owner: runar.PubKey, a: i64, b: i64) C {
        return .{ .owner = owner, .a = a, .b = b };
    }

    pub fn step(self: *C, sig: runar.Sig, v: i64) void {
        .{ self.a, self.b } = .{ self.b, self.a };
        runar.assert(runar.checkSig(sig, self.owner));
    }
};
`;

// Verbatim: runar-audit/claude/probes/worker-tmp/E-SLICE-05/py1/PyNonLv.runar.py
const PY_NONLV = `from runar import StatefulSmartContract, Bigint, public, assert_

class PyNonLv(StatefulSmartContract):
    count: Bigint
    other: Bigint

    def __init__(self, count: Bigint, other: Bigint):
        super().__init__(count, other)
        self.count = count
        self.other = other

    @public
    def bump(self, c: bool):
        self.count if c else self.other = 5
        assert_(True)
`;

// Verbatim: runar-audit/claude/probes/worker-tmp/E-SLICE-07/go/GoNonLv2.runar.go
const GO_NONLV = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type GoNonLv2 struct {
	runar.StatefulSmartContract
	Count runar.Int
}

func (c *GoNonLv2) Inc() {
	c.Count + 0 = 7
	runar.Assert(true)
}
`;

// Verbatim: runar-audit/claude/probes/worker-tmp/E-SLICE-07/j/JTernTgt.runar.java
const JAVA_TERN = `import runar.lang.StatefulSmartContract;

class JTernTgt extends StatefulSmartContract {
    Bigint count;
    Bigint other;
    JTernTgt(Bigint count, Bigint other) { super(count, other); this.count = count; this.other = other; }
    @Public
    void set(boolean c) {
        (c ? this.count : this.other) = Bigint.TEN;
        assertThat(true);
    }
}
`;

// Verbatim: runar-audit/claude/probes/worker-tmp/E-SLICE-07/mv/MvNonLv.runar.move
const MOVE_NONLV = `module MvNonLv {
    struct MvNonLv {
        count: &mut u64,
    }

    public fun inc(contract: &mut MvNonLv) {
        contract.count + 0 = 7;
        
        assert!(true, 0);
    }
}
`;

// Verbatim: runar-audit/claude/probes/worker-tmp/E-SLICE-09/p12/NonLv/NonLv.runar.zig
const ZIG_NONLV = `const runar = @import("runar");

pub const NonLv = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,

    pub fn init() NonLv {
        return .{};
    }

    pub fn bump(self: *NonLv) void {
        self.count + 0 = 7;
        runar.assert(true);
    }
};
`;

const SOL_CTOR = `pragma runar ^0.1.0;

contract Probe is StatefulSmartContract {
    bigint a;
    bigint b;

    constructor(bigint _a, bigint _b) {
        a = _a;
        b = _b;
        (_a > 0 ? a : b) = 5;
    }

    function m(bigint x) public {
        a = x;
    }
}
`;

const ZIG_CTOR = `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.StatefulSmartContract;

    a: i64 = 0,
    b: i64 = 0,

    pub fn init(a: i64, b: i64) Probe {
        runar.abs(a) = 5;
        return .{ .a = a, .b = b };
    }

    pub fn m(self: *Probe, x: i64) void {
        self.a = x;
    }
};
`;

type Wrap = (body: string) => string;

interface Bad {
  name: string;
  text: string;
  fileName: string;
  /** Tiers whose surface parser refuses this spelling before an assignment
   *  node exists, with their own diagnostic. Every other tier must carry the
   *  shared sentence. */
  own: string[];
  /** The finding's two named shapes: every tier's refusal must be located. */
  located?: boolean;
}

const bad = (surface: string, wrap: Wrap, name: string, body: string, own: string[] = [], located = false): Bad => ({
  name: `.runar.${surface} ${name}`,
  text: wrap(body),
  fileName: `Probe.runar.${surface}`,
  own,
  located,
});

/** Every tier's surface parser refuses the spelling before an assignment exists. */
const ALL = ['ts', 'go', 'rust', 'python', 'zig', 'ruby', 'java'];

const BAD: Bad[] = [
  // ---- the audit's own probes, verbatim ----------------------------------
  { name: 'DYN-17 Swap.runar.ts (audit probe, verbatim)', fileName: 'Swap.runar.ts', text: DYN_17, own: ['go', 'rust'], located: true },
  { name: 'DYN-32 STernW2.runar.rb (audit probe, verbatim)', fileName: 'STernW2.runar.rb', text: DYN_32, own: [], located: true },
  { name: 'E-SLICE-03 #5 rs_swap/C.runar.rs (audit probe, verbatim)', fileName: 'C.runar.rs', text: RS_SWAP, own: [] },
  { name: 'E-SLICE-03 #5 z_swap/C.runar.zig (audit probe, verbatim)', fileName: 'C.runar.zig', text: Z_SWAP, own: [] },
  { name: 'E-SLICE-05 #5 PyNonLv.runar.py (audit probe, verbatim)', fileName: 'PyNonLv.runar.py', text: PY_NONLV, own: [] },
  { name: 'E-SLICE-07 #6 GoNonLv2.runar.go (audit probe, verbatim)', fileName: 'GoNonLv2.runar.go', text: GO_NONLV, own: [] },
  { name: 'E-SLICE-07 #6 JTernTgt.runar.java (audit probe, verbatim)', fileName: 'JTernTgt.runar.java', text: JAVA_TERN, own: [] },
  { name: 'E-SLICE-07 #6 MvNonLv.runar.move (audit probe, verbatim)', fileName: 'MvNonLv.runar.move', text: MOVE_NONLV, own: [] },
  { name: 'E-SLICE-09 NonLv.runar.zig (audit probe, verbatim)', fileName: 'NonLv.runar.zig', text: ZIG_NONLV, own: [] },
  // ---- .runar.ts ----------------------------------------------------------
  bad('ts', ts, 'array-pattern swap (DYN-17)', '    [this.a, this.b] = [this.b, this.a];', ['go', 'rust'], true),
  bad('ts', ts, 'ternary target', '    (c ? this.a : this.b) = 5n;', ['rust']),
  bad('ts', ts, 'arithmetic target', '    x + this.b = 5n;', ['ts', 'go', 'rust']),
  bad('ts', ts, 'call target', '    abs(x) = 5n;', ['go', 'rust']),
  bad('ts', ts, 'literal target', '    5n = this.a;', ['go', 'rust']),
  bad('ts', ts, 'unary target', '    -this.a = 5n;', ['ts', 'go', 'rust']),
  bad('ts', ts, 'compound assignment to an arithmetic target', '    (this.a + 0n) += 5n;', ['rust']),
  bad('ts', ts, '++ on an arithmetic operand', '    (this.a + 0n)++;', ['rust']),
  bad('ts', ts, '++ on a call operand', '    abs(this.a)++;', ['rust']),
  bad('ts', ts, 'prefix ++ on a call operand', '    ++abs(this.a);', ['rust']),
  bad('ts', ts, '-- on a ternary operand', '    (c ? this.a : this.b)--;', ['rust']),
  bad('ts', ts, '++ on an arithmetic operand in expression position', '    const y: bigint = x + (this.a + 0n)++;\n    assert(y >= 0n);', ['rust']),
  bad('ts', ts, 'ternary of two locals', '    let p: bigint = 1n;\n    let q: bigint = 2n;\n    (c ? p : q) = 5n;\n    this.a = p + q;', ['rust']),
  bad('ts', ts, 'ternary target with a local named unknown in scope', '    let unknown: bigint = 1n;\n    (c ? this.a : this.b) = 5n;\n    this.a = unknown;', ['rust']),
  bad('ts', ts, 'ternary target under an if', '    if (c) {\n      (c ? this.a : this.b) = 5n;\n    }', ['rust']),
  bad('ts', ts, 'ternary target in a loop body', '    for (let i = 0n; i < 2n; i++) {\n      (c ? this.a : this.b) = i;\n    }', ['rust']),
  {
    name: '.runar.ts ternary target in a private helper',
    fileName: 'Probe.runar.ts',
    text: tsRaw('  private h(c: boolean): void {\n    (c ? this.a : this.b) = 5n;\n  }\n  public m(x: bigint, c: boolean) {\n    this.h(c);\n    assert(x >= 0n);\n  }'),
    own: ['rust'],
  },
  {
    name: '.runar.ts ternary target in the constructor',
    fileName: 'Probe.runar.ts',
    text: tsRaw('  public m(x: bigint, c: boolean) {\n    this.a = x;\n    assert(c);\n  }', ' (a > 0n ? this.a : this.b) = 5n;'),
    own: ['rust'],
  },
  bad('ts', ts, 'member of a non-contract value', '    x.a = 5n;'),
  bad('ts', ts, 'this on its own', '    this = 5n;', ['ts', 'go', 'rust', 'python', 'ruby', 'java']),
  // ---- .runar.py ----------------------------------------------------------
  bad('py', py, 'tuple swap', '        self.a, self.b = self.b, self.a', ALL),
  bad('py', py, 'list-pattern swap', '        [self.a, self.b] = [self.b, self.a]', ['ts', 'rust', 'ruby']),
  bad('py', py, 'conditional target', '        self.a if c else self.b = 5'),
  bad('py', py, 'arithmetic target', '        x + self.b = 5'),
  bad('py', py, 'call target', '        abs(x) = 5'),
  bad('py', py, 'literal target', '        5 = self.a', ['ts', 'rust', 'ruby']),
  bad('py', py, 'unary target', '        -self.a = 5', ['ts', 'rust', 'ruby']),
  bad('py', py, 'compound assignment to an arithmetic target', '        self.a + 0 += 5'),
  bad('py', py, 'compound assignment to a conditional target', '        self.a if c else self.b += 5'),
  bad('py', py, 'arithmetic target with a local named unknown in scope', '        unknown = 1\n        x + self.b = 5\n        self.a = unknown'),
  // ---- .runar.rb ----------------------------------------------------------
  bad('rb', rb, 'multiple-assignment swap', '    @a, @b = @b, @a', ALL),
  bad('rb', rb, 'ternary target (DYN-32)', '    c ? @a : @b = 5', [], true),
  bad('rb', rb, 'arithmetic target', '    x + @b = 5'),
  bad('rb', rb, 'call target', '    abs(c) = 5'),
  bad('rb', rb, 'compound assignment to a ternary target', '    c ? @a : @b += 5'),
  // ---- .runar.go ----------------------------------------------------------
  bad('go', go, 'tuple swap', '\tc.A, c.B = c.B, c.A', ALL),
  bad('go', go, 'arithmetic target', '\tx + c.B = 5'),
  bad('go', go, 'call target', '\trunar.Abs(x) = 5'),
  bad('go', go, 'literal target', '\t5 = c.A', ['rust']),
  bad('go', go, '++ on an arithmetic operand', '\t(c.A + 0)++'),
  bad('go', go, 'compound assignment to an arithmetic target', '\t(c.A + 0) += 5', ['rust']),
  // ---- .runar.rs ----------------------------------------------------------
  bad('rs', rs, 'tuple swap', '        (self.a, self.b) = (self.b, self.a);', ALL),
  bad('rs', rs, 'array-pattern swap', '        [self.a, self.b] = [self.b, self.a];'),
  bad('rs', rs, 'arithmetic target', '        x + self.b = 5;'),
  bad('rs', rs, 'call target', '        abs(x) = 5;'),
  bad('rs', rs, 'literal target', '        5 = self.a;'),
  bad('rs', rs, 'compound assignment to an arithmetic target', '        (self.a + 0) += 5;'),
  bad('rs', rs, 'compound assignment to a call target', '        abs(x) += 5;'),
  bad('rs', rs, 'self on its own', '        self = 5;', ['ts', 'go', 'rust', 'python', 'ruby', 'java']),
  // ---- .runar.zig ---------------------------------------------------------
  bad('zig', zig, 'destructuring swap', '        self.a, self.b = .{ self.b, self.a };', ALL),
  bad('zig', zig, 'arithmetic target', '        x + self.b = 5;'),
  bad('zig', zig, 'call target', '        runar.abs(x) = 5;'),
  bad('zig', zig, 'literal target', '        5 = self.a;'),
  bad('zig', zig, 'compound assignment to an arithmetic target', '        (self.a + 0) += 5;'),
  bad('zig', zig, 'compound assignment to a call target', '        runar.abs(x) += 5;'),
  bad('zig', zig, 'call target with a local named unknown in scope', '        var unknown: i64 = 1;\n        runar.abs(x) = 5;\n        self.a = unknown;'),
  bad('zig', zig, 'self on its own', '        self = 5;', ['ts', 'go', 'rust', 'python', 'ruby', 'java']),
  // ---- .runar.sol ---------------------------------------------------------
  bad('sol', sol, 'tuple swap', '        (a, b) = (b, a);', ALL),
  bad('sol', sol, 'ternary target', '        (c ? a : b) = 5;'),
  bad('sol', sol, 'arithmetic target', '        x + b = 5;'),
  bad('sol', sol, 'call target', '        abs(x) = 5;'),
  bad('sol', sol, 'literal target', '        5 = a;'),
  bad('sol', sol, '++ on an arithmetic operand', '        (a + 0)++;'),
  bad('sol', sol, '-- on a ternary operand', '        (c ? a : b)--;'),
  bad('sol', sol, 'compound assignment to an arithmetic target', '        (a + 0) += 5;'),
  bad('sol', sol, 'ternary target with a local named unknown in scope', '        bigint unknown = 1;\n        (c ? a : b) = 5;\n        a = unknown;'),
  // ---- .runar.move --------------------------------------------------------
  bad('move', move, 'tuple swap', '        (contract.a, contract.b) = (contract.b, contract.a);', ALL),
  bad('move', move, 'arithmetic target', '        x + contract.b = 5;'),
  bad('move', move, 'call target', '        abs(x) = 5;'),
  bad('move', move, 'literal target', '        5 = contract.a;'),
  bad('move', move, 'compound assignment to an arithmetic target', '        (contract.a + 0) += 5;'),
  // ---- .runar.java --------------------------------------------------------
  bad('java', java, 'ternary target', '        (c ? this.a : this.b) = Bigint.of(5);'),
  bad('java', java, 'call target', '        abs(x) = Bigint.of(5);'),
  bad('java', java, 'method-call target', '        this.a.plus(x) = Bigint.of(5);'),
  bad('java', java, 'literal target', '        5 = this.a;'),
  bad('java', java, '++ on a call operand', '        abs(x)++;'),
  // ---- over-indexed FixedArray element (review r1) ------------------------
  { name: '.runar.ts 1-D array, two literal indices', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[0n][0n] = 5n;'), own: [], located: true },
  { name: '.runar.ts 1-D array, runtime then literal index', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[x][0n] = 5n;'), own: [], located: true },
  { name: '.runar.ts 1-D array, literal then runtime index', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[0n][x] = 5n;'), own: [], located: true },
  { name: '.runar.ts 1-D array, three indices', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[0n][0n][0n] = 5n;'), own: [], located: true },
  { name: '.runar.ts 1-D array, ++ on an over-indexed element', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[0n][0n]++;'), own: [] },
  { name: '.runar.ts 1-D array, compound write to an over-indexed element', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[0n][0n] += 5n;'), own: [] },
  { name: '.runar.ts 2-D array, three indices', fileName: 'Probe.runar.ts', text: tsGrid('    this.grid[0][0][0] = v;'), own: [], located: true },
  { name: '.runar.zig 1-D array, table[i][0]', fileName: 'Probe.runar.zig', text: zigTab('        self.table[i][0] = 5;'), own: [], located: true },
  { name: '.runar.rb 1-D array, table[i][0]', fileName: 'Probe.runar.rb', text: rbTab('    @table[i][0] = 5'), own: [], located: true },
  { name: '.runar.go 1-D array, table[i][0]', fileName: 'Probe.runar.go', text: goTab('\tc.Table[i][0] = 5'), own: [], located: true },
  { name: '.runar.py 1-D array, table[i][0]', fileName: 'Probe.runar.py', text: pyTab('        self.table[i][0] = 5'), own: [], located: true },
  { name: '.runar.rs 1-D array, table[i][0]', fileName: 'Probe.runar.rs', text: rsTab('        self.table[i][0] = 5;'), own: [], located: true },
  { name: '.runar.sol 1-D array, table[i][0]', fileName: 'Probe.runar.sol', text: solTab('        this.table[i][0] = 5;'), own: [], located: true },
  { name: '.runar.move 1-D array, table[i][0]', fileName: 'Probe.runar.move', text: moveTab('        self.table[i][0] = 5;'), own: [], located: true },
  { name: '.runar.ts 3-D array, four indices', fileName: 'Probe.runar.ts', text: tsCube('    this.cube[0][1][0][0] = v;'), own: [], located: true },
  // An element of a FixedArray property reached through something other
  // than the contract. Six tiers always refused it in the validator (N-002);
  // Zig matched the property NAME only and compiled it as `this.arr[0n]`.
  { name: '.runar.ts FixedArray element of a non-contract receiver', fileName: 'Probe.runar.ts', text: tsArr('    x.arr[0n] = 5n;'), own: ALL },
  { name: '.runar.ts FixedArray element of a non-contract receiver, runtime index', fileName: 'Probe.runar.ts', text: tsArr('    x.arr[x] = 5n;'), own: ALL },
  // ---- constructor bodies on two more surfaces ---------------------------
  { name: '.runar.sol ternary target in the constructor', fileName: 'Probe.runar.sol', text: SOL_CTOR, own: [] },
  { name: '.runar.zig call target in init', fileName: 'Probe.runar.zig', text: ZIG_CTOR, own: [] },
];

interface Good {
  name: string;
  text: string;
  fileName: string;
}

const good = (surface: string, wrap: Wrap, name: string, body: string): Good => ({
  name: `.runar.${surface} ${name}`,
  text: wrap(body),
  fileName: `Probe.runar.${surface}`,
});

const GOOD: Good[] = [
  good('ts', ts, 'property write', '    this.a = this.b + x;'),
  good('ts', ts, 'property ++', '    this.a++;'),
  good('ts', ts, 'local ++ and compound', '    let p: bigint = x;\n    p++;\n    p += 2n;\n    this.a = p;'),
  good('ts', ts, 'parameter rebind', '    x = x + 1n;\n    this.a = x;'),
  { name: '.runar.ts FixedArray element ++', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[0]++;') },
  { name: '.runar.ts FixedArray element write', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[1] = x;') },
  { name: '.runar.ts FixedArray element compound write', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[2] += x;') },
  { name: '.runar.ts FixedArray element write, runtime index', fileName: 'Probe.runar.ts', text: tsArr('    this.arr[x] = 5n;') },
  { name: '.runar.ts 2-D FixedArray element write (Grid2x2 shape)', fileName: 'Probe.runar.ts', text: tsGrid('    this.grid[0][0] = v;') },
  { name: '.runar.zig FixedArray element write, runtime index', fileName: 'Probe.runar.zig', text: zigTab('        self.table[i] = 5;') },
  { name: '.runar.rb FixedArray element write, runtime index', fileName: 'Probe.runar.rb', text: rbTab('    @table[i] = 5') },
  { name: '.runar.go FixedArray element write, runtime index', fileName: 'Probe.runar.go', text: goTab('\tc.Table[i] = 5') },
  { name: '.runar.py FixedArray element write, runtime index', fileName: 'Probe.runar.py', text: pyTab('        self.table[i] = 5') },
  { name: '.runar.rs FixedArray element write, runtime index', fileName: 'Probe.runar.rs', text: rsTab('        self.table[i] = 5;') },
  { name: '.runar.sol FixedArray element write, runtime index', fileName: 'Probe.runar.sol', text: solTab('        this.table[i] = 5;') },
  { name: '.runar.move FixedArray element write, runtime index', fileName: 'Probe.runar.move', text: moveTab('        self.table[i] = 5;') },
  good('py', py, 'property write', '        self.a = self.b + x'),
  good('rb', rb, 'property write', '    @a = @b + x'),
  good('go', go, 'property write', '\tc.A = c.B + x'),
  good('rs', rs, 'property write', '        self.a = self.b + x;'),
  good('rs', rs, 'parenthesised property target', '        (self.a) = 5;'),
  good('zig', zig, 'property write', '        self.a = self.b + x;'),
  good('zig', zig, 'parenthesised property target', '        (self.a) = 5;'),
  good('sol', sol, 'property write', '        a = b + x;'),
  good('sol', sol, 'parenthesised property target', '        (a) = 5;'),
  good('move', move, 'property write', '        contract.a = contract.b + x;'),
  good('move', move, 'parenthesised property target', '        (contract.a) = 5;'),
  good('java', java, 'property write', '        this.a = this.b.plus(x);'),
  good('java', java, 'parenthesised property target', '        (this.a) = Bigint.of(5);'),
];

const SENTENCE =
  /Invalid assignment target: only a local variable, a parameter, a contract property or an element of a FixedArray property can be assigned\./;
const LOCATED = /\w+\.runar\.[a-z]+:\d+:\d+: /;

describe('F-0034: a write to a non-lvalue target is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const got: Record<string, string> = {};
      const want: Record<string, string> = {};
      for (const tier of TIERS) {
        want[tier.id] = c.own.includes(tier.id) ? 'refused (own diagnostic)' : 'refused (shared sentence)';
        const r = judge(tier, path);
        if (r.verdict !== 'rejected') {
          got[tier.id] = 'ACCEPTED';
        } else if (c.located && !LOCATED.test(r.diag)) {
          got[tier.id] = `refused without a location: ${r.diag.slice(-200)}`;
        } else {
          got[tier.id] = SENTENCE.test(r.diag) ? 'refused (shared sentence)' : 'refused (own diagnostic)';
        }
      }
      expect(got).toEqual(want);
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
