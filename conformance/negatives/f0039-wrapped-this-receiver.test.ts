import { describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, REPO } from './tier-harness.js';

/**
 * F-0039 — a contract receiver wrapped in parentheses, an `as` cast or a
 * non-null assertion IS the contract receiver.
 *
 *   (this).count = this.count + 1n;         // .runar.ts
 *   (this as Counter).count++;              // .runar.ts
 *   this!.count = this.count + 1n;          // .runar.ts
 *   (this).count = this.count.plus(x);      // .runar.java
 *
 * Three `.runar.ts` parsers (TypeScript, Go, Rust) and two `.runar.java`
 * parsers (Rust, Java) recognised a property access only when the receiver
 * node was literally the `this` keyword. A wrapped receiver became a general
 * member expression whose object is `this`, and two things followed.
 *
 * 1. WRITES. The audit measured the write and the whole state continuation
 *    dropped (932 hex chars against 1465, DYN-13). F-0034 turned that into a
 *    refusal, so before this change those tiers refused with "Invalid
 *    assignment target" while the others compiled the plain write. Measured
 *    with this harness before the fix (hex bytes; the `this.a = this.b + x`
 *    control is 685):
 *
 *      .ts   (this).a = this.b + x      685 python zig ruby java   refused ts go rust
 *      .ts   (this).arr[x] = 5n         758 python zig ruby java   refused ts go rust
 *      .ts   const y = (this).arr[x]    505 python zig ruby java   refused ts go rust
 *      .java (this).a = this.b.plus(x)  685 ts go python zig ruby  refused rust java
 *
 * 2. READS. Every rule that names a property access missed the wrapped
 *    spelling, so it was a way around those rules. Before the fix, rewriting
 *    `this.` to `(this).` in existing negatives made them COMPILE:
 *
 *      N268 / N269 / N472   a Sig property consumed twice    ts go rust
 *      N270 / N279          txPreimage consumed twice        ts go rust
 *      N32                  getStateScript() arity           ts rust
 *      .java (this).txPreimage consumed twice                rust
 *
 *    The same held for `this!.`, which only those three `.runar.ts` parsers
 *    accept at all.
 *
 * The fix is in the parsers: once the receiver expression has been parsed
 * with the wrappers erased (as they already were everywhere else), a `this`
 * result makes the node a property access. No rule was added and no rule
 * changed; the wrapped spelling now reaches the rules the plain one reaches.
 * The Rust `.runar.ts` parser additionally accepts a wrapped assignment
 * TARGET (`(this.a) = v`, `(this.a as bigint) = v`), which it alone refused.
 *
 * What this proves, per row and per tier:
 *   - SAME rows: all seven tiers compile the wrapped spelling to one hex, and
 *     that hex is the hex of the plain `this.x` control compiled in the same
 *     run. Covers plain and compound writes, `++` / `--` in statement and
 *     expression position, writes under `if`, in a private helper and in the
 *     constructor, reads, helper calls, `addOutput`, and FixedArray element
 *     reads and writes (literal and runtime index);
 *   - REFUSED rows: all seven tiers refuse. Where `why` is given, every
 *     tier's diagnostic must match it, so a tier that refuses for an
 *     unrelated reason (the pre-fix "Invalid assignment target" on a
 *     readonly write) fails the row;
 *   - NON-NULL rows: the three tiers whose `.runar.ts` parser accepts a
 *     postfix `!` compile `this!.x` to the control's hex (or, for the
 *     refused shapes, refuse); the four hand-written parsers refuse the `!`
 *     itself. That split is pinned as it is, not endorsed: see below.
 * What it does NOT prove:
 *   - anything about EXECUTION: this is a compile gate;
 *   - that programs which compiled before keep their bytes. That was
 *     measured for this change (see the remediation report) and is not
 *     pinned here: a SAME row pins equality with its control, not a hex;
 *   - postfix `!` in general. The Python, Zig, Ruby and Java `.runar.ts`
 *     parsers have no non-null assertion at all (`this.a!++`, `x!` and
 *     `this!.a` are parse errors there), which is a frontend-parity gap of
 *     its own. The NON-NULL rows will fail, correctly, when it is closed;
 *   - wrapped receivers this gate does not spell: `(*c).A` on `.runar.go`,
 *     `(*contract).a` on `.runar.move`, `self.*.a` on `.runar.zig`,
 *     `(self).a` on `.runar.rb`, a statement-leading `(self).a = v` on
 *     `.runar.py`, `(c).A = v` on `.runar.go`. Some tiers' parsers refuse
 *     those spellings and the rest compile the plain write; no tier drops
 *     the write and none skips the affine rule (measured, reported, not
 *     pinned);
 *   - a non-null receiver on the RIGHT of a binary operator on the Go tier.
 *     `x === this!.a` is refused there ("cannot compare 'bigint' and
 *     '<this>'"): its tree-sitter grammar binds the `!` to `x === this`.
 *     Refused, not miscompiled, and older than this change; the stateless
 *     read row therefore spells the receiver on the left;
 *   - a Java cast, `((Probe) this).a`: no tier parses it;
 *   - an `--ir` input: ANF JSON has no receiver syntax.
 */

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0039-'));
let n = 0;

function write(text: string, fileName: string): string {
  const dir = mkdtempSync(join(TMP, `c${n++}-`));
  const path = join(dir, fileName);
  writeFileSync(path, text);
  return path;
}

// Stateful contract, properties `a` and `b`, one public method whose body is
// the probe. `extra` adds members; `ctor` replaces the constructor's write of
// `a`.
const ts = (body: string, extra = '', ctor = 'this.a = a;') => `import { StatefulSmartContract, assert, checkPreimage } from 'runar-lang';

export class Probe extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); ${ctor} this.b = b; }
  public m(x: bigint, c: boolean) {
    ${body}
    assert(x >= 0n);
  }
${extra}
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
// Stateless contract with one readonly property.
const tsRo = (write: string, read = 'this.a') => `import { SmartContract, assert } from 'runar-lang';

export class Probe extends SmartContract {
  readonly a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }
  public m(x: bigint) {
    ${write}
    assert(${read} === x);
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

const HELPER = '  private h(x: bigint): void { this.a = this.b + x; }';

interface Same { name: string; file: string; text: string; control: string }
const same = (name: string, file: string, text: string, control: string): Same => ({ name, file, text, control });

const W = 'this.a = this.b + x;';
const SAME: Same[] = [
  // --- .runar.ts, plain write ---------------------------------------------
  same('.runar.ts (this).a = v', 'Probe.runar.ts', ts('(this).a = this.b + x;'), ts(W)),
  same('.runar.ts (this as Probe).a = v', 'Probe.runar.ts', ts('(this as Probe).a = this.b + x;'), ts(W)),
  same('.runar.ts ((this)).a = v', 'Probe.runar.ts', ts('((this)).a = this.b + x;'), ts(W)),
  same('.runar.ts (this as unknown as Probe).a = v', 'Probe.runar.ts', ts('(this as unknown as Probe).a = this.b + x;'), ts(W)),
  same('.runar.ts (this as any).a = v', 'Probe.runar.ts', ts('(this as any).a = this.b + x;'), ts(W)),
  same('.runar.ts (this as const).a = v', 'Probe.runar.ts', ts('(this as const).a = this.b + x;'), ts(W)),
  // --- wrapped target (the Rust .runar.ts parser alone refused these) -----
  same('.runar.ts (this.a) = v', 'Probe.runar.ts', ts('(this.a) = this.b + x;'), ts(W)),
  same('.runar.ts (this.a as bigint) = v', 'Probe.runar.ts', ts('(this.a as bigint) = this.b + x;'), ts(W)),
  same('.runar.ts ((this).a) = v', 'Probe.runar.ts', ts('((this).a) = this.b + x;'), ts(W)),
  same('.runar.ts ((this as Probe).a as bigint) = v', 'Probe.runar.ts', ts('((this as Probe).a as bigint) = this.b + x;'), ts(W)),
  same('.runar.ts (this.a) += x', 'Probe.runar.ts', ts('(this.a) += x;'), ts('this.a += x;')),
  same('.runar.ts (this.a as bigint) += x', 'Probe.runar.ts', ts('(this.a as bigint) += x;'), ts('this.a += x;')),
  // --- reads --------------------------------------------------------------
  same('.runar.ts read (this).b', 'Probe.runar.ts', ts('this.a = (this).b + x;'), ts(W)),
  same('.runar.ts read (this as Probe).b', 'Probe.runar.ts', ts('this.a = (this as Probe).b + x;'), ts(W)),
  same('.runar.ts stateless read (this).a', 'Probe.runar.ts', tsRo('', '(this).a'), tsRo('')),
  // --- compound, ++ / -- --------------------------------------------------
  same('.runar.ts (this).a += x', 'Probe.runar.ts', ts('(this).a += x;'), ts('this.a += x;')),
  same('.runar.ts (this).a++', 'Probe.runar.ts', ts('(this).a++;'), ts('this.a++;')),
  same('.runar.ts ++(this).a', 'Probe.runar.ts', ts('++(this).a;'), ts('++this.a;')),
  same('.runar.ts (this as Probe).a++', 'Probe.runar.ts', ts('(this as Probe).a++;'), ts('this.a++;')),
  same('.runar.ts (this).a--', 'Probe.runar.ts', ts('(this).a--;'), ts('this.a--;')),
  same('.runar.ts this.b = (this).a++ (expression position)', 'Probe.runar.ts', ts('this.b = (this).a++;'), ts('this.b = this.a++;')),
  // --- nesting ------------------------------------------------------------
  same('.runar.ts under an if', 'Probe.runar.ts', ts('if (c) { (this).a = this.b + x; }'), ts('if (c) { this.a = this.b + x; }')),
  same('.runar.ts in a private helper', 'Probe.runar.ts',
    ts('this.h(x);', '  private h(x: bigint): void { (this).a = this.b + x; }'), ts('this.h(x);', HELPER)),
  same('.runar.ts (this).h(x) helper call', 'Probe.runar.ts', ts('(this).h(x);', HELPER), ts('this.h(x);', HELPER)),
  same('.runar.ts in the constructor', 'Probe.runar.ts', ts(W, '', '(this).a = a;'), ts(W)),
  same('.runar.ts (this as Probe) in the constructor', 'Probe.runar.ts', ts(W, '', '(this as Probe).a = a;'), ts(W)),
  same('.runar.ts (this).addOutput(...)', 'Probe.runar.ts',
    ts('(this).addOutput(1000n, this.b + x, this.b);'), ts('this.addOutput(1000n, this.b + x, this.b);')),
  // --- FixedArray property ------------------------------------------------
  same('.runar.ts (this).arr[0n] = 5n', 'Probe.runar.ts', tsArr('(this).arr[0n] = 5n;'), tsArr('this.arr[0n] = 5n;')),
  same('.runar.ts (this as Probe).arr[0n] = 5n', 'Probe.runar.ts', tsArr('(this as Probe).arr[0n] = 5n;'), tsArr('this.arr[0n] = 5n;')),
  same('.runar.ts (this).arr[x] = 5n (runtime index)', 'Probe.runar.ts', tsArr('(this).arr[x] = 5n;'), tsArr('this.arr[x] = 5n;')),
  same('.runar.ts (this).arr[0n]++', 'Probe.runar.ts', tsArr('(this).arr[0n]++;'), tsArr('this.arr[0n]++;')),
  same('.runar.ts read (this).arr[x]', 'Probe.runar.ts',
    tsArr('const y: bigint = (this).arr[x]; assert(y >= 0n);'), tsArr('const y: bigint = this.arr[x]; assert(y >= 0n);')),
  // --- .runar.java --------------------------------------------------------
  same('.runar.java (this).a = v', 'Probe.runar.java', java('(this).a = this.b.plus(x);'), java('this.a = this.b.plus(x);')),
  same('.runar.java ((this)).a = v', 'Probe.runar.java', java('((this)).a = this.b.plus(x);'), java('this.a = this.b.plus(x);')),
  same('.runar.java read (this).b', 'Probe.runar.java', java('this.a = (this).b.plus(x);'), java('this.a = this.b.plus(x);')),
  same('.runar.java (this).a += x', 'Probe.runar.java', java('(this).a += x;'), java('this.a += x;')),
  same('.runar.java (this).a++', 'Probe.runar.java', java('(this).a++;'), java('this.a++;')),
  // --- surfaces where all seven already agreed (never red; pinned so they
  //     stay that way) ------------------------------------------------------
  same('.runar.rs (self).a = v', 'Probe.runar.rs', rs('(self).a = self.b + x;'), rs('self.a = self.b + x;')),
  same('.runar.zig (self).a = v', 'Probe.runar.zig', zig('(self).a = self.b + x;'), zig('self.a = self.b + x;')),
  same('.runar.sol (this).a = v', 'Probe.runar.sol', sol('(this).a = this.b + x;'), sol('a = b + x;')),
  same('.runar.move (contract).a = v', 'Probe.runar.move', move('(contract).a = contract.b + x;'), move('contract.a = contract.b + x;')),
];

// An existing negative with every `this.` READ respelled. Writes (the
// constructor's) keep the plain spelling so that, before the fix, the only
// thing between the file and a compiled script was the rule it is a negative
// for.
const WRITE_AFTER = /^\s*(=(?!=)|\+=|-=|\*=|\/=|%=|\+\+|--)/;
function respell(negative: string, receiver: string): string {
  const src = readFileSync(join(REPO, 'conformance/negatives', negative), 'utf-8');
  return src.replace(/\bthis\.(\w+)/g, (m, name: string, off: number, whole: string) =>
    WRITE_AFTER.test(whole.slice(off + m.length, off + m.length + 40)) ? m : `${receiver}.${name}`);
}

const INVALID_TARGET = /Invalid assignment target/;
const AFFINE = /affine|already been consumed|consumed/i;
const TWICE = 'assert(checkPreimage(this.txPreimage));';

interface Refused { name: string; file: string; text: string; why?: RegExp }
const REFUSED: Refused[] = [
  // --- rules that name a property access must see the wrapped spelling ----
  ...[
    'N268-ts-affine-sig-property-via-helper-twice.runar.ts',
    'N269-ts-affine-sig-property-via-helper-in-repeating-loop.runar.ts',
    'N270-ts-affine-txpreimage-via-helper-twice.runar.ts',
    'N279-ts-affine-txpreimage-direct-twice.runar.ts',
    'N472-ts-affine-property-helper-no-arg.runar.ts',
    'N472-ts-affine-property-helper-with-arg.runar.ts',
  ].flatMap((f) => [
    { name: `${f} with (this).`, file: f, text: respell(f, '(this)'), why: AFFINE },
    { name: `${f} with (this as any).`, file: f, text: respell(f, '(this as any)'), why: AFFINE },
  ]),
  // The Go tier alone parses an angle-bracket cast, and erases it. Six tiers
  // refuse the syntax; Go (which compiled this before the fix) must refuse by
  // the affine rule.
  { name: 'N268-ts-affine-sig-property-via-helper-twice.runar.ts with (<any>this).',
    file: 'N268-ts-affine-sig-property-via-helper-twice.runar.ts',
    text: respell('N268-ts-affine-sig-property-via-helper-twice.runar.ts', '(<any>this)') },
  { name: 'N32-getstatescript-arity.runar.ts with (this).', file: 'N32-getstatescript-arity.runar.ts',
    text: respell('N32-getstatescript-arity.runar.ts', '(this)') },
  { name: '.runar.ts (this).txPreimage consumed twice', file: 'Probe.runar.ts',
    text: ts(`assert(checkPreimage((this).txPreimage)); assert(checkPreimage((this).txPreimage));`), why: AFFINE },
  { name: '.runar.ts (this as Probe).txPreimage then this.txPreimage', file: 'Probe.runar.ts',
    text: ts(`assert(checkPreimage((this as Probe).txPreimage)); ${TWICE}`), why: AFFINE },
  { name: '.runar.java (this).txPreimage consumed twice', file: 'Probe.runar.java',
    text: java('assertThat(checkPreimage((this).txPreimage)); assertThat(checkPreimage((this).txPreimage));'), why: AFFINE },
  // --- readonly: the wrapped write is refused BY THE READONLY RULE ---------
  { name: '.runar.ts readonly (this).a = x', file: 'Probe.runar.ts', text: tsRo('(this).a = x;'), why: /readonly/i },
  { name: '.runar.ts readonly (this as Probe).a = x', file: 'Probe.runar.ts', text: tsRo('(this as Probe).a = x;'), why: /readonly/i },
  { name: '.runar.ts readonly (this.a) = x', file: 'Probe.runar.ts', text: tsRo('(this.a) = x;'), why: /readonly/i },
  // --- the erased cast still may not smuggle `number` (N-359) --------------
  { name: '.runar.ts (this as number).a = v', file: 'Probe.runar.ts', text: ts('(this as number).a = this.b + x;'), why: /number/ },
  { name: '.runar.ts read (this as number).b', file: 'Probe.runar.ts', text: ts('this.a = (this as number).b + x;'), why: /number/ },
  // --- look-alikes that are NOT the receiver stay non-lvalues (F-0034) -----
  { name: '.runar.ts (this.b).a = 5n', file: 'Probe.runar.ts', text: ts('(this.b).a = 5n;'), why: INVALID_TARGET },
  { name: '.runar.ts (x).a = 5n', file: 'Probe.runar.ts', text: ts('(x).a = 5n;'), why: INVALID_TARGET },
  { name: '.runar.ts (c ? this : this).a = 5n', file: 'Probe.runar.ts', text: ts('(c ? this : this).a = 5n;'), why: INVALID_TARGET },
  { name: '.runar.ts (c ? this.a : this.b) = 5n', file: 'Probe.runar.ts', text: ts('(c ? this.a : this.b) = 5n;') },
  // --- non-null: refused by the rule on three tiers, by the parser on four -
  ...[
    'N268-ts-affine-sig-property-via-helper-twice.runar.ts',
    'N279-ts-affine-txpreimage-direct-twice.runar.ts',
    'N472-ts-affine-property-helper-with-arg.runar.ts',
  ].map((f) => ({ name: `${f} with this!.`, file: f, text: respell(f, 'this!') })),
  { name: '.runar.ts readonly this!.a = x', file: 'Probe.runar.ts', text: tsRo('this!.a = x;') },
];

// Postfix `!` is parsed by the ts-morph, tree-sitter and swc front ends only.
const BANG_TIERS = ['go', 'rust', 'ts'];
const NON_NULL: Same[] = [
  same('.runar.ts this!.a = v', 'Probe.runar.ts', ts('this!.a = this.b + x;'), ts(W)),
  same('.runar.ts (this)!.a = v', 'Probe.runar.ts', ts('(this)!.a = this.b + x;'), ts(W)),
  same('.runar.ts (this!).a = v', 'Probe.runar.ts', ts('(this!).a = this.b + x;'), ts(W)),
  same('.runar.ts this!.a += x', 'Probe.runar.ts', ts('this!.a += x;'), ts('this.a += x;')),
  same('.runar.ts this!.a--', 'Probe.runar.ts', ts('this!.a--;'), ts('this.a--;')),
  same('.runar.ts read this!.b', 'Probe.runar.ts', ts('this.a = this!.b + x;'), ts(W)),
  same('.runar.ts stateless read this!.a', 'Probe.runar.ts', tsRo('', 'this!.a'), tsRo('')),
  // non-null on the TARGET rather than the receiver
  same('.runar.ts this.a! = v', 'Probe.runar.ts', ts('this.a! = this.b + x;'), ts(W)),
  same('.runar.ts this.a! += x', 'Probe.runar.ts', ts('this.a! += x;'), ts('this.a += x;')),
  same('.runar.ts this!.arr[x] = 5n', 'Probe.runar.ts', tsArr('this!.arr[x] = 5n;'), tsArr('this.arr[x] = 5n;')),
];

const controls = new Map<string, Record<string, string>>();
function controlHex(file: string, text: string): Record<string, string> {
  const key = `${file}\n${text}`;
  let got = controls.get(key);
  if (!got) {
    const path = write(text, file);
    got = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, path)]));
    controls.set(key, got);
  }
  return got;
}

/** Per tier: 'same as control', or what it did instead. */
function compare(row: Same): Record<string, string> {
  const want = controlHex(row.file, row.control);
  const path = write(row.text, row.file);
  return Object.fromEntries(TIERS.map((t) => {
    const j = judge(t, path);
    if (j.verdict === 'rejected') return [t.id, `REFUSED: ${j.diag.replace(/\s+/g, ' ').slice(-160)}`];
    const hex = compileHex(t, path);
    return [t.id, hex === want[t.id] ? 'same as control' : `DIFFERENT HEX (${hex.length / 2} bytes, control ${want[t.id]!.length / 2})`];
  }));
}

describe('F-0039: a wrapped contract receiver is the contract receiver', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const row of SAME) {
    it(`same script as the plain spelling: ${row.name}`, () => {
      const control = controlHex(row.file, row.control);
      // The control itself is one script across the seven tiers.
      expect(new Set(Object.values(control)).size).toBe(1);
      expect(compare(row)).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same as control'])));
    }, 600_000);
  }

  for (const row of REFUSED) {
    it(`refused: ${row.name}`, () => {
      const path = write(row.text, row.file);
      const got = Object.fromEntries(TIERS.map((t) => {
        const j = judge(t, path);
        if (j.verdict === 'accepted') return [t.id, 'ACCEPTED'];
        if (row.why && !row.why.test(j.diag)) return [t.id, `refused for another reason: ${j.diag.replace(/\s+/g, ' ').slice(-160)}`];
        return [t.id, 'refused'];
      }));
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
    }, 600_000);
  }

  for (const row of NON_NULL) {
    it(`non-null receiver: ${row.name}`, () => {
      const got = compare(row);
      for (const t of TIERS) {
        if (BANG_TIERS.includes(t.id)) expect(`${t.id}: ${got[t.id]}`).toBe(`${t.id}: same as control`);
        else expect(`${t.id}: ${got[t.id]!.slice(0, 8)}`).toBe(`${t.id}: REFUSED:`);
      }
    }, 600_000);
  }
});
