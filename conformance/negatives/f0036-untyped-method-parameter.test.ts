import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge } from './tier-harness.js';

/**
 * F-0036 — a method parameter with no type annotation is refused by every
 * tier, on every surface that can spell one (`.runar.py` and `.runar.rb`).
 *
 * The audit shape is a Python receiver that is not spelled `self`:
 *
 *   @public
 *   def increment(this):
 *       this.count = this.count + 1
 *       assert_(this.count > 0)
 *
 * Only the literal `self` is skipped as the receiver, so `this` became an
 * ordinary parameter with no type. TS and Rust refused it ("Parameter 'this'
 * in method 'increment' must have a type annotation"). The other five tiers
 * had no such rule: an untyped parameter reached the ABI with an empty type
 * that no SDK can encode, and the script consumed one more stack item than
 * the `self` control.
 *
 * Measured at a2afdc0a0, before this change:
 *   - the audit shape verbatim: Zig and Ruby tiers accepted it (660 bytes,
 *     one more than the 659-byte `self` control). Go, Python and Java already
 *     refused it, but only through the F-0034 lvalue rule on the write;
 *   - the same receiver with no write (`def check(this, x: Bigint)`), or not
 *     used at all: Go, Python, Zig, Ruby and Java all accepted it;
 *   - `.runar.rb` `def check(x)` with no `runar_public x: T`: same five tiers.
 *
 * The fix ports the TS/Rust validator rule, with its sentence, into the Go,
 * Python, Zig, Ruby and Java validators. It emits no opcodes and moves no
 * bytes. It cannot refuse a program that all seven tiers compiled before,
 * because TS and Rust already refused every program it refuses.
 *
 * What this proves, per trigger: all seven tiers refuse, with the one
 * sentence, located at the method's `def` line, naming the parameter and
 * the method. One exception, marked
 * `zigRefusesInParser`: for `def increment(me)` with a write through `me`,
 * the Zig tier refuses earlier, in its parser, with the F-0034 sentence. Controls stay accepted by
 * all seven with one script, whose SHA-256 equals the one measured before the
 * change.
 *
 * KNOWN OVER-REFUSAL, recorded on purpose: none against the seven-tier
 * language. `UNUSED` below is the nearest case: an untyped parameter that the
 * body never reads compiled on five tiers before, to a script that only
 * wastes one stack item. It is refused now, as TS and Rust always did.
 *
 * What it does NOT prove:
 *   - that `def increment(this)` compiles like the `self` control: it is
 *     refused. The reviewer's other option (treat any first parameter as the
 *     receiver) is NOT implemented;
 *   - a TYPED parameter named `this` (`def increment(this: Bigint)`, and the
 *     same on .runar.rb/.go/.rs/.zig/.move): `this.count` is then read as the
 *     contract property. Tiers split on accepting a write through it. Open;
 *   - `.runar.ts` `increment(this: bigint)`: the Go tier drops the parameter
 *     and the other six keep it, so the scripts differ by one byte. Open;
 *   - a Python method with no `self` at all, or `self` after another
 *     parameter: all seven tiers compile these as if `self` came first
 *     (`CONTROLS` pins that); native Python disagrees. Not changed here;
 *   - constructor parameters: Ruby `def initialize(count)` is untyped by
 *     design and typed from the property. Not touched;
 *   - receiver spellings on the other surfaces (Go unnamed receiver, Rust
 *     `mut self`, Zig `this: *T` or `self: i64`, Move `self: &mut T`, Java
 *     `T this`): each has a refuse-versus-control-bytes split in some tier.
 *     None produces an untyped parameter. Listed in the F-0036 report.
 */

/** Every tier prints `<file>:<line>:<col>: ` before the sentence; columns differ per tier. */
const DIAG = /\.runar\.(?:py|rb):(\d+):\d+: Parameter '([A-Za-z_]\w*)' in method '([A-Za-z_]\w*)' must have a type annotation/;

function py(methods: string): string {
  return `from runar import StatefulSmartContract, Bigint, public, assert_

class Recv(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

${methods}`;
}

function rb(methods: string): string {
  return `require 'runar'

class Recv < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

${methods}
end
`;
}

const pyWrite = (sig: string, recv: string) =>
  py(`    @public
    def increment(${sig}):
        ${recv}.count = ${recv}.count + 1
        assert_(${recv}.count > 0)
`);

const pyRead = (sig: string, recv: string) =>
  py(`    @public
    def check(${sig}):
        assert_(${recv}.count == x)
`);

interface Trigger {
  name: string;
  file: string;
  text: string;
  param: string;
  method: string;
  /**
   * The body also writes through a non-receiver name (`me.count = ...`), which
   * the F-0034 rule refuses. The Zig tier applies that rule in its parser,
   * before validation, so it reports that sentence instead (measured).
   */
  zigRefusesInParser?: true;
}

const F0034 = /Invalid assignment target: only a local variable, a parameter, a contract property or an element of a FixedArray property can be assigned\./;

const TRIGGERS: Trigger[] = [
  {
    name: '.runar.py receiver spelled `this`, property write (audit probe DYN-24 verbatim)',
    file: 'Recv.runar.py',
    text: pyWrite('this', 'this'),
    param: 'this',
    method: 'increment',
  },
  {
    name: '.runar.py receiver spelled `me`, property write',
    file: 'Recv.runar.py',
    text: pyWrite('me', 'me'),
    param: 'me',
    method: 'increment',
    zigRefusesInParser: true,
  },
  {
    name: '.runar.py receiver spelled `this`, property read only',
    file: 'Recv.runar.py',
    text: pyRead('this, x: Bigint', 'this'),
    param: 'this',
    method: 'check',
  },
  {
    name: '.runar.py receiver spelled `this` in a private helper',
    file: 'Recv.runar.py',
    text: py(`    @public
    def increment(self):
        self.bump()
        assert_(self.count > 0)

    def bump(this):
        this.count = this.count + 1
`),
    param: 'this',
    method: 'bump',
  },
  {
    name: '.runar.py untyped parameter after `self`, read',
    file: 'Recv.runar.py',
    text: pyRead('self, x', 'self'),
    param: 'x',
    method: 'check',
  },
  {
    name: '.runar.rb parameter with no `runar_public` type, receiver-style use',
    file: 'Recv.runar.rb',
    text: rb(`  runar_public
  def increment(this)
    this.count = this.count + 1
    assert this.count > 0
  end`),
    param: 'this',
    method: 'increment',
  },
  {
    name: '.runar.rb second parameter missing from `runar_public`',
    file: 'Recv.runar.rb',
    text: rb(`  runar_public x: Bigint
  def check(x, y)
    assert @count > x
  end`),
    param: 'y',
    method: 'check',
  },
];

/** Untyped and never read: five tiers compiled these before the change. */
const UNUSED: Trigger[] = [
  {
    name: '.runar.py receiver spelled `this`, never used',
    file: 'Recv.runar.py',
    text: py(`    @public
    def check(this, x: Bigint):
        assert_(x == 1)
`),
    param: 'this',
    method: 'check',
  },
  {
    name: '.runar.py untyped parameter after `self`, never used',
    file: 'Recv.runar.py',
    text: py(`    @public
    def check(self, y, x: Bigint):
        assert_(self.count == x)
`),
    param: 'y',
    method: 'check',
  },
  {
    name: '.runar.rb untyped parameter, never used',
    file: 'Recv.runar.rb',
    text: rb(`  runar_public
  def check(x)
    assert @count > 0
  end`),
    param: 'x',
    method: 'check',
  },
];

interface Control {
  name: string;
  file: string;
  text: string;
  /** SHA-256 of the script hex, measured on all seven tiers at a2afdc0a0. */
  preFixSha256: string;
}

// The two writers were re-pinned on 2026-12-28 for the `_spentOutpointHash` state field.
const INCREMENT_SHA = '47ae1d5af3f468032e7c737da72d3083818599e464612d12f6cb0c3cbda7bf0f';
const INCREMENT_X_SHA = '2677fdc8585cdfbe49c7e78ab15f06ad4c2118df5a4d9d911b1017cea6dba4a0';
const CHECK_SHA = 'f176cc040e818cd980bb6d84335b956070e46419cab9fd49ec66c0fe76674881';
const CHECK_XY_SHA = 'bc5479e4f6e1c8e1c242d246e765ca898fb4854c4d1c1c4415012384c2ea5f1b';

const CONTROLS: Control[] = [
  { name: '.runar.py `self` receiver, write', file: 'Recv.runar.py', text: pyWrite('self', 'self'), preFixSha256: INCREMENT_SHA },
  { name: '.runar.py `self` receiver, read', file: 'Recv.runar.py', text: pyRead('self, x: Bigint', 'self'), preFixSha256: CHECK_SHA },
  { name: '.runar.py no receiver at all', file: 'Recv.runar.py', text: pyWrite('', 'self'), preFixSha256: INCREMENT_SHA },
  { name: '.runar.py `self` listed twice', file: 'Recv.runar.py', text: pyWrite('self, self', 'self'), preFixSha256: INCREMENT_SHA },
  { name: '.runar.py `self` after a typed parameter', file: 'Recv.runar.py', text: pyWrite('x: Bigint, self', 'self'), preFixSha256: INCREMENT_X_SHA },
  {
    name: '.runar.py `self` between two typed parameters',
    file: 'Recv.runar.py',
    text: pyRead('y: Bigint, self, x: Bigint', 'self'),
    preFixSha256: CHECK_XY_SHA,
  },
  {
    name: '.runar.py private helper with `self`',
    file: 'Recv.runar.py',
    text: py(`    @public
    def increment(self):
        self.bump()
        assert_(self.count > 0)

    def bump(self):
        self.count = self.count + 1
`),
    preFixSha256: INCREMENT_SHA,
  },
  {
    name: '.runar.rb no parameters (untyped constructor parameter stays legal)',
    file: 'Recv.runar.rb',
    text: rb(`  runar_public
  def increment
    @count = @count + 1
    assert @count > 0
  end`),
    preFixSha256: INCREMENT_SHA,
  },
  {
    name: '.runar.rb typed parameter',
    file: 'Recv.runar.rb',
    text: rb(`  runar_public x: Bigint
  def check(x)
    assert @count == x
  end`),
    preFixSha256: CHECK_SHA,
  },
];

const TIERS = buildSourceTiers();

let dir = '';
let seq = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0036-untyped-param-'));
});
function put(file: string, text: string): string {
  const d = mkdtempSync(join(dir, `c${seq++}-`));
  const p = join(d, file);
  writeFileSync(p, text);
  return p;
}

const lastLine = (s: string) => s.trim().split('\n').pop()!.trim();
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

/** 'refused' only when the tier refused with the shared sentence, naming the parameter and the method. */
function refusal(tierId: string, path: string, t: Trigger): string {
  const r = judge(TIERS.find((x) => x.id === tierId)!, path);
  if (r.verdict !== 'rejected') return `ACCEPTED: sha256 ${sha256(lastLine(r.diag)).slice(0, 8)}`;
  if (tierId === 'zig' && t.zigRefusesInParser) {
    return F0034.test(r.diag.replace(/\s+/g, ' ')) ? 'refused' : `refused with another diagnostic: ${r.diag.slice(-200)}`;
  }
  const m = DIAG.exec(r.diag.replace(/\s+/g, ' '));
  if (!m) return `refused with another diagnostic: ${r.diag.replace(/\s+/g, ' ').slice(-200)}`;
  if (m[2] !== t.param || m[3] !== t.method) return `refused, but names '${m[2]}' in '${m[3]}'`;
  const defLine = t.text.split('\n').findIndex((l) => l.includes(`def ${t.method}(`)) + 1;
  if (Number(m[1]) !== defLine) return `refused, but located at line ${m[1]}, not the def at line ${defLine}`;
  return 'refused';
}

describe('F-0036: a method parameter with no type annotation — seven tiers', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const t of [...TRIGGERS, ...UNUSED]) {
    it(`refused by every tier with the one sentence: ${t.name}`, () => {
      const path = put(t.file, t.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) got[tier.id] = refusal(tier.id, path, t);
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, 'refused'])));
    }, 900_000);
  }

  for (const c of CONTROLS) {
    it(`control keeps its pre-fix script on every tier: ${c.name}`, () => {
      const path = put(c.file, c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'accepted' ? sha256(lastLine(r.diag)) : `REFUSED: ${r.diag.slice(-200)}`;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, c.preFixSha256])));
    }, 900_000);
  }
});
