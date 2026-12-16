import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0188 (CL-BUG-176) — a stray `.` in a `.runar.zig` method cannot make
// the Zig tier drop the code around it.
//
// The defect, three paths in compilers/zig/src/passes/parse_zig.zig, all
// Zig-only (the other six tiers refused every row below at HEAD 88c8a0b08):
//   A `parsePrimary`'s `.dot` arm handles the one primary that starts with
//     `.`, the list literal `.{ ... }`. Any other `.` made it return null
//     with no diagnostic, and the statement loop skipped one more token. The
//     audit probe ZigDotTypo therefore lost `. runar . assert` and compiled
//     `(runar.checkSig(sig, self.pk));` as a bare expression statement:
//     `7c00ac7c519c77`, whose CHECKSIG result is NIPped, so only `a == 1` is
//     enforced (spent with sig=OP_0 on bitcoin-sv 1.2.3 in the audit).
//   B1 `parsePostfix` reduced a receiver to a name ("unknown" for a call or
//     an index) and replaced the expression, and took any `<x>.runar.f(...)`
//     as the `runar.` namespace. A `.` typed for `;` after a complete call,
//     `runar.assert(runar.checkSig(sig, self.pk)) . runar.assert(a > 0);`,
//     compiled as `runar.assert(a > 0)` alone: `7600a069519c77`, no CHECKSIG.
//   B2 `parseReturnStmt` skipped `return .{ ... }` to its `}` and read a bare
//     `return;`, so a void helper's
//     `return .{ runar.assert(runar.checkSig(sig, self.pk)) };` compiled to
//     `519c77`, no CHECKSIG. It also, like the init-body loop, dropped any
//     other `.` after `return` (`return . x > 0;` compiled as `return x > 0;`).
//
// The rule. Every tier refuses each row. The Zig tier reports, at the `.`
// (`<file>:<line>:<column>: `, 1-based line, 0-based column):
//   `unexpected token: '.'` for A, B1 and `return . x`;
//   `'return .{ ... }' is only supported as the struct return of 'init'` for
//   B2. The other tiers keep their own sentences, so only Zig's text and
//   position are pinned.
//
// What this proves, per tier, fold ON and fold OFF:
//   - the verbatim probe and the other shapes that reached arm A (`.` glued
//     to the statement, `..`, `. .`, `.*` at statement start, `.x` as a
//     declaration value), B1 spaced and glued, B2, and `return . x > 0;` in
//     a helper and `return . pk;` in `init` are refused by all seven tiers,
//     Zig at the `.`;
//   - a non-`pub` `fn init` (a callable method in the Zig tier) whose
//     struct return is not a field list (R2, R2' beside a `pub fn init`, a
//     mixed literal) is refused by all seven, Zig with the six tiers'
//     sentence `expected '.' before struct-init field name`; one whose field
//     value evaluates something (`.pk = runar.assert(...)`,
//     `.pk = runar.hash160(pk)`) is refused by all seven, Zig at the `.` of
//     `return .{` (the six refuse it with their constructor-parameter rule);
//   - `return .{ ... }` nested under `if` in `pub fn init` or non-`pub`
//     `fn init` is refused by all seven tiers, Zig at the `.` with the B2
//     sentence (Zig used to skip it as a bare `return;`);
//   - the controls compile to one hex in all seven tiers: the probe without
//     the `.` (also the `init` control, `7c00ad519c`), a non-`pub` `fn init`
//     whose top-level `return .{ .pk = pk };` is the struct return
//     (`7c00ad519c`; Zig keeps accepting it), B1 with `;` for the `.`
//     (`7c00ad7600a069519c`, CHECKSIG kept), and the helper row without the
//     `.`, so those rows are refused for the `.` and nothing else.
// What it does NOT prove:
//   - stray tokens other than `.`: `,`, `;`, `)`, `]`, `:`, `=>`, `&`, `}`
//     at statement start, and `,` `:` `..` `)` `]` `}` `=>` `;;` `@` `&` `|`
//     `~` between two statements, were measured refused by the Zig tier
//     before this change and are not pinned here;
//   - spend behaviour (refused shapes have no script).
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0188-'));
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

/**
 * The method body's first statement sits on line 13, indented eight spaces;
 * `init`'s return on line 9; an optional private helper starts on line 17,
 * its first body line on line 18.
 */
const zig = (first: string, helper = '', initReturn = 'return .{ .pk = pk };', initKw = 'pub fn') => `const runar = @import("runar");

pub const ZigDotTypo = struct {
    pub const Contract = runar.SmartContract;

    pk: runar.PubKey,

    ${initKw} init(pk: runar.PubKey) ZigDotTypo {
        ${initReturn}
    }

    pub fn unlock(self: *const ZigDotTypo, sig: runar.Sig, a: i64) void {
        ${first}
        runar.assert(a == 1);
    }
${helper}};
`;

/**
 * A contract with no `pub fn init`: a non-`pub` `fn init` taking `sig`,
 * whose body `return <literal>;` sits on line 9, called from `unlock`.
 */
const zigInitMethod = (literal: string) => `const runar = @import("runar");

pub const ZigDotTypo = struct {
    pub const Contract = runar.SmartContract;

    pk: runar.PubKey,

    fn init(self: *const ZigDotTypo, sig: runar.Sig) void {
        return ${literal};
    }

    pub fn unlock(self: *const ZigDotTypo, sig: runar.Sig, a: i64) void {
        self.init(sig);
        runar.assert(a == 1);
    }
};
`;
const STRUCT_INIT_DOT = "expected '.' before struct-init field name";
const INIT_FIELD_VALUE = (f: string) => `field '${f}' of the struct return of a non-pub 'init' must be a name or a literal`;

/** Verbatim audit probe ZigDotTypo.runar.zig. */
const PROBE = zig('. runar.assert(runar.checkSig(sig, self.pk));');
const CHECK = 'runar.assert(runar.checkSig(sig, self.pk));';
const CONTROL = zig(CHECK);
const B1 = 'runar.assert(runar.checkSig(sig, self.pk)) . runar.assert(a > 0);';
const B1_CONTROL = zig('runar.assert(runar.checkSig(sig, self.pk)); runar.assert(a > 0);');
/** Every tier's bytes for B1_CONTROL (CHECKSIGVERIFY kept). */
const B1_CONTROL_HEX = '7c00ad7600a069519c';
/** Zig's bytes for the probe before the fix: the CHECKSIG result is NIPped. */
const ZIG_PROBE_HEX = '7c00ac7c519c77';

interface Bad {
  name: string;
  text: string;
  /** `line:column` of the stray `.` in Zig's diagnostic. */
  at: string;
  /** Zig's sentence, when not `unexpected token: '.'`. */
  msg?: string;
}

const BAD: Bad[] = [
  { name: 'audit probe ZigDotTypo (verbatim)', text: PROBE, at: '13:8' },
  { name: '.runar.assert(...) (dot glued)', text: zig('.runar.assert(runar.checkSig(sig, self.pk));'), at: '13:8' },
  { name: '.. runar.assert(...)', text: zig('.. runar.assert(runar.checkSig(sig, self.pk));'), at: '13:8' },
  { name: '. . runar.assert(...)', text: zig('. . runar.assert(runar.checkSig(sig, self.pk));'), at: '13:8' },
  { name: '.* runar.assert(...)', text: zig('.* runar.assert(runar.checkSig(sig, self.pk));'), at: '13:8' },
  {
    name: 'const ok = .x; as a declaration value',
    text: zig('const ok = .x;\n        runar.assert(runar.checkSig(sig, self.pk));'),
    at: '13:19',
  },
  // B1: a `.` typed for `;` after a complete call (pre-fix Zig 7600a069519c77).
  { name: 'B1: assert(checkSig(...)) . runar.assert(a > 0);', text: zig(B1), at: '13:51' },
  {
    name: 'B1 glued: assert(checkSig(...)).runar.assert(a > 0);',
    text: zig('runar.assert(runar.checkSig(sig, self.pk)).runar.assert(a > 0);'),
    at: '13:50',
  },
  // B2: `return .{ ... }` in a void helper (pre-fix Zig 519c77).
  {
    name: 'B2: void helper return .{ runar.assert(runar.checkSig(...)) };',
    text: zig(
      'self.h(sig);',
      '\n    fn h(self: *const ZigDotTypo, sig: runar.Sig) void {\n        return .{ runar.assert(runar.checkSig(sig, self.pk)) };\n    }\n',
    ),
    at: '18:15',
    msg: "'return .{ ... }' is only supported as the struct return of 'init'",
  },
  {
    name: 'helper return . x > 0;',
    text: zig(
      'runar.assert(runar.checkSig(sig, self.pk)); runar.assert(self.h(a));',
      '\n    fn h(self: *const ZigDotTypo, x: i64) bool {\n        _ = self;\n        return . x > 0;\n    }\n',
    ),
    at: '19:15',
  },
  // Round 3: `return .{ ... }` nested under `if` in `init` (either spelling)
  // was skipped by Zig as a bare `return;`; the six other tiers refuse it.
  {
    name: 'pub fn init: if (true) { return .{ .pk = pk }; }',
    text: zig(CHECK, '', 'if (true) { return .{ .pk = pk }; }'),
    at: '9:27',
    msg: "'return .{ ... }' is only supported as the struct return of 'init'",
  },
  {
    name: 'non-pub fn init: if (true) { return .{ .pk = pk }; }',
    text: zig(CHECK, '', 'if (true) { return .{ .pk = pk }; }', 'fn'),
    at: '9:27',
    msg: "'return .{ ... }' is only supported as the struct return of 'init'",
  },
  // Round 4: a non-`pub` `fn init` is a callable method in the Zig tier and
  // its struct return used to be skipped unseen (pre-fix Zig 519c77, no
  // CHECKSIG); the six other tiers parse it as constructor fields.
  {
    name: 'R2: non-pub fn init returning .{ runar.assert(runar.checkSig(...)) }, called as self.init(sig)',
    text: zigInitMethod('.{ runar.assert(runar.checkSig(sig, self.pk)) }'),
    at: '9:18',
    msg: STRUCT_INIT_DOT,
  },
  {
    name: "R2': the same fn init beside a pub fn init",
    text: zig(
      'self.init(sig);',
      '\n    fn init(self: *const ZigDotTypo, sig: runar.Sig) void {\n        return .{ runar.assert(runar.checkSig(sig, self.pk)) };\n    }\n',
    ),
    at: '18:18',
    msg: STRUCT_INIT_DOT,
  },
  {
    name: 'non-pub fn init: mixed literal .{ .pk = self.pk, runar.assert(...) }',
    text: zigInitMethod('.{ .pk = self.pk, runar.assert(runar.checkSig(sig, self.pk)) }'),
    at: '9:33',
    msg: STRUCT_INIT_DOT,
  },
  {
    name: 'non-pub fn init: field value .pk = runar.assert(runar.checkSig(...))',
    text: zigInitMethod('.{ .pk = runar.assert(runar.checkSig(sig, self.pk)) }'),
    at: '9:15',
    msg: INIT_FIELD_VALUE('pk'),
  },
  {
    name: 'non-pub fn init(pk): field value .pk = runar.hash160(pk)',
    text: zig(CHECK, '', 'return .{ .pk = runar.hash160(pk) };', 'fn'),
    at: '9:15',
    msg: INIT_FIELD_VALUE('pk'),
  },
  {
    name: 'init return . pk;',
    text: zig('runar.assert(runar.checkSig(sig, self.pk));', '', 'return . pk;'),
    at: '9:15',
  },
];

describe('F-0188: a stray `.` before a .runar.zig statement is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, 'ZigDotTypo.runar.zig');
      const zigWant = `ZigDotTypo.runar.zig:${c.at}: ${c.msg ?? "unexpected token: '.'"}`;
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
              ? tier.id !== 'zig' || r.diag.includes(zigWant)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const CONTROLS: { name: string; text: string; hex?: string }[] = [
    { name: 'the probe without the `.`', text: CONTROL, hex: '7c00ad519c' },
    // Round 3: a non-`pub` `fn init` is the constructor in every tier; its
    // top-level `return .{ .pk = pk };` stays accepted by Zig.
    { name: 'non-pub fn init with return .{ .pk = pk };', text: zig(CHECK, '', 'return .{ .pk = pk };', 'fn'), hex: '7c00ad519c' },
    { name: 'B1 with `;` for the `.`', text: B1_CONTROL, hex: B1_CONTROL_HEX },
    {
      name: 'helper return x > 0; (no `.`)',
      text: zig(
        'runar.assert(runar.checkSig(sig, self.pk)); runar.assert(self.h(a));',
        '\n    fn h(self: *const ZigDotTypo, x: i64) bool {\n        _ = self;\n        return x > 0;\n    }\n',
      ),
    },
  ];
  for (const c of CONTROLS) {
    it(`control compiles to one hex in all seven tiers: ${c.name}`, () => {
      const path = write(c.text, 'ZigDotTypo.runar.zig');
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          if (want === '') want = hex;
          got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
        }
        expect(want, `fold ${off ? 'off' : 'on'}`).not.toBe(ZIG_PROBE_HEX);
        if (c.hex) expect(want, `fold ${off ? 'off' : 'on'}`).toBe(c.hex);
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
