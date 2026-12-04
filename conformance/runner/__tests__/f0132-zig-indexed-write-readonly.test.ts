import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { buildSourceTiers, compileHex, judge, type Tier } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0132 (AG-BUG-039, item 2): .runar.zig readonly inference and indexed writes
// ---------------------------------------------------------------------------
//
// The Zig surface has no `readonly` keyword. A stateful field with no default
// is inferred readonly unless a method assigns it. Each tier's .runar.zig
// parser decided "assigns it" by looking for an assignment whose target is
// `self.<prop>` itself. An indexed write, `self.vals[1] = v` or
// `self.grid[0][1] += v`, has an index-access target, so the walk missed it
// and marked the FixedArray readonly. Measured at 28784b726:
//
//   ts, go, rust, python, ruby, java: wrong. The source is refused with an
//     extra "cannot assign to readonly property 'vals'" error that the
//     equivalent .runar.ts contract does not produce (ts and rust also warn
//     "StatefulSmartContract has no mutable properties").
//   zig: right for a single index (its parser records the base property of
//     `self.vals[i]`), wrong for a nested one (`self.grid[0][1]`, base name
//     "unknown"). Its validator does not report that write either, so the Zig
//     gap does not show on the CLI; compilers/zig/src/frontend/readonly_inference.zig
//     has the unit test for it.
//
// Severity, as measured: the reviewer's "state update lost" does not happen.
// The inference only runs on a field with NO default. A FixedArray field with
// no default has to get its value from a constructor parameter, and every
// tier refuses a FixedArray constructor parameter ("Constructor parameter
// 'vals' cannot be a FixedArray") and a field the constructor does not set.
// So every program that reaches the wrong flag is refused anyway: no tier
// emitted bytes for one before the fix, and none does after. The visible
// defect is a wrong diagnostic and a wrong `readonly` flag in the AST.
//
// What this file checks, with every available tier's real `source -> hex` CLI:
//   - INDEXED_WRITES: the shapes are refused for the FixedArray constructor
//     parameter, never with a readonly-write error and never with the "no
//     mutable properties" warning. Red on HEAD in ts/go/rust/python/ruby/java.
//     The .runar.ts twins (the reference surface) are checked the same way.
//   - Control: an explicit `runar.Readonly([2]i64)` field written by index
//     is still refused as a readonly write in every tier.
//   - Control: a FixedArray WITH a default, written by index, compiles to the
//     same bytes in every tier, from .runar.zig and from its .runar.ts twin.
//     The TS tier executes that contract and checks the committed state in
//     packages/runar-testing/src/__tests__/f0132-zig-indexed-write-vm.test.ts.
//
// What it does NOT prove: the `readonly` flag on a field that is only read
// (not observable on the CLI, the shapes are refused; each tier's parser unit
// test checks it); the other eight surfaces (their parsers have their own
// readonly rules); a nested write to an explicit `runar.Readonly` field, which
// the Zig tier compiles while the other six refuse it (a separate validator
// defect in the Zig tier, reported with F-0132, not fixed here).

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0132-zig-indexed-write-'));
const SPAWN_TIMEOUT = 240_000;

function zigContract(name: string, fields: string, ctorParams: string, ctorInit: string, body: string): string {
  return `const runar = @import("runar");

pub const ${name} = struct {
    pub const Contract = runar.StatefulSmartContract;

${fields}

    pub fn init(${ctorParams}) ${name} {
        return .{${ctorInit}};
    }

    pub fn set(self: *${name}, i: i64, v: i64) void {
${body}
    }
};
`;
}

/**
 * Indexed writes to FixedArray fields with no default (constructor-supplied).
 * Every tier must refuse them for the FixedArray constructor parameter and
 * must NOT call the written field readonly.
 */
const INDEXED_WRITES: Record<string, { zig: string; ts: string }> = {
  ConstIndexWrite: {
    zig: zigContract(
      'ConstIndexWrite',
      '    vals: [3]i64,',
      'vals: [3]i64',
      ' .vals = vals ',
      '        self.vals[1] = v;\n        runar.assert(i == 0);',
    ),
    ts: `import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';

class ConstIndexWrite extends StatefulSmartContract {
  vals: FixedArray<bigint, 3>;
  constructor(vals: FixedArray<bigint, 3>) { super(vals); this.vals = vals; }
  public set(i: bigint, v: bigint) {
    this.vals[1] = v;
    assert(i === 0n);
  }
}
`,
  },
  NestedCompoundWrite: {
    zig: zigContract(
      'NestedCompoundWrite',
      '    grid: [2][2]i64,',
      'grid: [2][2]i64',
      ' .grid = grid ',
      '        self.grid[0][1] += v;\n        runar.assert(i == 0);',
    ),
    ts: `import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';

class NestedCompoundWrite extends StatefulSmartContract {
  grid: FixedArray<FixedArray<bigint, 2>, 2>;
  constructor(grid: FixedArray<FixedArray<bigint, 2>, 2>) { super(grid); this.grid = grid; }
  public set(i: bigint, v: bigint) {
    this.grid[0][1] += v;
    assert(i === 0n);
  }
}
`,
  },
  WriteInIfWithReadInIndex: {
    zig: zigContract(
      'WriteInIfWithReadInIndex',
      '    vals: [3]i64,\n    other: [2]i64,\n    ro: [2]i64,',
      'vals: [3]i64, other: [2]i64, ro: [2]i64',
      ' .vals = vals, .other = other, .ro = ro ',
      '        if (v > 0) {\n            self.vals[i] = v;\n        }\n        self.other[self.ro[0]] = v;\n        runar.assert(self.ro[1] == 0);',
    ),
    ts: `import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';

class WriteInIfWithReadInIndex extends StatefulSmartContract {
  vals: FixedArray<bigint, 3>;
  other: FixedArray<bigint, 2>;
  readonly ro: FixedArray<bigint, 2>;
  constructor(vals: FixedArray<bigint, 3>, other: FixedArray<bigint, 2>, ro: FixedArray<bigint, 2>) {
    super(vals, other, ro);
    this.vals = vals;
    this.other = other;
    this.ro = ro;
  }
  public set(i: bigint, v: bigint) {
    if (v > 0n) {
      this.vals[i] = v;
    }
    this.other[this.ro[0]] = v;
    assert(this.ro[1] === 0n);
  }
}
`,
  },
};

const FIXED_ARRAY_CTOR = /constructor parameter '\w+' cannot be a FixedArray/i;
const READONLY_WRITE = /readonly property/i;
const NO_MUTABLE = /no mutable properties/i;

/** Control: an explicit Readonly FixedArray written by index stays refused. */
const EXPLICIT_READONLY = `const runar = @import("runar");

pub const ExplicitReadonlyWrite = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,
    g: runar.Readonly([2]i64) = .{ 0, 0 },

    pub fn init() ExplicitReadonlyWrite {
        return .{};
    }

    pub fn set(self: *ExplicitReadonlyWrite, v: i64) void {
        self.g[1] = v;
        self.count += 1;
        runar.assert(v > 0);
    }
};
`;

/** Control: a FixedArray WITH a default, written by index, compiles. */
const CELLS_ZIG = `const runar = @import("runar");

pub const Cells = struct {
    pub const Contract = runar.StatefulSmartContract;

    vals: [3]i64 = .{ 0, 0, 0 },

    pub fn init() Cells {
        return .{};
    }

    pub fn set(self: *Cells, v: i64) void {
        self.vals[1] = v;
        runar.assert(v > 0);
    }
};
`;
const CELLS_TS = `import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';

class Cells extends StatefulSmartContract {
  vals: FixedArray<bigint, 3> = [0n, 0n, 0n];
  constructor() { super(); }
  public set(v: bigint) {
    this.vals[1] = v;
    assert(v > 0n);
  }
}
`;

function write(file: string, src: string): string {
  const path = join(DIR, file);
  writeFileSync(path, src);
  return path;
}

const compiled = new Map<string, string>();
function hexOf(tier: Tier, file: string, src: string): string {
  const key = `${tier.id}/${file}`;
  let hex = compiled.get(key);
  if (hex === undefined) {
    hex = compileHex(tier, write(file, src));
    compiled.set(key, hex);
  }
  return hex;
}

describe('F-0132: a .runar.zig FixedArray written only by index is not inferred readonly (all 7 tiers)', () => {
  it('every tier is built (strict in CI, ts + a peer locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('ts');
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const [name, { zig, ts }] of Object.entries(INDEXED_WRITES)) {
    for (const [ext, src] of [['zig', zig], ['ts', ts]] as const) {
      for (const tier of available) {
        it(`${tier.id}: ${name}.runar.${ext} is refused for the FixedArray constructor parameter, not as a readonly write`, () => {
          const { verdict, diag } = judge(tier, write(`${name}.runar.${ext}`, src));
          expect(verdict, `${tier.id} accepted ${name}.runar.${ext}`).toBe('rejected');
          expect(diag).toMatch(FIXED_ARRAY_CTOR);
          expect(diag, `${tier.id} calls an indexed-written field readonly`).not.toMatch(READONLY_WRITE);
          expect(diag, `${tier.id} infers no mutable properties`).not.toMatch(NO_MUTABLE);
        }, SPAWN_TIMEOUT);
      }
    }
  }

  for (const tier of available) {
    it(`${tier.id}: an explicit runar.Readonly FixedArray written by index is still refused as a readonly write`, () => {
      const { verdict, diag } = judge(tier, write('ExplicitReadonlyWrite.runar.zig', EXPLICIT_READONLY));
      expect(verdict, `${tier.id} accepted a write to a Readonly field`).toBe('rejected');
      expect(diag).toMatch(READONLY_WRITE);
    }, SPAWN_TIMEOUT);
  }

  it('a defaulted FixedArray written by index compiles to the same bytes in every tier, from .runar.zig and .runar.ts', () => {
    const rows = available.flatMap((t) => [
      [`${t.id}/zig`, hexOf(t, 'Cells.runar.zig', CELLS_ZIG)] as const,
      [`${t.id}/ts`, hexOf(t, 'Cells.runar.ts', CELLS_TS)] as const,
    ]);
    const distinct = new Set(rows.map(([, hex]) => hex));
    expect(distinct.size, `disagree: ${rows.map(([id, hex]) => `${id}=${hex.slice(0, 60)}...`).join(' ')}`).toBe(1);
  }, SPAWN_TIMEOUT * 2);
});
