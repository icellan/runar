import { describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

/**
 * F-0260 / F-0769 / F-1324 — a LOCAL declaration without an initializer is
 * refused by every tier, on every surface that can spell one.
 *
 * spec/grammar.md's VariableDeclaration production requires `= Expression`,
 * and the TS reference refuses `let fee: bigint;` with "Variable 'fee' must
 * have an initializer". Measured before the fix (fold ON, the CLI default):
 *   - .runar.ts   `let fee: bigint;`  Go, Python, Ruby, Java compiled 00a2...
 *   - .runar.move `let fee: Int;`     Go, Python, Zig, Java compiled 00a2...
 *   - .runar.sol  `int fee;`          every tier but TS compiled 00a2...
 *   - .runar.go   `var fee runar.Int` Python, Java compiled 00a2...; Zig
 *                                     failed late and unlocated (F-0769),
 *                                     and compiled it when assigned first
 *   - .runar.py   `fee: Bigint`       ALL SEVEN compiled 00a2..., TS included
 * i.e. `assert(paid >= fee)` became `paid >= 0`: any non-negative payment
 * passed the guard. (.runar.rs, .runar.zig and .runar.java were already
 * refused by every tier; .runar.rb has no local declaration syntax.)
 *
 * What this proves:
 *   - each shape below is refused by all seven tiers (a verdict: spawned,
 *     non-zero, with a real diagnostic — see tier-harness.ts);
 *   - on .runar.ts and .runar.py, every tier's diagnostic carries the shared
 *     text `Variable '<name>' must have an initializer` (on .sol/.move/.go
 *     the TS reference itself refuses with a generic parse error, so only
 *     the verdict is graded there);
 *   - the N552-N556 fixtures with the initializer written in (`= 0`) are
 *     ACCEPTED by every tier with byte-identical hex, so the refusal is the
 *     missing initializer and not the contract.
 * What it does NOT prove:
 *   - the diagnostic's column (tiers anchor it at the keyword or at the
 *     name) — only the text is graded;
 *   - contract PROPERTIES and method PARAMETERS without initializers, which
 *     stay legal (covered by the checked-in examples and conformance
 *     fixtures, and by the per-tier unit tests);
 *   - folding OFF: the refusal is a parser diagnostic, before any optimizer.
 */

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0260-'));
const DIR = __dirname;
let n = 0;

function write(ext: string, text: string): string {
  const d = mkdtempSync(join(TMP, `c${n++}-`));
  const p = join(d, `LocalNoInit.runar.${ext}`);
  writeFileSync(p, text);
  return p;
}

const fixture = (name: string) => readFileSync(join(DIR, name), 'utf8');

// [fixture, the uninitialised line, its initialised twin]
const FIXTURES: [string, string, string][] = [
  ['N552-ts-local-no-init.runar.ts', 'let fee: bigint;', 'let fee: bigint = 0n;'],
  ['N553-go-local-no-init.runar.go', 'var fee runar.Int\n', 'var fee runar.Int = 0\n'],
  ['N554-sol-local-no-init.runar.sol', 'int fee;', 'int fee = 0;'],
  ['N555-move-local-no-init.runar.move', 'let fee: Int;', 'let fee: Int = 0;'],
  ['N556-py-local-no-init.runar.py', 'fee: Bigint\n', 'fee: Bigint = 0\n'],
];

const ext = (f: string) => f.slice(f.lastIndexOf('.') + 1);

/** Replace the LAST occurrence: each fixture's header comment quotes the line. */
function replaceDecl(src: string, bad: string, repl: string): string {
  const at = src.lastIndexOf(bad);
  expect(at, `declaration ${JSON.stringify(bad)} not found`).toBeGreaterThan(0);
  return src.slice(0, at) + repl + src.slice(at + bad.length);
}

// Further shapes, as substitutions of the fixture's uninitialised line.
// [fixture, replacement, name the diagnostic must quote]
const VARIANTS: [string, string, string][] = [
  ['N552-ts-local-no-init.runar.ts', 'let fee;', 'fee'],
  ['N552-ts-local-no-init.runar.ts', 'var fee: bigint;', 'fee'],
  ['N552-ts-local-no-init.runar.ts', 'const fee: bigint;', 'fee'],
  // no `;` (legal TypeScript) and the definite-assignment `!` spelling
  ['N552-ts-local-no-init.runar.ts', 'let fee: bigint', 'fee'],
  ['N552-ts-local-no-init.runar.ts', 'let fee!: bigint;', 'fee'],
  // assigned before use: still refused, the grammar requires an initializer
  ['N552-ts-local-no-init.runar.ts', 'let fee: bigint;\n    fee = paid;', 'fee'],
  ['N552-ts-local-no-init.runar.ts', 'for (let i: bigint; i < 2n; i++) { }\n    const fee = 1n;', 'i'],
  ['N553-go-local-no-init.runar.go', 'var fee runar.Int\n\tfee = paid\n', 'fee'],
  ['N554-sol-local-no-init.runar.sol', 'bool ok;\n        int fee = 0;', 'ok'],
  ['N554-sol-local-no-init.runar.sol', 'for (int i; i < 2; i++) { }\n        int fee = 0;', 'i'],
  ['N554-sol-local-no-init.runar.sol', 'for (let i; i < 2; i++) { }\n        int fee = 0;', 'i'],
  ['N554-sol-local-no-init.runar.sol', 'for (const i; i < 2; i++) { }\n        int fee = 0;', 'i'],
  ['N555-move-local-no-init.runar.move', 'let fee;', 'fee'],
  ['N555-move-local-no-init.runar.move', 'let mut fee: Int;', 'fee'],
  ['N556-py-local-no-init.runar.py', 'fee: Bigint\n        fee = paid\n', 'fee'],
  // after a binding, the bare annotation used to re-assign the local to 0
  ['N556-py-local-no-init.runar.py', 'fee = paid\n        fee: Bigint\n', 'fee'],
];

const TEXT_GRADED = new Set(['ts', 'py']);

function expectRefusedEverywhere(path: string, e: string, name: string): void {
  const got: Record<string, string> = {};
  const want = `Variable '${name}' must have an initializer`;
  for (const tier of TIERS) {
    const r = judge(tier, path);
    if (r.verdict !== 'rejected') got[tier.id] = 'ACCEPTED';
    else if (TEXT_GRADED.has(e) && !r.diag.includes(want)) got[tier.id] = `refused without "${want}": ${r.diag.trim().slice(0, 160)}`;
    else got[tier.id] = 'refused';
  }
  expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
}

describe('F-0260: an uninitialised local declaration is refused by every tier', () => {
  for (const [name, bad, good] of FIXTURES) {
    it(`${name}: refused by every tier`, () => {
      expectRefusedEverywhere(join(DIR, name), ext(name), 'fee');
    }, 300_000);

    it(`${name} with the initializer written in: accepted, byte-identical hex`, () => {
      const p = write(ext(name), replaceDecl(fixture(name), bad, good));
      const hex: Record<string, string> = {};
      for (const tier of TIERS) hex[tier.id] = compileHex(tier, p);
      const ref = hex.ts!;
      expect(ref.length).toBeGreaterThan(0);
      expect(hex).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, ref])));
    }, 300_000);
  }

  for (const [name, repl, quoted] of VARIANTS) {
    const bad = FIXTURES.find((f) => f[0] === name)![1];
    it(`${name} with ${JSON.stringify(repl)}: refused by every tier`, () => {
      expectRefusedEverywhere(write(ext(name), replaceDecl(fixture(name), bad, repl)), ext(name), quoted);
    }, 300_000);
  }
});
