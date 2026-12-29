import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * N-264 — seven-tier gate: call depth x nesting must not overflow the host
 * stack.
 *
 * Private methods are inlined at every call site, so F-213's per-method nesting
 * bound (MAX_SOURCE_NESTING = 128) and N-180's call-depth bound
 * (MAX_CALL_DEPTH = 128) compose MULTIPLICATIVELY: a chain of D helpers that
 * each call the next under K nested ifs is D*K nested ifs after inlining, with
 * every method inside both bounds. Measured on the CLIs before the fix at
 * D=32 x 120 (3,840 nested ifs):
 *
 *   rust   SIGABRT (stack overflow); on a 2 MiB thread stack already at D=8
 *   zig    segfault (stack overflow in stack_lower's if-lowering) from D=16
 *   java   uncaught StackOverflowError from D=16
 *   ruby   SystemStackError from D=16
 *   python `maximum recursion depth exceeded`; ts `Maximum call stack size exceeded`
 *   go     compiled (goroutine stacks grow)
 *
 * User decision R106: lower iteratively, with an explicit work stack, in every
 * tier. The source is remediation-logs/N-180/compgen.py's shape; the pinned
 * digest is sha256 of the script hex Go printed for it
 * (at c23deb24d, after the X-0004/X-0005 re-pin), whose D=8 output all seven tiers
 * already agreed on.
 *
 * Proves, for every available tier in both fold modes: D=32 x 120 compiles —
 * a real verdict, no signal, within the harness timeout — to Go's bytes.
 * Does not prove: the deepest admissible chain (D=127) for six tiers — every
 * tier's own N-264 test pins it except Zig, whose unit suite runs in Debug,
 * too slow for it; Zig's D=127 is pinned below against the CLI (N-280) —,
 * other surfaces (the composition is surface-independent: it happens after
 * parsing), nor that Go's deep output is right beyond agreeing at D=8.
 */

/** Each case spawns every tier once; the deep compile itself takes seconds. */
const CASE_TIMEOUT_MS = 600_000;
// N-216 (2026-10-21): re-pinned to the post-fix Go output (D=32: 30586 -> 30525 B, D=127: 121406 -> 121155 B); the opcode diff vs the 5b75534ec pin is only the branch-reconcile `<k> OP_ROLL` -> OP_SWAP / OP_ROT folds.
// X-0004/X-0005 (c23deb24d) re-pin: inlined helpers no longer share the caller's stack namespace (x, r, tN collide); D=8 7629 -> 7615 B, D=32 30525 -> 30463 B, D=127 121155 -> 120903 B; the opcode diff is residue-cleanup placement only (ROT/DROP/NIP/DUP); Go, Rust and TS moved identically, and old and new scripts execute as the source on @bsv/sdk Spend. Regenerate: build compilers/go, then `runar-go --source compDk120.runar.ts --hex | tr -d '\n' | shasum -a 256`, with comp(D, 120) as the n264 tests generate it.
// Restoring the caller's own bindings after an inlined call re-pins it: D=8 7615 -> 7592 B, D=32 30463 -> 30368 B, D=127 120903 -> 120523 B; the new scripts execute as the source on @bsv/sdk Spend.
const GO_DIGEST_D32 = '87e116949a48159665604885703cae31d96429dac4ba6870a20f2f9f3edfff6a';
/** sha256 of the Go-printed script hex for D=127 (regeneration command in the note above). */
const GO_DIGEST_D127 = '47f47568d2ce2d7968d9c8feafb76d25a6cd6771f8fec1b9b697201197c7f827';

/** remediation-logs/N-180/compgen.py, verbatim. */
function comp(d: number, k: number): string {
  const body = (i: number) =>
    '  let r: bigint = x;\n'
    + Array.from({ length: k }, (_, j) => `  if (x > ${j}n) {\n`).join('')
    + `  r = this.m${i + 1}(x);\n` + '  }\n'.repeat(k)
    + '  return r;\n';
  const ms = Array.from({ length: d }, (_, i) => ` private m${i}(x: bigint): bigint {\n${body(i)} }\n`).join('');
  return "import { SmartContract, assert } from 'runar-lang';\nclass P extends SmartContract {\n readonly t: bigint;\n constructor(t: bigint) { super(t); this.t = t; }\n"
    + ms + ` private m${d}(x: bigint): bigint { return x; }\n public verify(a: bigint) { assert(this.m0(a) == this.t); }\n}\n`;
}

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const FOLD_OFF_TIERS: Tier[] = TIERS.map((t) => ({
  ...t,
  argsFor: (s: string) => [...t.argsFor(s), '--disable-constant-folding'],
}));

let file = '';
let file127 = '';
beforeAll(() => {
  const dir = mkdtempSync(join(tmpdir(), 'n264-composite-'));
  file = join(dir, 'comp32k120.runar.ts');
  writeFileSync(file, comp(32, 120));
  file127 = join(dir, 'comp127k120.runar.ts');
  writeFileSync(file127, comp(127, 120));
});

describe('N-264 seven-tier composite call depth x nesting', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [mode, tiers] of [
    ['fold-on', TIERS],
    ['fold-off', FOLD_OFF_TIERS],
  ] as const) {
    it(`D=32 x 120 (${mode}): every tier compiles it to Go's bytes`, () => {
      for (const tier of tiers) {
        const hex = compileHex(tier, file);
        expect(createHash('sha256').update(hex).digest('hex'), `${tier.id} on D=32 x 120`).toBe(GO_DIGEST_D32);
      }
    }, CASE_TIMEOUT_MS);
  }

  // N-280: Zig's stack lowering kept a copy of every nested if-arm per
  // enclosing if on its compile arena — past 8 GB at D=32, OOM-killed at
  // D=127. Fixed, the ReleaseSafe CLI compiles D=127 (15,240 nested ifs) to
  // Go's bytes at a 1.16 GB peak RSS (Go: 1.03 GB). It took about 50 s while
  // compile time was quadratic in nesting depth, hence the wider spawn
  // timeout; since N-343 it takes under a second (Go: about 3 s).
  // Like the cases above, it checks the zig tier when it is built (always in
  // CI, which the first case enforces).
  it('D=127 x 120: zig compiles it to Go\'s bytes (N-280)', () => {
    const zig = TIERS.find((t) => t.id === 'zig');
    if (zig === undefined) return;
    const hex = compileHex({ ...zig, timeoutMs: CASE_TIMEOUT_MS }, file127);
    expect(createHash('sha256').update(hex).digest('hex'), 'zig on D=127 x 120').toBe(GO_DIGEST_D127);
  }, CASE_TIMEOUT_MS);
});
