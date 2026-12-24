import { afterAll, describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildIrTiers, compileHex, judge, missingTierIds } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0518 (CL-BUG-008, crypto-022) — on the `--ir` path, the call names
 * `size`, `blake3` and `slhDsaVerify`, which no Rúnar surface spells, are
 * refused by every tier.
 *
 * The defect was Zig-only: stack_lower.zig's builtin map listed `size` (an
 * alias of `len`), `blake3` (an alias of `blake3Hash`) and `slhDsaVerify`.
 * Measured at HEAD e97a9684b (stale local Zig binary) on the probes below
 * (a compiled contract's IR with `len` / `blake3Hash` renamed): Zig compiled
 * the `size` and `blake3` probes to the same bytes as the originals and
 * refused `slhDsaVerify` with InvalidBuiltin; ts ("Unknown builtin
 * function"), go, rust, python, ruby ("unknown function") and java ("unknown
 * builtin") refuse all three.
 *
 * What this proves: every tier's `--ir` CLI refuses each probe, and names the
 * function (Zig's error channel carries no name: its diagnostic is
 * InvalidBuiltin, the same as for any unknown name); the controls (`len`,
 * `blake3Hash`) compile to one hex in all seven tiers, so a refusal is keyed
 * on the name, not on the program.
 * What it does NOT prove: anything on the source path (no surface spells
 * these names; the typecheckers refuse them).
 *
 * Locally the Zig rows of `size` and `blake3` fail until
 * compilers/zig/zig-out/bin/runar-zig is rebuilt from this source (CI pins
 * Zig 0.16.0).
 */

const DIR = mkdtempSync(join(tmpdir(), 'f0518-ir-alias-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));

/** `unlock(m, h) { assert(<func>(m) === h) }`, every value a ByteString. */
function probe(func: string) {
  return {
    contractName: 'F0518Probe',
    properties: [],
    methods: [
      {
        name: 'unlock',
        isPublic: true,
        params: [
          { name: 'm', type: 'ByteString' },
          { name: 'h', type: 'ByteString' },
        ],
        body: [
          { name: 't0', value: { kind: 'load_param', name: 'm' } },
          { name: 't1', value: { kind: 'call', func, args: ['t0'] } },
          { name: 't2', value: { kind: 'load_param', name: 'h' } },
          { name: 't3', value: { kind: 'bin_op', op: '===', left: 't1', right: 't2' } },
          { name: 't4', value: { kind: 'assert', value: 't3' } },
        ],
      },
    ],
  };
}

let n = 0;
function write(ir: unknown): string {
  const p = join(DIR, `p${n++}.ir.json`);
  writeFileSync(p, JSON.stringify(ir));
  return p;
}

const ALL_TIERS = buildIrTiers();
const TIERS = ALL_TIERS.filter((t) => t.cmd !== null);

describe('F-0518: --ir call names no surface spells are refused by every tier', () => {
  it('the matrix is complete', () => {
    expect(TIERS.map((t) => t.id)).toContain('zig');
    if (isCiEnv(process.env)) expect(missingTierIds(ALL_TIERS)).toEqual([]);
  });

  for (const func of ['size', 'blake3', 'slhDsaVerify']) {
    it(`refused: an --ir call to ${func}`, () => {
      const path = write(probe(func));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        expected[tier.id] = 'rejected';
        const r = judge(tier, path);
        const named = tier.id === 'zig' ? /InvalidBuiltin/.test(r.diag) : r.diag.includes(func);
        got[tier.id] =
          r.verdict === 'rejected'
            ? named
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
            : `ACCEPTED: ${compileHex(tier, path).slice(0, 80)}`;
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const func of ['len', 'blake3Hash']) {
    it(`control compiles to one hex in every tier: ${func}`, () => {
      const path = write(probe(func));
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const hex = compileHex(tier, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex.slice(0, 80)}`;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      expect(want.length).toBeGreaterThan(0);
    }, 900_000);
  }
});
