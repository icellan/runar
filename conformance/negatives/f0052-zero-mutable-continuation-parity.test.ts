import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile } from '../../packages/runar-compiler/src/index.js';
import type { ANFProgram } from '../../packages/runar-compiler/src/index.js';
import {
  F52_TWIN_SOURCE,
  zeroMutableIr,
} from '../../packages/runar-testing/src/__tests__/helpers/f0052-zero-mutable-ir.js';
import { buildIrTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0052 (CL-BUG-056, AG-BUG-024) — `computeStateOutput` /
 * `computeStateOutputHash` append the 0x6a separator only when the contract
 * has a state section. Seven tiers, `--ir` front door.
 *
 * Before the fix all seven tiers emitted the SAME wrong bytes for a
 * zero-mutable StatefulSmartContract (the parity gate could not see it): both
 * builders pushed `<6a> OP_CAT` unconditionally, so the continuation the
 * script demanded was `codePart || 6a` while the deployed script, every SDK's
 * continuation and the next spend's clause 8a (`SIZE(rest) == 0`) are the
 * bare `codePart`. The path is `--ir`-only: from source, a zero-mutable
 * contract that builds a continuation gets the hidden mutable
 * `_spentOutpointHash` field (D25 'bind'), and a source call to either builtin
 * is refused (N-459).
 *
 * The execution half lives in
 * `packages/runar-testing/src/__tests__/f0052-zero-mutable-continuation-spend.test.ts`,
 * which spends the TS bytes on the real `@bsv/sdk` Spend engine (the deployed
 * script as continuation accepted, `deployed || 6a` refused). This file holds
 * every other tier to those bytes.
 *
 * What this proves: for both builders, every available tier's `--ir` CLI
 * emits exactly the TS bytes for the zero-mutable program, and those are not
 * the pinned pre-fix bytes; for the has-state twin (the control), every tier
 * still emits the pinned bytes, so the fix is byte-neutral wherever a
 * state section exists. `pre` digests were measured on the six pre-fix native
 * binaries (Go, Rust, Python, Zig, Ruby, Java), which agreed. The twin's digest
 * was re-measured in all seven tiers when it gained `_spentOutpointHash`.
 * What it does NOT prove: execution in the non-TS tiers beyond byte equality
 * with the executed TS bytes; the `--source` front door (unreachable for this
 * shape); constant folding (the `--ir` path never folds).
 */

const sha16 = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex').slice(0, 16);
const TIERS = buildIrTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');

/** ANF JSON as the `--ir` loaders read it: bigints as bare JSON integers. */
function irJson(p: ANFProgram): string {
  return JSON.stringify(p, (_k, v) => (typeof v === 'bigint' ? `__F52BIG${v}__` : v), 1).replace(
    /"__F52BIG(-?\d+)__"/g,
    '$1',
  );
}

interface Probe { name: string; ir: (twin: ANFProgram) => ANFProgram; pre: string; control: boolean }

const PROBES: Probe[] = [
  {
    name: 'zero-mutable computeStateOutput',
    ir: (twin) => zeroMutableIr(twin, false),
    pre: '84ce0671f052e094',
    control: false,
  },
  {
    name: 'zero-mutable computeStateOutputHash',
    ir: (twin) => zeroMutableIr(twin, true),
    pre: '3a36fc1aa410cbbc',
    control: false,
  },
  { name: 'has-state twin (control)', ir: (twin) => twin, pre: '377c4c68e4382b9c', control: true },
];

let dir = '';
let twin: ANFProgram;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0052-zm-'));
  const r = compile(F52_TWIN_SOURCE, { fileName: 'F52Twin.runar.ts', disableConstantFolding: true });
  expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  twin = r.anf!;
});

describe('F-0052: zero-mutable continuation builders lower the same, correct bytes in every tier', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const p of PROBES) {
    describe(p.name, () => {
      let path = '';
      let tsHex = '';
      beforeAll(() => {
        const ir = p.ir(twin);
        // Anti-vacuity: the probe is the shape it claims to be.
        const mutable = ir.properties.filter((x) => !x.readonly).length;
        expect(mutable).toBe(p.control ? 2 : 0);
        path = join(dir, `${p.name.replace(/\W+/g, '-')}.ir.json`);
        writeFileSync(path, irJson(ir));
        tsHex = compileHex(TS_TIER!, path);
      }, 240_000);

      if (p.control) {
        it('the TS reference still emits its pinned bytes', () => {
          expect(sha16(tsHex)).toBe(p.pre);
        });
      } else {
        it('the TS reference no longer emits the pre-fix bytes', () => {
          expect(sha16(tsHex)).not.toBe(p.pre);
        });
      }

      for (const tier of TIERS.filter((t) => t.id !== 'ts')) {
        it(`${tier.id} emits the TS reference bytes`, () => {
          expect(sha16(compileHex(tier, path))).toBe(sha16(tsHex));
        }, 240_000);
      }
    });
  }
});
