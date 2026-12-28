import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildSourceTiers, compileHex, judge, missingTierIds } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * A stateful contract with a SIGHASH_SINGLE continuation carries the hidden
 * `_spentOutpointHash` field, in all seven tiers, also when every method sizes
 * its own output with addOutput. The conformance fixtures hold only the
 * mutate-only and the mixed contract; these are the addOutput-only ones.
 *
 * What this proves: every available tier emits the TS bytes for each shape with
 * constant folding on, the TS artifact ends its state with the field exactly
 * when a continuation runs under SINGLE, and only a contract without the field
 * is warned about an unsigned addOutput(extractAmount(...)).
 * What it does NOT prove: that the field stops the shared-output drain. The
 * spends are in packages/runar-sdk/src/__tests__/single-outpoint-binding.test.ts.
 */
const line = (...methods: string[]) => `import { StatefulSmartContract, assert, extractAmount } from 'runar-lang';

class Line extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  ${methods.join('\n\n  ')}
}
`;
const step = (mode: string, name = 'step') =>
  `${mode === '' ? '' : `/** @sighash ${mode} */\n  `}public ${name}() { this.addOutput(extractAmount(this.txPreimage), this.count + 1n); }`;

const SHAPES: Array<{ name: string; src: string; bound: boolean }> = [
  { name: 'SINGLE addOutput', src: line(step('SINGLE|FORKID')), bound: true },
  { name: 'SINGLE|ANYONECANPAY addOutput', src: line(step('SINGLE|ANYONECANPAY|FORKID')), bound: true },
  { name: 'SINGLE addOutput beside an ALL one', src: line(step('SINGLE|FORKID'), step('', 'stepAll')), bound: true },
  { name: 'ALL addOutput only', src: line(step('')), bound: false },
];

const DIR = mkdtempSync(join(tmpdir(), 'single-outpoint-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const WARNING = 'twin-input aliasing';

describe('the spent-outpoint field of a SINGLE continuation, seven tiers', () => {
  it('has every tier in CI', () => {
    expect(available.length).toBeGreaterThan(1);
    if (isCiEnv(process.env)) expect(missingTierIds(TIERS)).toEqual([]);
  });

  SHAPES.forEach(({ name, src, bound }) => {
    describe(name, () => {
      const dir = mkdtempSync(join(DIR, 's-'));
      const file = join(dir, 'Line.runar.ts');
      writeFileSync(file, src);
      const r = compile(src, { fileName: 'Line.runar.ts' });

      it('TS: the field is the last state field exactly when a continuation is SINGLE', () => {
        expect(r.artifact!.stateFields!.map((f) => f.name)).toEqual(bound ? ['count', '_spentOutpointHash'] : ['count']);
        expect(r.diagnostics.some((d) => d.message.includes(WARNING))).toBe(!bound);
      });

      for (const tier of available) {
        it(`${tier.id}: same bytes as TS, same warning`, () => {
          expect(compileHex(tier, file)).toBe(r.artifact!.script);
          expect(judge(tier, file).diag.includes(WARNING)).toBe(!bound);
        }, 240_000);
      }
    });
  });
});
