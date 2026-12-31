import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BrokenTier,
  REPO,
  Tier,
  buildIrTiers,
  buildSourceTiers,
  resolveTsxLoader,
  verdict,
} from './tier-harness.js';

/**
 * The TypeScript tier of this directory is spawned from a bundle of
 * `packages/runar-cli/src` and `packages/runar-compiler/src` (`ts-cli/build.mjs`)
 * instead of through tsx, which took about 75% of the suite's time.
 *
 * PROVES: for accepted, refused and mis-driven command lines, the bundle exits
 * with the same status and prints the same bytes on stdout and stderr as tsx;
 * and a CLI that cannot load its compiler is a broken tier, not a refusal.
 * DOES NOT PROVE: the same for every input of the suite.
 */
const NEG = __dirname;
const tsx = resolveTsxLoader();
const ts = buildSourceTiers().find((t) => t.id === 'ts')!;

describe('the bundled TypeScript CLI', () => {
  it('drives both ts lanes, through the unbundled entry point', () => {
    for (const tier of [ts, buildIrTiers().find((t) => t.id === 'ts')!]) {
      expect(tier.prefix[1]).toMatch(/ts-cli\/[0-9a-f]{32}\/loader\.mjs$/);
      expect(tier.prefix.slice(2)).toEqual([join(REPO, 'packages/runar-cli/src/bin.ts'), 'compile']);
    }
  });

  it.each([
    ['an accepted contract', [join(NEG, 'positive-control.runar.ts'), '--hex']],
    ['a type error', [join(NEG, 'N02-type-mismatch.runar.ts'), '--hex']],
    ['a refused Python contract', [join(NEG, 'N07-undeclared-var.runar.ts'), join(NEG, 'N107-py-staticmethod.runar.py'), '--hex']],
    ['a refused Solidity contract', [join(NEG, 'N24-sha256digest-alias-sol.runar.sol'), '--hex']],
    ['IR input', ['--from-ir', join(REPO, 'conformance/tests/basic-p2pkh/expected-ir.json'), '--hex']],
    ['IR input that is not JSON', ['--from-ir', join(NEG, 'positive-control.runar.ts'), '--hex']],
    ['a missing file', [join(NEG, 'no-such-file.runar.ts'), '--hex']],
    ['an unknown flag', ['--definitely-not-a-real-flag']],
  ])('answers %s exactly as tsx does', (_label, args) => {
    const run = (prefix: string[]) => {
      const { status, signal, stdout, stderr } = spawnSync(ts.cmd!, [...prefix, ...args], { cwd: ts.cwd, encoding: 'utf-8' });
      return { status, signal, stdout, stderr };
    };
    const viaTsx = run(['--import', tsx!, ...ts.prefix.slice(2)]);
    expect(viaTsx.stdout + viaTsx.stderr).not.toBe('');
    expect(run(ts.prefix)).toEqual(viaTsx);
  });

  it('a CLI that cannot load its compiler is BROKEN, not "rejected"', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ts-cli-'));
    try {
      const cli = join(dir, 'cli.mjs');
      writeFileSync(cli, "console.error('  Error: could not load the Rúnar compiler (x): boom'); process.exitCode = 1;");
      const broken: Tier = { ...ts, prefix: [cli] };
      expect(() => verdict(broken, join(NEG, 'positive-control.runar.ts'))).toThrow(BrokenTier);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
