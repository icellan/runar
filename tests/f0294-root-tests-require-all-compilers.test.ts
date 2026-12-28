/**
 * F-0294: ten cross-tier tests in this directory dropped a compiler that was
 * not built, as a skipped case or by leaving it out of the comparison, and ignored
 * RUNAR_REQUIRE_ALL_COMPILERS=1. The CI job that runs this directory sets that
 * variable because its contract is "every compiler is present"
 * (`ts-compiler` in .github/workflows/ci.yml), so a build step that stopped
 * producing a binary would have left those comparisons out and stayed green.
 *
 * Proves: with the variable set and `java` and `ruby` unusable, each of the ten
 * files fails and names a missing compiler. Without it nothing changes: a
 * developer who built two tiers can still run them.
 * Does not prove that CI builds the compilers; the job fails if it does not.
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { requireAllCompilers } from './require-all-compilers.js';

const ROOT = resolve(__dirname, '..');

const FILES = [
  'tests/abi-cross-tier-parity.test.ts',
  'tests/f276-integration-source-parity.test.ts',
  'tests/n070-require-output-p2pkh-via-helper.test.ts',
  'tests/n315-extract-prev-output-script-via-helper.test.ts',
  'tests/r166-source-map-not-empty.test.ts',
  'tests/r186-loop-iter-var-leak.test.ts',
  'tests/r212-source-date-epoch-parity.test.ts',
  'tests/r221-ec-fold-fixpoint.test.ts',
  'tests/r277-webapp-contract-copy-in-sync.test.ts',
  'tests/r289-partial-synthetic-array-run.test.ts',
];

describe('F-0294: root cross-tier tests honour RUNAR_REQUIRE_ALL_COMPILERS', () => {
  it('each of the ten files fails when a compiler is missing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'f0294-'));
    try {
      // The finders run `java -version` / `ruby --version`; these stubs fail.
      for (const tool of ['java', 'ruby']) {
        writeFileSync(join(dir, tool), '#!/bin/sh\nexit 1\n');
        chmodSync(join(dir, tool), 0o755);
      }
      const report = join(dir, 'report.json');
      // `-t` matches no case, so a file can only fail while it is collected.
      const res = spawnSync(
        process.execPath,
        [join(ROOT, 'node_modules/vitest/vitest.mjs'), 'run', ...FILES,
          '-t', 'f0294 matches no case', '--reporter=json', `--outputFile=${report}`],
        {
          cwd: ROOT,
          encoding: 'utf-8',
          timeout: 280_000,
          env: {
            ...process.env,
            PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
            RUNAR_REQUIRE_ALL_COMPILERS: '1',
          },
        },
      );
      expect(res.error).toBeUndefined();
      const { testResults } = JSON.parse(readFileSync(report, 'utf-8')) as {
        testResults: Array<{ name: string; status: string; message: string }>;
      };
      const verdicts = Object.fromEntries(FILES.map((f) => {
        const r = testResults.find((x) => x.name.endsWith(f));
        const named = /RUNAR_REQUIRE_ALL_COMPILERS=1 is set, but .*(java|ruby)/.test(r?.message ?? '');
        return [f, `${r?.status ?? 'not run'}${named ? ', names the missing compiler' : ''}`];
      }));
      expect(verdicts).toEqual(
        Object.fromEntries(FILES.map((f) => [f, 'failed, names the missing compiler'])),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 300_000);

  it('fails only when the variable is 1 and something is missing', () => {
    expect(() => requireAllCompilers(['zig'], { RUNAR_REQUIRE_ALL_COMPILERS: '1' })).toThrow(/zig/);
    expect(() => requireAllCompilers([], { RUNAR_REQUIRE_ALL_COMPILERS: '1' })).not.toThrow();
    expect(() => requireAllCompilers(['zig'], {})).not.toThrow();
  });
});
