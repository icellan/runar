import { describe, it, expect, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// F-0267 (CX-BUG-006): `--filter` took `argv[++i]` unchecked. A missing,
// empty or flag-like value left `opts.filter` falsy (or garbage), discovery
// treated that as "no filter", and `--update-golden --filter` restamped every
// fixture in --tests-dir. A malformed filter must be refused during argument
// parsing: non-zero exit, a message naming --filter, and nothing written.
//
// What this proves: for four malformed spellings, `--update-golden` against a
// two-fixture scratch --tests-dir exits non-zero, names `--filter`, and leaves
// BOTH fixture directories without any expected-* file. The scratch dir is the
// only thing written to; no committed golden is involved.
// What it does not prove: behaviour of a well-formed filter (covered by
// update-golden-filter.test.ts), or that --tests-dir with a missing value is
// refused (it still falls back to the default directory).

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '../../..');
const INDEX_TS = resolve(__dirname, '../index.ts');
const P2PKH_TS = join(ROOT, 'examples/ts/p2pkh/P2PKH.runar.ts');

function tsxLoader(): string | null {
  for (const p of [
    join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
    join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
  ]) {
    if (existsSync(p)) return pathToFileURL(p).href;
  }
  return null;
}

const sandboxes: string[] = [];
afterEach(() => {
  while (sandboxes.length > 0) rmSync(sandboxes.pop()!, { recursive: true, force: true });
});

function makeTestsDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'runar-f0267-'));
  sandboxes.push(dir);
  const src = readFileSync(P2PKH_TS, 'utf-8');
  for (const name of ['alpha-picked', 'beta-other']) {
    mkdirSync(join(dir, name), { recursive: true });
    writeFileSync(join(dir, name, `${name}.runar.ts`), src);
  }
  return dir;
}

function run(testsDir: string, tail: string[]) {
  const loader = tsxLoader();
  expect(loader, 'no tsx loader found').not.toBeNull();
  return spawnSync(
    process.execPath,
    ['--import', loader!, INDEX_TS, '--update-golden', '--tests-dir', testsDir, ...tail],
    { cwd: ROOT, encoding: 'utf-8', timeout: 120_000, maxBuffer: 64 * 1024 * 1024 },
  );
}

describe('F-0267: --filter needs a real value before any golden is touched', () => {
  const cases: Array<[string, string[]]> = [
    ['no value at all', ['--filter']],
    ['an empty value', ['--filter', '']],
    ['a blank value', ['--filter', '   ']],
    ['a flag in the value position', ['--filter', '--multi-format']],
  ];
  for (const [label, tail] of cases) {
    it(`refuses ${label} and writes nothing`, () => {
      const testsDir = makeTestsDir();
      const res = run(testsDir, tail);
      const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`;
      expect(res.status, combined).not.toBe(0);
      expect(res.stderr ?? '', combined).toMatch(/--filter/);
      for (const name of ['alpha-picked', 'beta-other']) {
        for (const f of ['expected-script.hex', 'expected-ir.json']) {
          expect(existsSync(join(testsDir, name, f)), `${name}/${f} was written\n${combined}`).toBe(false);
        }
      }
    }, 120_000);
  }
});
