/**
 * F-0778 — `integration/regtest.sh clean <name>` ran
 * `rm -rf "$DIR/regtest-data/$DATA_SUBDIR"` with DATA_SUBDIR taken verbatim
 * from the second argument, so `clean ..` deleted `integration/` and
 * `clean ../..` the repository root.
 *
 * The script is copied into a throwaway directory together with a stub
 * `docker` on PATH, so the real tree is never at risk: the assertions look at
 * what survives in the throwaway directory.
 *
 * Proves: names containing a path separator or `.`/`..` segments are refused
 * (non-zero exit, nothing deleted) for `clean`, `stop` and `start`, and a plain
 * name still cleans exactly its own data directory.
 * Does not prove: anything about a real Docker daemon or bitcoind.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const SCRIPT = resolve(__dirname, '..', 'integration', 'regtest.sh');

let root: string; // plays the role of the repo root
let integ: string; // plays the role of integration/
let binDir: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'f0778-'));
  integ = join(root, 'integration');
  binDir = join(root, 'bin');
  mkdirSync(join(integ, 'regtest-data', 'go'), { recursive: true });
  mkdirSync(join(integ, 'regtest-data', 'other'), { recursive: true });
  mkdirSync(binDir);
  copyFileSync(SCRIPT, join(integ, 'regtest.sh'));
  writeFileSync(join(integ, 'regtest-data', 'go', 'keep.txt'), 'x');
  writeFileSync(join(integ, 'regtest-data', 'other', 'keep.txt'), 'x');
  writeFileSync(join(integ, 'sentinel.txt'), 'x');
  writeFileSync(join(root, 'root-sentinel.txt'), 'x');
  // Stub docker: every call succeeds and does nothing.
  writeFileSync(join(binDir, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function run(...args: string[]) {
  return spawnSync('bash', [join(integ, 'regtest.sh'), ...args], {
    env: { ...process.env, PATH: `${binDir}:${process.env.PATH}` },
    encoding: 'utf-8',
  });
}

describe('F-0778 regtest.sh instance-name validation', () => {
  const bad = ['..', '../..', '.', 'a/b', '../go', '/etc', 'go/..', 'a b', 'a;b', '$(id)'];

  for (const name of bad) {
    for (const cmd of ['clean', 'stop', 'start']) {
      it(`${cmd} ${JSON.stringify(name)} is refused and deletes nothing`, () => {
        const r = run(cmd, name);
        expect(r.status, r.stdout + r.stderr).not.toBe(0);
        expect(existsSync(join(integ, 'sentinel.txt'))).toBe(true);
        expect(existsSync(join(root, 'root-sentinel.txt'))).toBe(true);
        expect(existsSync(join(integ, 'regtest-data', 'go', 'keep.txt'))).toBe(true);
        expect(existsSync(join(integ, 'regtest-data', 'other', 'keep.txt'))).toBe(true);
      });
    }
  }

  it('clean <valid-name> still removes exactly that instance data dir', () => {
    const r = run('clean', 'go');
    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(existsSync(join(integ, 'regtest-data', 'go'))).toBe(false);
    expect(existsSync(join(integ, 'regtest-data', 'other', 'keep.txt'))).toBe(true);
    expect(existsSync(join(integ, 'sentinel.txt'))).toBe(true);
  });

  it('clean with no name still cleans the default n1 dir only', () => {
    mkdirSync(join(integ, 'regtest-data', 'n1'));
    const r = run('clean');
    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(existsSync(join(integ, 'regtest-data', 'n1'))).toBe(false);
    expect(existsSync(join(integ, 'regtest-data', 'go', 'keep.txt'))).toBe(true);
  });
});
